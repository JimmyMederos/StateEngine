//! Host-owned pending tool-approval registry across ACP, Codex, and Claude.
use crate::{
    external::ToolApprovalListOutput,
    harness::binding::{MAX_REQUEST_BYTES, PendingApproval},
};
use se_core::ops::PendingApprovalView;
use se_types::{AgentId, ProjectId, Provider, Result, SeError, SessionId};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

/// Serialized size limit of one approval list, inside the default 256 KiB reply.
const MAX_LIST_BYTES: usize = 224 * 1024;
/// Approvals on one agent row past this many bytes keep only short summaries.
const MAX_ROW_BYTES: usize = 16 * 1024;
const SHORT_SUMMARY_BYTES: usize = 160;
/// What a request adds to its approval besides its own JSON.
const REQUEST_FIELD_BYTES: usize = "\"request\":,".len();

fn encoded_len(value: &impl serde::Serialize) -> Result<usize> {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .map_err(|_| SeError::invalid("approval", "a JSON-encodable request"))
}

/// Fit the list in one reply and count whatever it leaves out. Room for one
/// whole request is held back, so the oldest approval always carries its own.
pub(crate) fn bounded_list(approvals: Vec<PendingApprovalView>) -> Result<ToolApprovalListOutput> {
    let total = approvals.len();
    let mut listed = Vec::new();
    let mut used = encoded_len(&ToolApprovalListOutput {
        approvals: Vec::new(),
        omitted_requests: u64::MAX,
        omitted_approvals: u64::MAX,
    })?;
    let held_back = MAX_REQUEST_BYTES + REQUEST_FIELD_BYTES;
    for mut view in approvals {
        let request = view.request.take();
        // A comma, and one more byte should `request_complete` turn false below.
        let size = encoded_len(&view)? + 2;
        if !listed.is_empty() && used + size > MAX_LIST_BYTES - held_back {
            break;
        }
        used += size;
        listed.push((view, request));
    }
    let omitted_approvals = (total - listed.len()) as u64;
    let mut omitted_requests = 0;
    let mut out = Vec::with_capacity(listed.len());
    for (mut view, request) in listed {
        if let Some(request) = request {
            let size = encoded_len(&request)? + REQUEST_FIELD_BYTES;
            if used + size <= MAX_LIST_BYTES {
                used += size;
                view.request = Some(request);
            } else {
                view.request_complete = false;
                omitted_requests += 1;
            }
        }
        out.push(view);
    }
    Ok(ToolApprovalListOutput {
        approvals: out,
        omitted_requests,
        omitted_approvals,
    })
}

/// Agent rows carry many approvals inside a small page, so a crowded row
/// shortens its summaries and says so.
fn compact_row(mut row: Vec<PendingApprovalView>) -> Result<Vec<PendingApprovalView>> {
    if encoded_len(&row)? > MAX_ROW_BYTES {
        for view in &mut row {
            if view.summary.len() > SHORT_SUMMARY_BYTES {
                view.summary =
                    se_types::terminal::preview_line(&view.summary, SHORT_SUMMARY_BYTES, "...");
                view.summary_complete = false;
            }
        }
    }
    Ok(row)
}

#[derive(Clone)]
struct ApprovalEntry {
    view: PendingApprovalView,
    session_id: SessionId,
    harness_request_id: String,
    notified: bool,
    in_flight: bool,
}

#[derive(Clone)]
pub(crate) struct InFlightApproval {
    pub approval_id: String,
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub session_id: SessionId,
    pub harness_request_id: String,
    pub view: PendingApprovalView,
}

pub(crate) struct BindingScope<'a> {
    pub project_id: &'a ProjectId,
    pub agent_id: &'a AgentId,
    pub agent_name: &'a str,
    pub session_id: &'a SessionId,
    pub provider: Provider,
}

#[derive(Default)]
struct RegistryState {
    entries: BTreeMap<String, ApprovalEntry>,
}

#[derive(Default)]
pub(crate) struct ApprovalRegistry {
    state: Mutex<RegistryState>,
}

fn poisoned() -> SeError {
    se_core::scope::unreadable("approval registry", "approval queue lock poisoned")
}

impl ApprovalRegistry {
    pub(crate) fn sync_binding(
        &self,
        scope: &BindingScope<'_>,
        current: &[PendingApproval],
    ) -> Result<Vec<PendingApprovalView>> {
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        let active_keys: BTreeSet<&str> = current
            .iter()
            .map(|p| p.harness_request_id.as_str())
            .collect();
        guard.entries.retain(|_, entry| {
            entry.in_flight
                || &entry.session_id != scope.session_id
                || &entry.view.agent_id != scope.agent_id
                || active_keys.contains(entry.harness_request_id.as_str())
        });
        for pending in current {
            let exists = guard.entries.values().any(|entry| {
                &entry.session_id == scope.session_id
                    && &entry.view.agent_id == scope.agent_id
                    && entry.harness_request_id == pending.harness_request_id
            });
            if !exists {
                let nonce = crate::client::auth::fresh_nonce()?;
                let approval_id = format!("apr_{}", se_types::hex_lower(&nonce[..8]));
                let view = PendingApprovalView {
                    approval_id: approval_id.clone(),
                    project_id: scope.project_id.clone(),
                    agent_id: scope.agent_id.clone(),
                    agent_name: scope.agent_name.to_owned(),
                    provider: scope.provider,
                    tool: pending.tool.clone(),
                    summary: pending.summary.text.clone(),
                    summary_complete: pending.summary.complete,
                    request: Some((*pending.summary.request).clone()),
                    request_complete: pending.summary.request_complete(),
                    requested_at: se_core::ops::receipt::timestamp(pending.requested_at_us)?,
                    requested_at_us: pending.requested_at_us,
                };
                guard.entries.insert(
                    approval_id,
                    ApprovalEntry {
                        view,
                        session_id: scope.session_id.clone(),
                        harness_request_id: pending.harness_request_id.clone(),
                        notified: false,
                        in_flight: false,
                    },
                );
            }
        }
        Ok(guard
            .entries
            .values()
            .filter(|e| {
                &e.session_id == scope.session_id
                    && &e.view.agent_id == scope.agent_id
                    && !e.notified
                    && !e.in_flight
            })
            .map(|e| e.view.compact())
            .collect())
    }

    pub(crate) fn mark_notified(&self, approval_id: &str) {
        if let Ok(mut guard) = self.state.lock()
            && let Some(entry) = guard.entries.get_mut(approval_id)
        {
            entry.notified = true;
        }
    }

    pub(crate) fn prune_session(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
        session_id: &SessionId,
    ) {
        if let Ok(mut guard) = self.state.lock() {
            guard.entries.retain(|_, entry| {
                &entry.view.project_id != project_id
                    || &entry.view.agent_id != agent_id
                    || &entry.session_id != session_id
            });
        }
    }

    pub(crate) fn for_agent(
        &self,
        agent_id: &AgentId,
        session_id: Option<&SessionId>,
    ) -> Result<Vec<PendingApprovalView>> {
        let guard = self.state.lock().map_err(|_| poisoned())?;
        let mut out: Vec<PendingApprovalView> = guard
            .entries
            .values()
            .filter(|e| {
                !e.in_flight
                    && &e.view.agent_id == agent_id
                    && session_id.is_some_and(|s| s == &e.session_id)
            })
            .map(|e| e.view.compact())
            .collect();
        out.sort_by_key(|v| v.requested_at_us);
        compact_row(out)
    }

    pub(crate) fn list(
        &self,
        project: Option<&ProjectId>,
        chief_home: Option<&ProjectId>,
    ) -> Result<Vec<PendingApprovalView>> {
        let guard = self.state.lock().map_err(|_| poisoned())?;
        let mut out: Vec<PendingApprovalView> = guard
            .entries
            .values()
            .filter(|e| {
                !e.in_flight
                    && (project.is_none_or(|p| p == &e.view.project_id)
                        || chief_home.is_some_and(|c| c == &e.view.project_id))
            })
            .map(|e| e.view.clone())
            .collect();
        out.sort_by_key(|v| v.requested_at_us);
        Ok(out)
    }

    pub(crate) fn begin_decision(
        &self,
        project: Option<&ProjectId>,
        chief_home: Option<&ProjectId>,
        target: &str,
    ) -> Result<InFlightApproval> {
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        let id = if target.starts_with("apr_") {
            let entry = guard.entries.get(target).ok_or_else(|| {
                SeError::invalid(
                    "approval ID",
                    "an open pending approval ID from `se approve` or `se status`",
                )
            })?;
            if let Some(project) = project
                && &entry.view.project_id != project
            {
                return Err(SeError::invalid(
                    "approval ID",
                    "a pending approval belonging to the selected project",
                ));
            }
            if entry.in_flight {
                return Err(SeError::invalid(
                    "approval ID",
                    "a pending approval not already being answered",
                ));
            }
            target.to_owned()
        } else {
            let matches: Vec<String> = guard
                .entries
                .values()
                .filter(|e| {
                    !e.in_flight
                        && (project.is_none_or(|p| p == &e.view.project_id)
                            || chief_home.is_some_and(|c| c == &e.view.project_id))
                        && (e.view.agent_id.as_str() == target || e.view.agent_name == target)
                })
                .map(|e| e.view.approval_id.clone())
                .collect();
            match matches.as_slice() {
                [] => {
                    return Err(SeError::invalid(
                        "approval target",
                        "an open approval ID (`apr_...`) or an agent with one pending approval; none found",
                    ));
                }
                [only] => only.clone(),
                many => {
                    return Err(SeError::invalid(
                        "approval target",
                        &format!(
                            "one unambiguous approval; `{target}` has {} pending ({}). Specify an exact `apr_...` ID",
                            many.len(),
                            many.join(", ")
                        ),
                    ));
                }
            }
        };
        let entry = guard.entries.get_mut(&id).ok_or_else(|| {
            SeError::invalid(
                "approval ID",
                "an open pending approval ID from `se approve` or `se status`",
            )
        })?;
        entry.in_flight = true;
        Ok(InFlightApproval {
            approval_id: id,
            project_id: entry.view.project_id.clone(),
            agent_id: entry.view.agent_id.clone(),
            session_id: entry.session_id.clone(),
            harness_request_id: entry.harness_request_id.clone(),
            view: entry.view.compact(),
        })
    }

    pub(crate) fn cancel_decision(&self, approval_id: &str) {
        if let Ok(mut guard) = self.state.lock()
            && let Some(entry) = guard.entries.get_mut(approval_id)
        {
            entry.in_flight = false;
        }
    }

    pub(crate) fn finish_decision(&self, approval_id: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard.entries.remove(approval_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::binding::ApprovalSummary;

    fn waiting(
        count: usize,
        summary: &str,
        input: usize,
    ) -> Result<(ApprovalRegistry, AgentId, SessionId)> {
        let project = ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
        let agent = AgentId::from_parts(1_700_000_000_000, [3; 10])?;
        let session = SessionId::from_parts(1_700_000_000_000, [4; 10])?;
        let current: Vec<PendingApproval> = (0..count)
            .map(|n| PendingApproval {
                harness_request_id: format!("acp:{n}"),
                tool: "execute".into(),
                summary: ApprovalSummary {
                    text: summary.into(),
                    complete: true,
                    request: std::sync::Arc::new(se_core::ops::RedactedToolRequest {
                        raw_input: Some(serde_json::json!("x".repeat(input))),
                        ..Default::default()
                    }),
                },
                requested_at_us: 1_700_000_000_000_000 + n as i64,
            })
            .collect();
        let registry = ApprovalRegistry::default();
        let scope = BindingScope {
            project_id: &project,
            agent_id: &agent,
            agent_name: "helper",
            session_id: &session,
            provider: Provider::Acp,
        };
        registry.sync_binding(&scope, &current)?;
        Ok((registry, agent, session))
    }

    /// Protects: no queue outgrows one default reply, and the list counts what it left out.
    #[test]
    fn the_list_stays_inside_a_reply_and_counts_what_it_leaves_out() -> Result<()> {
        let quotes = "\"".repeat(1024);
        for (count, input) in [(3, 1000), (32, MAX_REQUEST_BYTES - 100), (900, 1000)] {
            let (registry, ..) = waiting(count, &quotes, input)?;
            let out = bounded_list(registry.list(None, None)?)?;
            assert!(encoded_len(&out)? < 240 * 1024, "{count}");
            assert_eq!(
                out.approvals.len() as u64 + out.omitted_approvals,
                count as u64
            );
            let missing = out.approvals.iter().filter(|v| v.request.is_none()).count();
            assert_eq!(missing as u64, out.omitted_requests);
            assert!(
                out.approvals
                    .iter()
                    .all(|v| v.request.is_some() == v.request_complete)
            );
            assert!(
                out.approvals[0].request_complete,
                "the oldest is always whole"
            );
            assert_eq!(
                out.omitted_requests + out.omitted_approvals == 0,
                count == 3
            );
        }
        Ok(())
    }

    /// Protects: the oldest approval keeps the largest request allowed however
    /// full the rest of the list is, and the reply still honors its limit.
    #[test]
    fn a_list_filled_to_its_limit_still_carries_the_oldest_request() -> Result<()> {
        let (registry, ..) = waiting(300, &"s".repeat(1024), 1000)?;
        let mut views = registry.list(None, None)?;
        let sized = |bytes: usize| se_core::ops::RedactedToolRequest {
            raw_input: Some(serde_json::json!("x".repeat(bytes))),
            ..Default::default()
        };
        let largest = sized(MAX_REQUEST_BYTES - encoded_len(&sized(0))?);
        assert_eq!(encoded_len(&largest)?, MAX_REQUEST_BYTES);
        views[0].request = Some(largest);

        let row = encoded_len(&views[1].compact())? + 1;
        let limit = MAX_LIST_BYTES - MAX_REQUEST_BYTES;
        views.truncate(limit / row);
        let spare = limit - views.len() * row;
        // Walk the listed rows across the sizes just under the limit, in steps
        // smaller than the bytes a request's own field name takes.
        for slack in (0..256).step_by(REQUEST_FIELD_BYTES - 1) {
            let mut views = views.clone();
            let summary = &mut views[1].summary;
            if slack <= spare {
                summary.push_str(&"s".repeat(spare - slack));
            } else {
                summary.truncate(summary.len() - (slack - spare));
            }
            let out = bounded_list(views)?;
            assert!(out.approvals[0].request.is_some(), "slack {slack}");
            assert!(encoded_len(&out)? <= MAX_LIST_BYTES, "slack {slack}");
        }
        Ok(())
    }

    /// Protects: a crowded agent row stays small and says its summaries were shortened.
    #[test]
    fn agent_rows_carry_no_request_and_admit_shortened_summaries() -> Result<()> {
        let long = "a".repeat(1024);
        for (count, whole) in [(2, true), (32, false)] {
            let (registry, agent, session) = waiting(count, &long, MAX_REQUEST_BYTES - 100)?;
            let row = registry.for_agent(&agent, Some(&session))?;
            assert_eq!(row.len(), count);
            assert!(encoded_len(&row)? < 24 * 1024);
            assert!(row.iter().all(|v| v.summary_complete == whole));
            assert!(
                row.iter()
                    .all(|v| v.request.is_none() && !v.request_complete)
            );
        }
        Ok(())
    }

    #[test]
    fn begin_decision_enforces_project_on_explicit_id_and_sync_preserves_in_flight() -> Result<()> {
        let reg = ApprovalRegistry::default();
        let p1 = ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
        let p2 = ProjectId::from_parts(1_700_000_000_000, [2; 10])?;
        let ag = AgentId::from_parts(1_700_000_000_000, [3; 10])?;
        let ses = SessionId::from_parts(1_700_000_000_000, [4; 10])?;
        let scope = BindingScope {
            project_id: &p1,
            agent_id: &ag,
            agent_name: "helper",
            session_id: &ses,
            provider: Provider::Acp,
        };
        let pending = vec![PendingApproval {
            harness_request_id: "acp:1".into(),
            tool: "execute".into(),
            summary: ApprovalSummary {
                text: "command: echo hi".into(),
                complete: true,
                request: Default::default(),
            },
            requested_at_us: 1_700_000_000_000_000,
        }];
        let created = reg.sync_binding(&scope, &pending)?;
        assert_eq!(created.len(), 1);
        let id = created[0].approval_id.clone();

        // Wrong explicit project must refuse even for an explicit apr_... ID.
        let err = reg
            .begin_decision(Some(&p2), None, &id)
            .err()
            .ok_or_else(|| SeError::invalid("test", "expected project mismatch error"))?;
        assert!(err.to_string().contains("selected project"), "{err}");

        // Matching project claims it in-flight.
        let claimed = reg.begin_decision(Some(&p1), None, &id)?;
        assert_eq!(claimed.approval_id, id);

        // A concurrent sync_binding seeing an empty harness list (while responded=true)
        // must NOT evict the in_flight entry.
        let unnotified = reg.sync_binding(&scope, &[])?;
        assert!(unnotified.is_empty());
        // Canceling restores the same ID without minting a duplicate.
        reg.cancel_decision(&id);
        let listed = reg.list(Some(&p1), None)?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].approval_id, id);
        Ok(())
    }
}
