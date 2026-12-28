//! Host-owned pending tool-approval registry across ACP, Codex, and Claude.
use crate::{
    OwnerDecision,
    events::live::{ApprovalOutcome, LiveChange, LiveFeed},
    external::{ToolApprovalListOutput, is_exact_approval_id},
    harness::binding::{FormAnswer, MAX_REQUEST_BYTES, PendingApproval},
};
use se_core::ops::{ApprovalGrantKind, PendingApprovalView};
use se_types::{AgentId, ProjectId, Provider, Result, SeError, SessionId};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

/// Serialized size limit of one approval list, inside the default 256 KiB reply.
pub(crate) const MAX_LIST_BYTES: usize = 224 * 1024;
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

/// Fit the list in `limit` bytes and count whatever it leaves out. Room for one
/// whole request is held back, so the oldest approval always carries its own.
pub(crate) fn bounded_list(
    approvals: Vec<PendingApprovalView>,
    limit: usize,
) -> Result<ToolApprovalListOutput> {
    let total = approvals.len();
    let mut listed = Vec::new();
    let mut used = encoded_len(&ToolApprovalListOutput {
        approvals: Vec::new(),
        omitted_requests: u64::MAX,
        omitted_approvals: u64::MAX,
    })?;
    let held_back = if approvals.iter().any(|view| view.request.is_some()) {
        MAX_REQUEST_BYTES + REQUEST_FIELD_BYTES
    } else {
        0
    };
    for mut view in approvals {
        let request = view.request.take();
        // A comma, and one more byte where `request_complete` may turn false
        // below. An approval so takes the same room with its request or without.
        let size = encoded_len(&view)? + 1 + usize::from(view.request_complete);
        if !listed.is_empty() && used + size > limit.saturating_sub(held_back) {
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
            if used + size <= limit {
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
    /// The request as it was parked; `view` and its ID describe this one only.
    parked: PendingApproval,
    notified: bool,
    in_flight: bool,
    /// How its session or provider connection ended it while an answer was in
    /// flight. That answer closes it, or this does if nothing was answered.
    pruned_outcome: Option<ApprovalOutcome>,
}

impl ApprovalEntry {
    fn belongs_to(&self, session: &SessionId, agent: &AgentId) -> bool {
        &self.session_id == session && &self.view.agent_id == agent
    }
}

/// The Owner's answer to a form, or none for a request that takes a yes or a no.
/// An answer of the wrong sort is refused before anything reaches the harness.
fn form_answer<'a>(
    asked: ApprovalGrantKind,
    decision: &OwnerDecision<'a>,
) -> Result<Option<FormAnswer<'a>>> {
    let refused = |expected: &str| Err(SeError::invalid("form_response", expected));
    if asked == ApprovalGrantKind::ElicitationForm && decision.option_id.is_some() {
        return Err(SeError::invalid(
            "approval option",
            "no `option_id`, because this request is a form and offers none. Nothing was answered",
        ));
    }
    match (asked, decision.approve, decision.form_response) {
        (ApprovalGrantKind::ElicitationForm, true, Some(answers)) => {
            Ok(Some(FormAnswer::Accept(answers)))
        }
        (ApprovalGrantKind::ElicitationForm, true, None) => refused(
            "a JSON object that answers the form's fields, because this request is a form. Nothing was answered",
        ),
        (ApprovalGrantKind::ElicitationForm, false, None) => {
            Ok(Some(FormAnswer::Decline(decision.reason)))
        }
        (ApprovalGrantKind::ElicitationForm, false, Some(_)) => {
            refused("no answers when a form is denied. Nothing was answered")
        }
        (ApprovalGrantKind::ToolCall | ApprovalGrantKind::Permissions, _, Some(_)) => {
            refused("no answers, because this request is not a form. Nothing was answered")
        }
        (ApprovalGrantKind::ToolCall | ApprovalGrantKind::Permissions, _, None) => Ok(None),
    }
}

#[derive(Clone)]
pub(crate) struct InFlightApproval<'a> {
    pub approval_id: String,
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub session_id: SessionId,
    pub parked: PendingApproval,
    pub view: PendingApprovalView,
    pub form: Option<FormAnswer<'a>>,
}

impl InFlightApproval<'_> {
    /// Whether the harness still holds the exact request this approval showed.
    /// The same key with any other content is not that request.
    pub(crate) fn still_held(&self, current: &[PendingApproval]) -> bool {
        current.contains(&self.parked)
    }
}

/// Puts an approval back in the queue unless its answer came to an end.
pub(crate) struct InFlightGuard<'a> {
    registry: &'a ApprovalRegistry,
    id: String,
    committed: bool,
}

impl InFlightGuard<'_> {
    pub(crate) fn commit(mut self, outcome: ApprovalOutcome) {
        self.committed = true;
        self.registry.finish_decision(&self.id, outcome);
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.registry.cancel_decision(&self.id);
        }
    }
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
    next_seq: u32,
}

impl RegistryState {
    /// An ID this host never gave out before: the sequence rules out reuse and
    /// the random half keeps the next one unpredictable.
    fn mint_id(&mut self) -> Result<String> {
        self.next_seq = self.next_seq.checked_add(1).ok_or_else(|| {
            SeError::invalid("approval ID", "an unused number; restart the host to go on")
        })?;
        let nonce = crate::client::auth::fresh_nonce()?;
        let random = se_types::hex_lower(&nonce[..4]);
        Ok(format!("apr_{:08x}{random}", self.next_seq))
    }
}

/// Every approval is published to the live feed under this registry's lock,
/// once when it opens and once when it closes.
#[derive(Default)]
pub(crate) struct ApprovalRegistry {
    state: Mutex<RegistryState>,
    live: Arc<LiveFeed>,
}

fn poisoned() -> SeError {
    se_core::scope::unreadable("approval registry", "approval queue lock poisoned")
}

impl ApprovalRegistry {
    pub(crate) fn new(live: Arc<LiveFeed>) -> Self {
        Self {
            state: Mutex::default(),
            live,
        }
    }

    /// Close every approval that `over` selects, telling subscribers how.
    fn close(
        &self,
        state: &mut RegistryState,
        outcome: ApprovalOutcome,
        over: impl Fn(&ApprovalEntry) -> bool,
    ) {
        for (_, closed) in state.entries.extract_if(.., |_, entry| over(entry)) {
            self.live.publish(LiveChange::ApprovalDecided {
                approval: Box::new(closed.view.compact()),
                outcome,
            });
        }
    }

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
        self.close(&mut guard, ApprovalOutcome::Cancelled, |entry| {
            !entry.in_flight
                && entry.belongs_to(scope.session_id, scope.agent_id)
                && !active_keys.contains(entry.parked.harness_request_id.as_str())
        });
        for pending in current {
            // An approval describes one request for good. Should a harness key ever
            // name another one, the old approval goes and a new ID is given.
            let same_key = |entry: &ApprovalEntry| {
                entry.belongs_to(scope.session_id, scope.agent_id)
                    && entry.parked.harness_request_id == pending.harness_request_id
            };
            self.close(&mut guard, ApprovalOutcome::Cancelled, |entry| {
                same_key(entry) && entry.parked != *pending
            });
            let exists = guard.entries.values().any(same_key);
            if !exists {
                let approval_id = guard.mint_id()?;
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
                    grant: Some(pending.grant),
                    requested_at: se_core::ops::receipt::timestamp(pending.requested_at_us)?,
                    requested_at_us: pending.requested_at_us,
                };
                let requested = Box::new(view.compact());
                guard.entries.insert(
                    approval_id,
                    ApprovalEntry {
                        view,
                        session_id: scope.session_id.clone(),
                        parked: pending.clone(),
                        notified: false,
                        in_flight: false,
                        pruned_outcome: None,
                    },
                );
                self.live.publish(LiveChange::ApprovalRequested(requested));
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

    /// Close a session's approvals because it ended, or, with `Cancelled`,
    /// because its provider connection was replaced. One being answered now is
    /// closed by that answer instead, so it is never reported twice.
    pub(crate) fn prune_session(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
        session_id: &SessionId,
        outcome: ApprovalOutcome,
    ) {
        if let Ok(mut guard) = self.state.lock() {
            let pruned = |entry: &ApprovalEntry| {
                &entry.view.project_id == project_id && entry.belongs_to(session_id, agent_id)
            };
            self.close(&mut guard, outcome, |entry| {
                pruned(entry) && !entry.in_flight
            });
            for entry in guard.entries.values_mut().filter(|entry| pruned(entry)) {
                // The first end is the one that took the request away.
                entry.pruned_outcome.get_or_insert(outcome);
            }
        }
    }

    /// True if any pending or in-flight tool approval exists for this exact session.
    pub(crate) fn has_pending_for_session(
        &self,
        project_id: &ProjectId,
        agent_id: &AgentId,
        session_id: &SessionId,
    ) -> Result<bool> {
        let guard = self.state.lock().map_err(|_| poisoned())?;
        Ok(guard.entries.values().any(|entry| {
            &entry.view.project_id == project_id && entry.belongs_to(session_id, agent_id)
        }))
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

    pub(crate) fn begin_decision<'a>(
        &self,
        decision: &OwnerDecision<'a>,
    ) -> Result<InFlightApproval<'a>> {
        let OwnerDecision {
            project,
            chief_home,
            agent,
            target,
            exact_id,
            ..
        } = *decision;
        if exact_id && !is_exact_approval_id(target) {
            return Err(crate::external::not_an_exact_approval_id());
        }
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
            if agent.is_some_and(|agent| &entry.view.agent_id != agent) {
                return Err(SeError::invalid(
                    "approval ID",
                    "a pending approval belonging to the selected agent",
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
        let form = form_answer(entry.parked.grant.kind, decision)?;
        entry.in_flight = true;
        Ok(InFlightApproval {
            form,
            approval_id: id,
            project_id: entry.view.project_id.clone(),
            agent_id: entry.view.agent_id.clone(),
            session_id: entry.session_id.clone(),
            parked: entry.parked.clone(),
            view: entry.view.compact(),
        })
    }

    pub(crate) fn in_flight(&self, chosen: &InFlightApproval<'_>) -> InFlightGuard<'_> {
        InFlightGuard {
            registry: self,
            id: chosen.approval_id.clone(),
            committed: false,
        }
    }

    pub(crate) fn cancel_decision(&self, approval_id: &str) {
        if let Ok(mut guard) = self.state.lock()
            && let Some(entry) = guard.entries.get_mut(approval_id)
        {
            entry.in_flight = false;
            if let Some(outcome) = entry.pruned_outcome {
                self.close(&mut guard, outcome, |entry| {
                    entry.view.approval_id == approval_id
                });
            }
        }
    }

    pub(crate) fn finish_decision(&self, approval_id: &str, outcome: ApprovalOutcome) {
        if let Ok(mut guard) = self.state.lock() {
            self.close(&mut guard, outcome, |entry| {
                entry.view.approval_id == approval_id
            });
        }
    }
}

#[cfg(test)]
mod tests;
