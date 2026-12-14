//! Host-owned pending tool-approval registry across ACP, Codex, and Claude.
use crate::harness::binding::PendingApproval;
use se_core::ops::PendingApprovalView;
use se_types::{AgentId, ProjectId, Provider, Result, SeError, SessionId};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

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
                    summary: pending.summary.clone(),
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
            .map(|e| e.view.clone())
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
            .map(|e| e.view.clone())
            .collect();
        out.sort_by_key(|v| v.requested_at_us);
        Ok(out)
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
            view: entry.view.clone(),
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
            summary: "command: echo hi".into(),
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
