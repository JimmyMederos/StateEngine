//! `AdapterBinding` implementation for ACP and Pi RPC protocol bindings.
use super::*;
use crate::harness::binding::{AdapterBinding, Observation, StopPolicy};

impl AdapterBinding for Arc<Binding> {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn provider(&self) -> se_types::Provider {
        se_types::Provider::Acp
    }
    fn arm(&self, wake: &Arc<tokio::sync::Notify>) -> Result<()> {
        self.session.arm(wake)
    }
    fn observe(&self, capture: bool) -> Observation {
        let observed = match self.session.observe() {
            Ok(observed) => observed,
            Err(error) => {
                return Observation {
                    failure: Some(error.body),
                    ..Default::default()
                };
            }
        };
        let completed = !observed.completed.is_empty();
        let autonomous_pending = capture && observed.autonomous_pending;
        let active_pending = capture && self.has_unflushed_active(&observed);
        let failure_pending =
            capture && observed.failure.is_some() && !self.failure_reported.load(Ordering::Acquire);
        let mut result = Observation {
            idle: Some(
                observed.active_input.is_none()
                    && !observed.cancelling
                    && observed.failure.is_none()
                    && observed.permissions.is_empty()
                    && !observed.form_open,
            ),
            mail_pending: completed,
            capture_pending: (completed && capture)
                || active_pending
                || autonomous_pending
                || failure_pending,
            ..Default::default()
        };
        if !capture {
            let mut to_discard = observed.completed;
            if observed.autonomous_pending {
                match self.session.flush_autonomous() {
                    Ok(Some(id)) => to_discard.push(id),
                    Ok(None) => {}
                    Err(error) => result.failure = Some(error.body),
                }
            }
            for request in to_discard {
                if let Err(error) = self.session.discard_after_capture_opt_out(request) {
                    result.failure = Some(error.body);
                    break;
                }
            }
        }
        if let Some(failure) = observed.failure {
            result.failure = Some(failure);
        }
        result
    }
    fn live_idle(&self) -> crate::harness::binding::LiveIdle {
        let Ok(initial) = self.initial.lock() else {
            return crate::harness::binding::LiveIdle::Uncertain(
                "ACP initial input state is unreadable",
            );
        };
        if initial.is_some() {
            return crate::harness::binding::LiveIdle::AtWork(
                "initial task input has not started yet",
            );
        }
        drop(initial);
        self.session.live_idle()
    }
    fn stop_policy(&self) -> StopPolicy {
        StopPolicy::default()
    }
    fn start_initial(&self, cx: CallContext) -> HostFuture<'_, ()> {
        Box::pin(async move {
            let initial = self
                .initial
                .lock()
                .map_err(|_| error("input state poisoned"))?
                .take();
            if let Some((key, text)) = initial {
                // Taking the original key precedes I/O; uncertain offers are never repeated.
                self.session.prompt(key, text, cx).await?;
            }
            Ok(())
        })
    }
    fn policy_notice(&self) -> Result<Option<String>> {
        Ok(Some(self.session.observe()?.policy_notice.into()))
    }
    fn pending_approvals(&self) -> Result<Vec<crate::harness::binding::PendingApproval>> {
        self.session.pending_approvals()
    }
    fn resolve_approval<'a>(
        &'a self,
        harness_request_id: &'a str,
        answer: crate::harness::binding::ApprovalAnswer<'a>,
        cx: CallContext,
    ) -> HostFuture<'a, ()> {
        Box::pin(async move {
            self.session
                .resolve_approval(harness_request_id, answer, cx)
                .await
        })
    }
    fn answer_form<'a>(
        &'a self,
        harness_request_id: &'a str,
        answer: crate::harness::binding::FormAnswer<'a>,
        cx: CallContext,
    ) -> HostFuture<'a, ()> {
        Box::pin(async move {
            self.session
                .answer_form(harness_request_id, answer, cx)
                .await
        })
    }
}
