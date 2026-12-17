//! Owner approval resolution and pending-approval cancellation for Pi RPC
//! sessions, reserving turn audit capacity before wire delivery so post-write
//! audit recording is infallible.
use super::{
    Session, failure,
    permission::PiPermission,
    session::remaining,
    state::{Cancellation, ready},
    turn::AuditReservation,
    wait_until,
};
use crate::{
    CallContext,
    acp::{OfferFailure, until},
    harness::binding::{ApprovalDecision, PendingApproval},
};
use se_types::Result;
use serde_json::{Map, json};

impl Session {
    pub async fn cancel(&self, cx: CallContext) -> Result<()> {
        let deadline = until(&cx)?;
        let _input = wait_until(
            deadline,
            self.input.lock(),
            "Pi cancellation",
            "input queue remains owned",
        )
        .await?;
        let pending_ui: Vec<(u64, String, String)> = {
            let mut state = self.lock()?;
            let Some(active) = state.phase.active_mut() else {
                return Ok(());
            };
            if active.cancelling != Cancellation::None {
                return Err(failure(
                    "Pi cancellation",
                    "cancellation already in progress",
                ));
            }
            active.cancelling = Cancellation::Requested;
            active
                .permissions
                .iter()
                .filter(|(_, p)| !p.view.response_uncertain)
                .map(|(&id, p)| {
                    (
                        id,
                        p.ui_id.clone(),
                        p.describe_refusal("Cancelled before approval:"),
                    )
                })
                .collect()
        };
        for (id, ui_id, detail) in pending_ui {
            let reservation = {
                let mut state = self.lock()?;
                let Some(active) = state.phase.retained_turn_mut() else {
                    break;
                };
                if !active.permissions.contains_key(&id) {
                    continue;
                }
                match active.turn.reserve_audit(detail) {
                    Ok(res) => res,
                    Err(err) => {
                        drop(state);
                        self.reset_cancelling();
                        return Err(err);
                    }
                }
            };
            let reply = json!({
                "type": "extension_ui_response",
                "id": ui_id,
                "cancelled": true,
            });
            let rem = match remaining(&cx, deadline) {
                Ok(rem) => rem,
                Err(err) => {
                    self.release_audit(reservation);
                    self.reset_cancelling();
                    return Err(err);
                }
            };
            match self.connection.send_notification_tracked(&reply, rem).await {
                Ok(()) => {
                    let mut state = self.lock()?;
                    if let Some(active) = state.phase.retained_turn_mut() {
                        active.permissions.remove(&id);
                        active.turn.commit_reserved_refusal(reservation);
                    }
                }
                Err(err) => {
                    self.release_audit(reservation);
                    self.reset_cancelling();
                    self.record_uncertain_permission(id, &err);
                    return Err(err.error);
                }
            }
        }
        let abort_res = match remaining(&cx, deadline) {
            Ok(rem) => self.connection.request("abort", Map::new(), rem).await,
            Err(err) => Err(err),
        };
        if let Err(err) = abort_res {
            self.reset_cancelling();
            return Err(err);
        }
        {
            let mut state = self.lock()?;
            if let Some(active) = state.phase.active_mut() {
                active.cancelling = Cancellation::Written;
            }
        }
        self.signal();
        Ok(())
    }

    pub fn pending_approvals(&self) -> Result<Vec<PendingApproval>> {
        let state = self.lock()?;
        Ok(state
            .phase
            .active()
            .map(|active| {
                active
                    .permissions
                    .values()
                    .filter(|p| !p.view.response_uncertain)
                    .map(PiPermission::to_pending)
                    .collect()
            })
            .unwrap_or_default())
    }

    pub async fn resolve_approval(
        &self,
        harness_request_id: &str,
        decision: ApprovalDecision,
        reason: Option<&str>,
        cx: CallContext,
    ) -> Result<()> {
        let id: u64 = harness_request_id
            .parse()
            .map_err(|_| failure("Pi approval", "approval request id must be an integer"))?;
        let deadline = until(&cx)?;
        let _input = wait_until(
            deadline,
            self.input.lock(),
            "Pi approval",
            "input queue remains owned",
        )
        .await?;
        let (ui_id, confirmed, reservation) = {
            let mut state = self.lock()?;
            ready(&state)?;
            let active = state
                .phase
                .active_mut()
                .ok_or_else(|| failure("Pi approval", "no active turn owns this approval"))?;
            let (ui_id, confirmed, detail) = {
                let perm = active
                    .permissions
                    .get(&id)
                    .ok_or_else(|| failure("Pi approval", "approval request is not pending"))?;
                if perm.view.response_uncertain {
                    return Err(failure(
                        "Pi approval",
                        "approval delivery is already uncertain; do not replay",
                    ));
                }
                let (confirmed, detail) = match decision {
                    ApprovalDecision::Approve => (true, perm.describe_approval(reason)),
                    ApprovalDecision::Deny => {
                        let note = reason
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|n| {
                                format!("Denied by Owner ({}):", crate::acp::sanitize_summary(n))
                            })
                            .unwrap_or_else(|| "Denied by Owner:".into());
                        (false, perm.describe_refusal(&note))
                    }
                };
                (perm.ui_id.clone(), confirmed, detail)
            };
            let reservation = active.turn.reserve_audit(detail)?;
            (ui_id, confirmed, reservation)
        };
        let rem = match remaining(&cx, deadline) {
            Ok(rem) => rem,
            Err(err) => {
                self.release_audit(reservation);
                return Err(err);
            }
        };
        let reply = json!({
            "type": "extension_ui_response",
            "id": ui_id,
            "confirmed": confirmed,
        });
        match self.connection.send_notification_tracked(&reply, rem).await {
            Ok(()) => {
                let mut state = self.lock()?;
                if let Some(active) = state.phase.retained_turn_mut() {
                    active.permissions.remove(&id);
                    if confirmed {
                        active.turn.commit_reserved_approval(reservation);
                    } else {
                        active.turn.commit_reserved_refusal(reservation);
                    }
                }
                drop(state);
                self.signal();
                Ok(())
            }
            Err(err) => {
                self.release_audit(reservation);
                self.record_uncertain_permission(id, &err);
                Err(err.error)
            }
        }
    }

    fn release_audit(&self, reservation: AuditReservation) {
        if let Ok(mut state) = self.state.lock()
            && let Some(active) = state.phase.retained_turn_mut()
        {
            active.turn.release_audit(reservation);
        }
    }
    fn reset_cancelling(&self) {
        if let Ok(mut state) = self.state.lock()
            && let Some(active) = state.phase.active_mut()
            && active.cancelling == Cancellation::Requested
        {
            active.cancelling = Cancellation::None;
        }
        self.signal();
    }

    fn record_uncertain_permission(&self, id: u64, err: &OfferFailure) {
        if err.completed_bytes != Some(0) {
            if let Ok(mut state) = self.state.lock() {
                if let Some(active) = state.phase.retained_turn_mut()
                    && let Some(perm) = active.permissions.get_mut(&id)
                {
                    perm.view.response_uncertain = true;
                }
                state.phase.fail(err.error.body.clone());
            }
            self.signal();
        }
    }
}
