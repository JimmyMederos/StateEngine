//! Owner approval resolution and pending-approval cancellation for Pi RPC
//! sessions. Pending permissions hold a pre-reserved `AuditSlot` from admission
//! and transition through `PermissionDelivery::Delivering` before wire writes
//! so fast Pi settlement cannot race approval removal and audit commits are
//! infallible.
use super::{
    Session, failure,
    permission::PermissionDelivery,
    session::remaining,
    state::{Cancellation, ready},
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
                .filter(|(_, p)| matches!(p.delivery, PermissionDelivery::Pending(_)))
                .map(|(&id, p)| {
                    (
                        id,
                        p.perm.ui_id.clone(),
                        p.perm.describe_refusal("Cancelled before approval:"),
                    )
                })
                .collect()
        };
        for (id, ui_id, detail) in pending_ui {
            if !self.begin_delivery(id, false, detail)? {
                continue;
            }
            let reply = json!({
                "type": "extension_ui_response",
                "id": ui_id,
                "cancelled": true,
            });
            let rem = match remaining(&cx, deadline) {
                Ok(rem) => rem,
                Err(err) => {
                    self.restore_pending_delivery(id);
                    self.reset_cancelling();
                    return Err(err);
                }
            };
            match self.connection.send_notification_tracked(&reply, rem).await {
                Ok(()) => self.finish_delivery(id)?,
                Err(err) => {
                    self.handle_delivery_error(id, &err);
                    self.reset_cancelling();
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
                    .filter(|p| matches!(p.delivery, PermissionDelivery::Pending(_)))
                    .map(|p| p.perm.to_pending())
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
        let (ui_id, confirmed) = {
            let mut state = self.lock()?;
            ready(&state)?;
            let active = state
                .phase
                .active_mut()
                .ok_or_else(|| failure("Pi approval", "no active turn owns this approval"))?;
            let entry = active
                .permissions
                .get_mut(&id)
                .ok_or_else(|| failure("Pi approval", "approval request is not pending"))?;
            let (confirmed, detail) = match decision {
                ApprovalDecision::Approve => (true, entry.perm.describe_approval(reason)),
                ApprovalDecision::Deny => {
                    let note = reason
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|n| format!("Denied by Owner ({}):", crate::acp::sanitize_summary(n)))
                        .unwrap_or_else(|| "Denied by Owner:".into());
                    (false, entry.perm.describe_refusal(&note))
                }
            };
            let prev = std::mem::replace(&mut entry.delivery, PermissionDelivery::Uncertain);
            match prev {
                PermissionDelivery::Pending(slot) => {
                    entry.delivery = PermissionDelivery::Delivering {
                        confirmed,
                        detail,
                        slot,
                    };
                }
                other => {
                    entry.delivery = other;
                    return Err(failure(
                        "Pi approval",
                        "approval delivery is already uncertain; do not replay",
                    ));
                }
            }
            (entry.perm.ui_id.clone(), confirmed)
        };
        let rem = match remaining(&cx, deadline) {
            Ok(rem) => rem,
            Err(err) => {
                self.restore_pending_delivery(id);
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
                self.finish_delivery(id)?;
                self.signal();
                Ok(())
            }
            Err(err) => {
                self.handle_delivery_error(id, &err);
                Err(err.error)
            }
        }
    }

    fn begin_delivery(&self, id: u64, confirmed: bool, detail: String) -> Result<bool> {
        let mut state = self.lock()?;
        let Some(active) = state.phase.retained_turn_mut() else {
            return Ok(false);
        };
        let Some(entry) = active.permissions.get_mut(&id) else {
            return Ok(false);
        };
        let prev = std::mem::replace(&mut entry.delivery, PermissionDelivery::Uncertain);
        match prev {
            PermissionDelivery::Pending(slot) => {
                entry.delivery = PermissionDelivery::Delivering {
                    confirmed,
                    detail,
                    slot,
                };
                Ok(true)
            }
            other => {
                entry.delivery = other;
                Ok(false)
            }
        }
    }

    fn finish_delivery(&self, id: u64) -> Result<()> {
        let mut state = self.lock()?;
        if let Some(active) = state.phase.retained_turn_mut()
            && let Some(entry) = active.permissions.remove(&id)
            && let PermissionDelivery::Delivering {
                confirmed,
                detail,
                slot,
            } = entry.delivery
        {
            active.turn.commit_audit_slot(slot, confirmed, detail);
        }
        Ok(())
    }

    fn restore_pending_delivery(&self, id: u64) {
        if let Ok(mut state) = self.state.lock()
            && let Some(active) = state.phase.retained_turn_mut()
            && let Some(entry) = active.permissions.get_mut(&id)
        {
            let prev = std::mem::replace(&mut entry.delivery, PermissionDelivery::Uncertain);
            entry.delivery = match prev {
                PermissionDelivery::Delivering { slot, .. } => PermissionDelivery::Pending(slot),
                other => other,
            };
        }
    }

    fn handle_delivery_error(&self, id: u64, err: &OfferFailure) {
        if err.completed_bytes == Some(0) {
            self.restore_pending_delivery(id);
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            if let Some(active) = state.phase.retained_turn_mut()
                && let Some(entry) = active.permissions.get_mut(&id)
            {
                entry.perm.view.response_uncertain = true;
                let prev = std::mem::replace(&mut entry.delivery, PermissionDelivery::Uncertain);
                if let PermissionDelivery::Delivering { slot, .. } = prev {
                    active.turn.release_audit_slot(slot);
                }
            }
            state.phase.fail(err.error.body.clone());
        }
        self.signal();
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
}
