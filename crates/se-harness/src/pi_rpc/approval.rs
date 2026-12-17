//! Owner approval resolution and pending-approval cancellation for Pi RPC
//! sessions. Pending permissions hold a pre-reserved `AuditSlot` from admission
//! and transition through `PermissionDelivery::Delivering` before wire writes
//! so settlement waits until wire confirmation and audit commits are infallible.
use super::{
    Session,
    events::settle_active,
    failure,
    permission::{PendingPermission, PermissionDelivery},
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

enum DeliveryStart {
    Started(String),
    Skipped,
}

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
        let pending_ui: Vec<(u64, String)> = {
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
                .map(|(&id, p)| (id, p.perm.describe_refusal("Cancelled before approval:")))
                .collect()
        };
        for (id, detail) in pending_ui {
            let DeliveryStart::Started(ui_id) = self.begin_delivery(id, false, detail, false)?
            else {
                continue;
            };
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
        if self.lock()?.phase.active().is_none() {
            self.signal();
            return Ok(());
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
        let (confirmed, detail) = {
            let state = self.lock()?;
            ready(&state)?;
            let active = state
                .phase
                .active()
                .ok_or_else(|| failure("Pi approval", "no active turn owns this approval"))?;
            let entry = active
                .permissions
                .get(&id)
                .ok_or_else(|| failure("Pi approval", "approval request is not pending"))?;
            describe_decision(entry, decision, reason)
        };
        let DeliveryStart::Started(ui_id) = self.begin_delivery(id, confirmed, detail, true)?
        else {
            return Err(failure("Pi approval", "approval request is not pending"));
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

    fn begin_delivery(
        &self,
        id: u64,
        confirmed: bool,
        detail: String,
        strict: bool,
    ) -> Result<DeliveryStart> {
        let mut state = self.lock()?;
        if strict {
            ready(&state)?;
        }
        let Some(active) = state.phase.retained_turn_mut() else {
            return if strict {
                Err(failure("Pi approval", "no active turn owns this approval"))
            } else {
                Ok(DeliveryStart::Skipped)
            };
        };
        let Some(entry) = active.permissions.get_mut(&id) else {
            return if strict {
                Err(failure("Pi approval", "approval request is not pending"))
            } else {
                Ok(DeliveryStart::Skipped)
            };
        };
        let prev = std::mem::replace(&mut entry.delivery, PermissionDelivery::Uncertain);
        match prev {
            PermissionDelivery::Pending(slot) => {
                entry.delivery = PermissionDelivery::Delivering {
                    confirmed,
                    detail,
                    slot,
                };
                Ok(DeliveryStart::Started(entry.perm.ui_id.clone()))
            }
            other => {
                entry.delivery = other;
                if strict {
                    Err(failure(
                        "Pi approval",
                        "approval delivery is already uncertain; do not replay",
                    ))
                } else {
                    Ok(DeliveryStart::Skipped)
                }
            }
        }
    }

    fn finish_delivery(&self, id: u64) -> Result<()> {
        let mut state = self.lock()?;
        let deferred = if let Some(active) = state.phase.retained_turn_mut() {
            if let Some(entry) = active.permissions.remove(&id) {
                match entry.delivery {
                    PermissionDelivery::Delivering {
                        confirmed,
                        detail,
                        slot,
                    } => active.turn.commit_audit_slot(slot, confirmed, detail),
                    PermissionDelivery::Pending(slot) => active.turn.release_audit_slot(slot),
                    PermissionDelivery::Uncertain => {}
                }
            }
            if active.permissions.is_empty() {
                active.deferred_settlement.take()
            } else {
                None
            }
        } else {
            None
        };
        if let Some(aborted) = deferred {
            settle_active(&self.connection, &mut state, aborted);
        }
        drop(state);
        self.signal();
        Ok(())
    }

    fn restore_pending_delivery(&self, id: u64) {
        if let Ok(mut state) = self.state.lock() {
            let deferred = if let Some(active) = state.phase.retained_turn_mut() {
                if let Some(entry) = active.permissions.get_mut(&id) {
                    let prev =
                        std::mem::replace(&mut entry.delivery, PermissionDelivery::Uncertain);
                    entry.delivery = match prev {
                        PermissionDelivery::Delivering { slot, .. } => {
                            PermissionDelivery::Pending(slot)
                        }
                        other => other,
                    };
                }
                active.deferred_settlement.take()
            } else {
                None
            };
            if let Some(aborted) = deferred {
                settle_active(&self.connection, &mut state, aborted);
            }
        }
        self.signal();
    }

    fn handle_delivery_error(&self, id: u64, err: &OfferFailure) {
        if err.completed_bytes == Some(0) {
            self.restore_pending_delivery(id);
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            if let Some(active) = state.phase.retained_turn_mut() {
                active.deferred_settlement = None;
                if let Some(entry) = active.permissions.get_mut(&id) {
                    let prev =
                        std::mem::replace(&mut entry.delivery, PermissionDelivery::Uncertain);
                    match prev {
                        PermissionDelivery::Delivering { slot, .. }
                        | PermissionDelivery::Pending(slot) => {
                            active.turn.release_audit_slot(slot);
                        }
                        PermissionDelivery::Uncertain => {}
                    }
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

fn describe_decision(
    entry: &PendingPermission,
    decision: ApprovalDecision,
    reason: Option<&str>,
) -> (bool, String) {
    match decision {
        ApprovalDecision::Approve => (true, entry.perm.describe_approval(reason)),
        ApprovalDecision::Deny => {
            let note = reason
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|n| format!("Denied by Owner ({}):", crate::acp::sanitize_summary(n)))
                .unwrap_or_else(|| "Denied by Owner:".into());
            (false, entry.perm.describe_refusal(&note))
        }
    }
}
