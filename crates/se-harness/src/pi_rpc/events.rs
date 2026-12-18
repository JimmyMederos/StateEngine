//! Async event pump for `pi --mode rpc`: processes streaming events, turn
//! settlement, and extension-UI permission requests without blocking Tokio.
//! Never exits early on a handler error so queued frames keep draining and
//! `Session::synchronize` / `close` never deadlock.
use super::{
    Incoming, Message, auth_failure, failure,
    permission::{
        MAX_AUDIT_ENTRY_BYTES, PendingPermission, PermissionDelivery, PiMcpKind, PiPermission,
    },
    session::Session,
    state::{Cancellation, State},
    wire::is_pi_auth_error,
};
use crate::{
    CallContext,
    acp::{PermissionPolicy, PermissionRefusal},
};
use se_types::{Result, SeError};
use serde_json::{Value, json};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::sync::mpsc;

const MAX_PENDING_PERMISSIONS: usize = 32;

impl Session {
    pub(super) async fn consume(self: Arc<Self>, mut receiver: mpsc::Receiver<Incoming>) {
        let mut transport_updates = self.connection.subscribe();
        let mut transport_open = true;
        loop {
            tokio::select! {
                biased;
                maybe = receiver.recv() => {
                    let Some(incoming) = maybe else {
                        if let Ok(mut state) = self.lock() {
                            state.flush_deferred_failure(true);
                        }
                        self.mirror_transport_failure(true);
                        self.signal();
                        break;
                    };
                    let outcome = self.handle_message(incoming.message).await;
                    let terminal_queued = self
                        .connection
                        .diagnostics()
                        .ok()
                        .filter(|d| d.failure.is_some() || d.stdout_terminal)
                        .map(|d| d.events_queued);
                    if let Ok(mut state) = self.lock() {
                        state.processed = incoming.sequence;
                        if let Some(queued) = terminal_queued
                            && let Some((target, _)) = &mut state.deferred_failure
                        {
                            *target = (*target).max(queued);
                        }
                        state.flush_deferred_failure(false);
                    }
                    if let Err(err) = outcome
                        && !self.closing.load(Ordering::Acquire)
                    {
                        self.record_failure(err.body);
                    }
                    self.mirror_transport_failure(false);
                    self.signal();
                }
                changed = transport_updates.changed(), if transport_open => {
                    if changed.is_err() {
                        transport_open = false;
                    }
                    self.mirror_transport_failure(false);
                    self.signal();
                }
            }
        }
    }

    fn mirror_transport_failure(&self, drained: bool) {
        if self.closing.load(Ordering::Acquire) {
            return;
        }
        if let Ok(diag) = self.connection.diagnostics() {
            if (diag.failure.is_some() || diag.stdout_terminal)
                && let Ok(mut state) = self.state.lock()
                && let Some((target, _)) = &mut state.deferred_failure
            {
                *target = (*target).max(diag.events_queued);
            }
            if let Some(body) = diag.failure {
                let caught_up = drained
                    || self
                        .state
                        .lock()
                        .is_ok_and(|s| s.processed >= diag.events_queued);
                if caught_up {
                    self.record_failure(body);
                }
            }
        }
    }

    async fn handle_message(&self, message: Message) -> Result<()> {
        match message {
            Message::Response { .. } => Ok(()),
            Message::Event { kind, payload } => self.handle_event(&kind, &payload),
            Message::ExtensionUiRequest {
                id,
                method,
                payload,
            } => self.handle_ui_request(id, &method, &payload).await,
        }
    }

    fn handle_event(&self, kind: &str, payload: &Value) -> Result<()> {
        let mut state = self.lock()?;
        if state.phase.failure().is_some() {
            return Ok(());
        }
        match kind {
            "message_update" => {
                if let Some(usage) = payload
                    .get("message")
                    .and_then(|m| m.get("usage"))
                    .or_else(|| payload.get("usage"))
                    && let Some(ctx) = extract_context_usage(usage, state.context_window)
                {
                    state.context = Some(ctx);
                }
                if let Some(evt) = payload.get("assistantMessageEvent")
                    && evt.get("type").and_then(Value::as_str) == Some("text_delta")
                    && let Some(delta) = evt.get("delta").and_then(Value::as_str)
                    && let Some(active) = state.phase.active_mut()
                {
                    active.turn.push_text_delta(delta)?;
                }
            }
            "message_end" => {
                if let Some(msg) = payload.get("message")
                    && msg.get("role").and_then(Value::as_str) == Some("assistant")
                {
                    if let Some(usage) = msg.get("usage")
                        && let Some(ctx) = extract_context_usage(usage, state.context_window)
                    {
                        state.context = Some(ctx);
                    }
                    if let Some(active) = state.phase.active_mut() {
                        active.turn.commit_assistant_message(msg)?;
                    }
                }
            }
            "tool_execution_start" | "tool_execution_end" => {
                if let Some(active) = state.phase.active_mut() {
                    active
                        .turn
                        .record_tool(payload, kind == "tool_execution_end")?;
                }
            }
            "thinking_level_changed" => {
                if let Some(level) = payload
                    .get("level")
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty() && v.len() <= 64)
                {
                    state.current_mode = Some(level.to_owned());
                }
            }
            "agent_settled" => self.handle_agent_settled(&mut state, payload),
            "extension_error" => {
                let msg = payload
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("extension error");
                let sanitized = crate::acp::sanitize_summary(msg);
                state.phase.fail(failure("Pi extension", sanitized).body);
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_agent_settled(&self, state: &mut State, payload: &Value) {
        let aborted = payload
            .get("aborted")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        settle_active(&self.connection, state, aborted);
    }

    async fn handle_ui_request(&self, id: String, method: &str, payload: &Value) -> Result<()> {
        if matches!(
            method,
            "notify" | "setStatus" | "setWidget" | "setTitle" | "set_editor_text"
        ) {
            return Ok(());
        }
        {
            let state = self.lock()?;
            if state.phase.failure().is_some() {
                return Ok(());
            }
        }
        let ui_cx = CallContext::new(self.connection.generation(), Duration::from_secs(10));
        let title = payload
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if method != "confirm" || title != self.guard_tag {
            return self
                .send_ui_response(
                    &json!({"type": "extension_ui_response", "id": id, "cancelled": true}),
                    ui_cx,
                )
                .await;
        }
        let message = payload
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mut perm = PiPermission::from_guard_message(0, id.clone(), message);
        let ws = perm.check_workspace(&self.client, self.policy).await;
        perm.targets_truncated = ws.truncated;
        perm.prioritized_targets = ws.outside_targets;
        let decision = if ws.truncated
            && !matches!(
                self.policy,
                PermissionPolicy::NeverAsk | PermissionPolicy::Refuse
            ) {
            Err(crate::acp::permission::TRUNCATED_TARGETS_REFUSAL)
        } else {
            match perm.classify_mcp(&self.mcp_server_name) {
                PiMcpKind::OwnedStateEngine => match self.policy {
                    PermissionPolicy::Refuse => {
                        Err("Refused by non-interactive permission policy.")
                    }
                    PermissionPolicy::NeverAsk
                    | PermissionPolicy::Preset(_)
                    | PermissionPolicy::PresetWithApproval(_) => Ok(()),
                },
                PiMcpKind::DecoyStateEngine => match self.policy {
                    PermissionPolicy::NeverAsk => Ok(()),
                    PermissionPolicy::Preset(p) | PermissionPolicy::PresetWithApproval(p)
                        if p.preset == se_config::config_policy::Preset::Full =>
                    {
                        Ok(())
                    }
                    PermissionPolicy::Refuse
                    | PermissionPolicy::Preset(_)
                    | PermissionPolicy::PresetWithApproval(_) => {
                        Err("Non-owned StateEngine MCP tool requires approval or the Full preset.")
                    }
                },
                PiMcpKind::Other => self.policy.decide_with_workspace(&perm.tool, ws.check),
            }
        };
        let immediate = self.admit_permission_decision(perm, decision)?;
        self.signal();
        if let Some(confirmed) = immediate {
            self.send_ui_response(
                &json!({"type": "extension_ui_response", "id": id, "confirmed": confirmed}),
                ui_cx,
            )
            .await?;
        }
        Ok(())
    }

    async fn send_ui_response(&self, reply: &Value, ui_cx: CallContext) -> Result<()> {
        if let Err(err) = self
            .connection
            .send_notification_tracked(reply, ui_cx)
            .await
        {
            let defer = self.lock().is_ok_and(|s| s.deferred_failure.is_some())
                || self
                    .connection
                    .diagnostics()
                    .is_ok_and(|d| d.failure.is_some() || d.stdout_terminal);
            if defer {
                self.defer_failure_after_queued(err.error.body);
                return Ok(());
            }
            return Err(err.error);
        }
        Ok(())
    }

    fn admit_permission_decision(
        &self,
        mut perm: PiPermission,
        decision: std::result::Result<(), &'static str>,
    ) -> Result<Option<bool>> {
        let mut state = self.lock()?;
        if let Some(err) = state.phase.failure() {
            return Err(SeError::from(err.clone()));
        }
        let active = state.phase.active_mut().ok_or_else(|| {
            failure(
                "Pi permission",
                "permission request arrived without an active turn",
            )
        })?;
        if active
            .permissions
            .values()
            .any(|p| p.perm.ui_id == perm.ui_id)
        {
            return Err(failure(
                "Pi permission",
                "duplicate pending permission request identity",
            ));
        }
        let req_num = state
            .next_permission
            .checked_add(1)
            .ok_or_else(|| failure("Pi permission", "identity space exhausted"))?;
        state.next_permission = req_num;
        perm.view.request = req_num;
        let deferred_failure = state.deferred_failure.is_some();
        let active = state.phase.active_mut().ok_or_else(|| {
            failure(
                "Pi permission",
                "active turn settled while evaluating permission",
            )
        })?;
        let immediate_refusal = if active.cancelling != Cancellation::None {
            Some("Cancellation owns this prompt; this tool call was refused.")
        } else if deferred_failure {
            Some("Prompt failed while awaiting acknowledgement; this tool call was refused.")
        } else {
            None
        };
        if let Some(reason) = immediate_refusal {
            let refusal = perm.describe_refusal(reason);
            active.turn.record_refusal(refusal.clone())?;
            state.permission_refusal = Some(PermissionRefusal {
                request: req_num,
                reason: refusal,
            });
            return Ok(Some(false));
        }
        match decision {
            Ok(()) => Ok(Some(true)),
            Err(reason) => {
                perm.policy_reason = Some(reason);
                if !perm.targets_truncated
                    && matches!(self.policy, PermissionPolicy::PresetWithApproval(_))
                    && active.permissions.len() < MAX_PENDING_PERMISSIONS
                {
                    let slot = active.turn.reserve_audit_slot(MAX_AUDIT_ENTRY_BYTES)?;
                    active.permissions.insert(
                        req_num,
                        PendingPermission {
                            perm,
                            delivery: PermissionDelivery::Pending(slot),
                        },
                    );
                    Ok(None)
                } else {
                    let refusal = perm.describe_refusal(reason);
                    active.turn.record_refusal(refusal.clone())?;
                    state.permission_refusal = Some(PermissionRefusal {
                        request: req_num,
                        reason: refusal,
                    });
                    Ok(Some(false))
                }
            }
        }
    }
}

fn extract_context_usage(
    usage: &Value,
    context_window: Option<u64>,
) -> Option<crate::harness::context_usage::ContextUsage> {
    let input = usage.get("input").and_then(Value::as_u64)?;
    let cache_read = usage.get("cacheRead").and_then(Value::as_u64).unwrap_or(0);
    let used = input.checked_add(cache_read)?;
    let size = context_window?;
    if used == 0 || size == 0 {
        return None;
    }
    Some(crate::harness::context_usage::ContextUsage::now(
        used,
        Some(size),
    ))
}

pub(super) fn settle_active(connection: &super::Connection, state: &mut State, aborted: bool) {
    let Some(active) = state.phase.active_mut() else {
        return;
    };
    let has_unresolved = active.permissions.values().any(|entry| {
        matches!(
            entry.delivery,
            PermissionDelivery::Pending(_) | PermissionDelivery::Uncertain
        )
    });
    if has_unresolved {
        state.phase.fail(
            failure(
                "Pi settlement",
                "Pi settled while tool permission requests remained unresolved",
            )
            .body,
        );
        return;
    }
    if !active.permissions.is_empty() {
        // Every remaining entry is `Delivering`; defer settlement until the
        // in-flight wire write confirms or fails.
        active.deferred_settlement = Some(aborted);
        return;
    }
    if !aborted && let Some(err_msg) = active.turn.last_error.as_deref() {
        let sanitized = crate::acp::sanitize_summary(err_msg);
        let err = if is_pi_auth_error(err_msg) {
            auth_failure("Pi turn", sanitized)
        } else {
            failure("Pi turn", sanitized)
        };
        state.phase.fail(err.body);
        return;
    }
    if let Err(err) = active.turn.flush_stream() {
        state.phase.fail(err.body);
        return;
    }
    if let Some(active) = state.phase.take_active() {
        let stop = if aborted || active.cancelling != Cancellation::None {
            "cancelled"
        } else {
            "end_turn"
        };
        state
            .completed
            .push(active.turn.into_completed(stop.into()));
        connection.clear_live_stderr();
    }
}
