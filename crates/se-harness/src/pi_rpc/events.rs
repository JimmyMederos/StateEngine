//! Async event pump for `pi --mode rpc`: processes streaming events, turn
//! settlement, and extension-UI permission requests without blocking Tokio.
use super::{
    Incoming, Message, auth_failure, failure,
    permission::PiPermission,
    session::{Cancellation, Session, ready},
    wire::is_pi_auth_error,
};
use crate::{
    CallContext,
    acp::{PermissionPolicy, PermissionRefusal},
};
use se_types::Result;
use serde_json::{Value, json};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::sync::mpsc;

const MAX_PENDING_PERMISSIONS: usize = 32;

impl Session {
    pub(super) async fn consume(self: Arc<Self>, mut receiver: mpsc::Receiver<Incoming>) {
        while let Some(incoming) = receiver.recv().await {
            let outcome = self.handle_message(incoming.message).await;
            if let Ok(mut state) = self.lock() {
                state.processed = incoming.sequence;
            }
            if let Err(err) = outcome
                && !self.closing.load(Ordering::Acquire)
            {
                let _ = self.fail(err.body);
                break;
            }
            self.signal();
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
        if state.failure.is_some() {
            return Ok(());
        }
        match kind {
            "message_update" => {
                if let Some(usage) = payload.get("usage")
                    && let Some(ctx) = extract_context_usage(usage, state.context_window)
                {
                    state.context = Some(ctx);
                }
                if let Some(evt) = payload.get("assistantMessageEvent")
                    && evt.get("type").and_then(Value::as_str) == Some("text_delta")
                    && let Some(delta) = evt.get("delta").and_then(Value::as_str)
                    && let Some(active) = state.active.as_mut()
                {
                    active.push_text_delta(delta)?;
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
                    if let Some(active) = state.active.as_mut() {
                        active.commit_assistant_message(msg)?;
                    }
                }
            }
            "tool_execution_start" | "tool_execution_end" => {
                if let Some(active) = state.active.as_mut() {
                    active.record_tool(payload, kind == "tool_execution_end")?;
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
            "agent_settled" => {
                if !state.permissions.is_empty() {
                    state.failure = Some(
                        failure(
                            "Pi settlement",
                            "Pi settled while tool permission requests remained unresolved",
                        )
                        .body,
                    );
                    state.phase_started = None;
                    state.cancelling = Cancellation::None;
                    return Ok(());
                }
                let aborted = payload
                    .get("aborted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(active) = state.active.take() {
                    if !aborted && let Some(err_msg) = active.last_error.as_deref() {
                        let sanitized = crate::acp::sanitize_summary(err_msg);
                        let err = if is_pi_auth_error(err_msg) {
                            auth_failure("Pi turn", sanitized)
                        } else {
                            failure("Pi turn", sanitized)
                        };
                        state.phase_started = None;
                        state.cancelling = Cancellation::None;
                        state.failure = Some(err.body);
                        return Ok(());
                    }
                    let stop_reason = if aborted { "aborted" } else { "end_turn" };
                    let sealed = active.seal(stop_reason.into())?;
                    state.completed.push(sealed);
                }
                state.phase_started = None;
                state.cancelling = Cancellation::None;
                drop(state);
                self.connection.clear_live_stderr();
            }
            "extension_error" => {
                let msg = payload
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("extension error");
                let sanitized = crate::acp::sanitize_summary(msg);
                state.failure = Some(failure("Pi extension", sanitized).body);
            }
            _ => {}
        }
        Ok(())
    }

    async fn handle_ui_request(&self, id: String, method: &str, payload: &Value) -> Result<()> {
        if matches!(
            method,
            "notify" | "setStatus" | "setWidget" | "setTitle" | "set_editor_text"
        ) {
            return Ok(());
        }
        let ui_cx = CallContext::new(self.connection.generation(), Duration::from_secs(10));
        let title = payload
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if method != "confirm" || title != self.guard_tag {
            return self
                .connection
                .send_ui_response(
                    json!({"type": "extension_ui_response", "id": id, "cancelled": true}),
                    ui_cx,
                )
                .await;
        }
        self.check_permission_slot(&id)?;
        let message = payload
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mut perm = PiPermission::from_guard_message(0, id.clone(), message);
        let ws = self
            .client
            .check_tool_workspace(self.policy, &perm.tool)
            .await;
        perm.prioritized_targets = ws.outside_targets;
        let decision = self.policy.decide_with_workspace(&perm.tool, ws.check);
        let immediate = self.admit_permission_decision(perm, decision)?;
        self.signal();
        if let Some(confirmed) = immediate {
            self.connection
                .send_ui_response(
                    json!({"type": "extension_ui_response", "id": id, "confirmed": confirmed}),
                    ui_cx,
                )
                .await?;
        }
        Ok(())
    }

    fn check_permission_slot(&self, id: &str) -> Result<()> {
        let state = self.lock()?;
        ready(&state)?;
        if state.active.is_none() {
            return Err(failure(
                "Pi permission",
                "permission request arrived without an active turn",
            ));
        }
        if state.permissions.values().any(|p| p.ui_id == id) {
            return Err(failure(
                "Pi permission",
                "duplicate pending permission request identity",
            ));
        }
        Ok(())
    }

    fn admit_permission_decision(
        &self,
        mut perm: PiPermission,
        decision: std::result::Result<(), &'static str>,
    ) -> Result<Option<bool>> {
        let mut state = self.lock()?;
        ready(&state)?;
        if state.active.is_none() {
            return Err(failure(
                "Pi permission",
                "active turn settled while evaluating permission",
            ));
        }
        if state.permissions.values().any(|p| p.ui_id == perm.ui_id) {
            return Err(failure(
                "Pi permission",
                "duplicate pending permission request identity",
            ));
        }
        state.next_permission = state
            .next_permission
            .checked_add(1)
            .ok_or_else(|| failure("Pi permission", "identity space exhausted"))?;
        let req_num = state.next_permission;
        perm.view.request = req_num;
        if state.cancelling != Cancellation::None {
            let refusal =
                perm.describe_refusal("Cancellation owns this prompt; this tool call was refused.");
            if let Some(active) = state.active.as_mut() {
                active.record_refusal(refusal.clone())?;
            }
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
                if matches!(self.policy, PermissionPolicy::PresetWithApproval(_))
                    && state.permissions.len() < MAX_PENDING_PERMISSIONS
                {
                    state.permissions.insert(req_num, perm);
                    Ok(None)
                } else {
                    let refusal = perm.describe_refusal(reason);
                    if let Some(active) = state.active.as_mut() {
                        active.record_refusal(refusal.clone())?;
                    }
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
