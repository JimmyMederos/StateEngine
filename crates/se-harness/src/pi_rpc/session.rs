//! Retained Pi RPC conversation with serialized prompt admission, guard
//! witness verification, replay verification, and Owner-mediated tool approvals.
use super::{
    Connection, Incoming, auth_failure,
    extension::{normalize_thinking_level, validate_session_id},
    failure,
    permission::PiPermission,
    turn::{PiTurn, extract_message_text},
    wait_until,
    wire::is_pi_auth_error,
};
use crate::{
    CallContext,
    acp::{
        ActiveProgress, CapturedMessage, CompletedTurn, Observation, OfferFailure,
        PermissionPolicy, PermissionRefusal, WorkspaceAccess,
        client::Client,
        session::replay::{normalize_expected, same_history},
        until,
    },
    harness::binding::{ApprovalDecision, PendingApproval},
};
use se_types::{ErrorBody, Result, SeError};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{mpsc, watch};

pub struct OpenRequest<'a> {
    pub cwd: &'a str,
    pub previous: Option<(&'a str, Vec<CapturedMessage>)>,
    pub thinking_level: Option<&'a str>,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum Cancellation {
    #[default]
    None,
    Requested,
    Written,
}

#[derive(Default)]
pub(super) enum OpenPhase {
    #[default]
    Idle,
    Opening,
    Established {
        conversation: String,
    },
}

impl OpenPhase {
    pub(super) fn conversation(&self) -> Option<&str> {
        match self {
            Self::Established { conversation } => Some(conversation.as_str()),
            Self::Idle | Self::Opening => None,
        }
    }
}

#[derive(Default)]
pub(super) struct State {
    pub permission_refusal: Option<PermissionRefusal>,
    pub current_mode: Option<String>,
    pub context_window: Option<u64>,
    pub context: Option<crate::harness::context_usage::ContextUsage>,
    pub open: OpenPhase,
    pub active: Option<PiTurn>,
    pub completed: Vec<CompletedTurn>,
    pub used_keys: BTreeSet<String>,
    pub permissions: BTreeMap<u64, PiPermission>,
    pub next_permission: u64,
    pub cancelling: Cancellation,
    pub phase_started: Option<std::time::Instant>,
    pub processed: u64,
    pub failure: Option<ErrorBody>,
}

pub struct Session {
    pub(super) connection: Arc<Connection>,
    pub(super) state: Mutex<State>,
    input: tokio::sync::Mutex<()>,
    changed: watch::Sender<u64>,
    pump: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub(super) closing: AtomicBool,
    pub(super) policy: PermissionPolicy,
    pub(super) guard_tag: String,
    guard_command: String,
    owner_wake: OnceLock<Arc<tokio::sync::Notify>>,
    provider_exit: crate::harness::ProviderExitProof,
    pub(super) client: Client,
}

impl Session {
    pub async fn retain(
        connection: Arc<Connection>,
        receiver: mpsc::Receiver<Incoming>,
        policy: PermissionPolicy,
        access: WorkspaceAccess,
        guard_tag: String,
        guard_command: String,
        provider_exit: crate::harness::ProviderExitProof,
    ) -> Arc<Self> {
        let session = Arc::new(Self {
            connection,
            state: Mutex::new(State::default()),
            input: tokio::sync::Mutex::new(()),
            changed: watch::channel(0).0,
            pump: tokio::sync::Mutex::new(None),
            closing: AtomicBool::new(false),
            policy,
            guard_tag,
            guard_command,
            owner_wake: OnceLock::new(),
            provider_exit,
            client: Client::new(access, false),
        });
        let owned = Arc::clone(&session);
        *session.pump.lock().await =
            Some(tokio::spawn(async move { owned.consume(receiver).await }));
        session
    }

    pub fn arm(&self, wake: &Arc<tokio::sync::Notify>) -> Result<()> {
        if self.owner_wake.set(wake.clone()).is_err()
            && self
                .owner_wake
                .get()
                .is_none_or(|old| !Arc::ptr_eq(old, wake))
        {
            return Err(failure("Pi wake", "the original native owner differs"));
        }
        self.notify_owner();
        Ok(())
    }

    pub(super) fn notify_owner(&self) {
        if let Some(wake) = self.owner_wake.get() {
            wake.notify_one();
        }
    }

    pub(super) fn signal(&self) {
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
        self.notify_owner();
    }

    pub(super) fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| failure("Pi session", "poisoned state"))
    }

    pub(super) fn fail(&self, body: ErrorBody) -> Result<()> {
        let mut state = self.lock()?;
        if state.failure.is_none() {
            state.failure = Some(body);
        }
        drop(state);
        self.signal();
        Ok(())
    }

    pub fn context(&self) -> Result<Option<crate::harness::context_usage::ContextUsage>> {
        Ok(self.lock()?.context)
    }

    pub fn observe(&self) -> Result<Observation> {
        let state = self.lock()?;
        let transport = self.connection.diagnostics()?;
        Ok(Observation {
            policy_notice: self.policy.notice(),
            permission_refusal: state.permission_refusal.clone(),
            conversation: state.open.conversation().map(str::to_owned),
            active_input: state.active.as_ref().map(|v| v.input_key.clone()),
            active_flushable: state.active.as_ref().map_or(0, PiTurn::flushable_order_len),
            cancelling: state.cancelling != Cancellation::None,
            phase_started: state.phase_started,
            last_event_at: transport.last_event_at,
            live_stderr_issue: transport.live_stderr_issue,
            current_mode: state.current_mode.clone(),
            permissions: state.permissions.values().map(|v| v.view.clone()).collect(),
            completed: state.completed.iter().map(|v| v.request).collect(),
            provisional_text: state.active.as_ref().map(PiTurn::preview),
            failure: state.failure.clone().or(transport.failure),
            processed: state.processed,
        })
    }

    pub async fn open(&self, req: OpenRequest<'_>, cx: CallContext) -> Result<String> {
        let deadline = until(&cx)?;
        let _input = wait_until(
            deadline,
            self.input.lock(),
            "Pi input queue",
            "admission deadline expired",
        )
        .await?;
        {
            let mut state = self.lock()?;
            ready(&state)?;
            if !matches!(state.open, OpenPhase::Idle) {
                return Err(failure("Pi session", "session open already owned"));
            }
            state.open = OpenPhase::Opening;
        }
        let outcome = self.open_inner(req, &cx, deadline).await;
        if let Err(err) = &outcome {
            let _ = self.fail(err.body.clone());
        }
        outcome
    }

    async fn open_inner(
        &self,
        req: OpenRequest<'_>,
        cx: &CallContext,
        deadline: tokio::time::Instant,
    ) -> Result<String> {
        self.client
            .bind(req.cwd, deadline)
            .await
            .map_err(|r| failure("Pi workspace", r))?;
        let state_data = match self
            .connection
            .request("get_state", Map::new(), remaining(cx, deadline)?)
            .await
        {
            Ok(data) => data,
            Err(err) => {
                if (self.provider_exit)().await
                    && err
                        .body
                        .message()
                        .contains("protocol EOF; unsettled requests")
                {
                    return Err(failure(
                        "Pi initialization",
                        "Pi exited before answering get_state. Verify @earendil-works/pi-coding-agent and your configured model, then retry launch.",
                    ));
                }
                return Err(err);
            }
        };
        let (session_id, context_window, mut thinking) =
            parse_state_open(&state_data, req.previous.as_ref().map(|(id, _)| *id))?;
        let commands = self
            .connection
            .request("get_commands", Map::new(), remaining(cx, deadline)?)
            .await?;
        verify_guard_command(&commands, &self.guard_command)?;
        if let Some((_, expected_replay)) = req.previous {
            let _replay_guard = self.connection.allow_replay_frame();
            let msgs = self
                .connection
                .request("get_messages", Map::new(), remaining(cx, deadline)?)
                .await?;
            drop(_replay_guard);
            if !same_history(
                &normalize_expected(expected_replay),
                &parse_replay_messages(&msgs)?,
            ) {
                return Err(failure(
                    "Pi resume",
                    "resumed Pi session history does not match StateEngine's latest captured exchange",
                ));
            }
        }
        if let Some(raw_level) = req.thinking_level {
            let wanted = normalize_thinking_level(raw_level)?;
            if thinking.as_deref() != Some(wanted) {
                let mut fields = Map::new();
                fields.insert("level".into(), Value::String(wanted.into()));
                self.connection
                    .request("set_thinking_level", fields, remaining(cx, deadline)?)
                    .await?;
                let refreshed = self
                    .connection
                    .request("get_state", Map::new(), remaining(cx, deadline)?)
                    .await?;
                thinking = refreshed
                    .get("thinkingLevel")
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned);
                if thinking.as_deref() != Some(wanted) {
                    return Err(failure(
                        "Pi thinking level",
                        format!(
                            "Pi did not apply requested thinking level {wanted:?} (reported {thinking:?})"
                        ),
                    ));
                }
            }
        }
        self.synchronize(deadline).await?;
        {
            let mut state = self.lock()?;
            ready(&state)?;
            state.context_window = context_window;
            state.current_mode = thinking;
            state.open = OpenPhase::Established {
                conversation: session_id.clone(),
            };
        }
        self.signal();
        Ok(session_id)
    }

    pub async fn prompt(&self, key: String, text: String, cx: CallContext) -> Result<u64> {
        self.prompt_tracked(key, text, cx)
            .await
            .map_err(|e| e.error)
    }

    fn admit_prompt(&self, key: &str, text: &str) -> Result<u64> {
        let mut state = self.lock()?;
        ready(&state)?;
        if state.open.conversation().is_none() {
            return Err(failure("Pi prompt", "session is not open"));
        }
        if state.active.is_some()
            || state.cancelling != Cancellation::None
            || state.completed.len() >= 4
            || !state.permissions.is_empty()
        {
            return Err(failure(
                "Pi input",
                "prior input, capture, or permission remains unsettled",
            ));
        }
        if state.used_keys.contains(key) {
            return Err(failure("Pi input", "duplicate input key"));
        }
        if state.used_keys.len() >= 4096 {
            return Err(failure(
                "Pi input",
                "the connection's 4096-input budget is exhausted; stop and resume on a fresh connection",
            ));
        }
        let id = self.connection.next_id();
        state.used_keys.insert(key.to_owned());
        state.active = Some(PiTurn::new(id, key.to_owned(), text.to_owned())?);
        state.phase_started = Some(std::time::Instant::now());
        state.permission_refusal = None;
        Ok(id)
    }

    pub async fn prompt_tracked(
        &self,
        key: String,
        text: String,
        cx: CallContext,
    ) -> std::result::Result<u64, OfferFailure> {
        let unsent = |error| OfferFailure {
            error,
            completed_bytes: Some(0),
        };
        let deadline = until(&cx).map_err(unsent)?;
        let _input = wait_until(
            deadline,
            self.input.lock(),
            "Pi input queue",
            "admission deadline expired",
        )
        .await
        .map_err(unsent)?;
        let id = self.admit_prompt(&key, &text).map_err(unsent)?;
        self.signal();
        let mut fields = Map::new();
        fields.insert("message".into(), Value::String(text));
        let rx = match self
            .connection
            .send_tracked_with_id(
                id,
                "prompt",
                fields,
                remaining(&cx, deadline).map_err(unsent)?,
            )
            .await
        {
            Ok(rx) => rx,
            Err(err) => {
                if err.completed_bytes == Some(0)
                    && let Ok(mut state) = self.lock()
                {
                    state.active = None;
                    state.used_keys.remove(&key);
                    state.phase_started = None;
                }
                return Err(err);
            }
        };
        let outcome = wait_until(
            deadline,
            rx,
            "Pi prompt",
            "timed out awaiting prompt acknowledgement",
        )
        .await
        .and_then(|r| {
            r.unwrap_or_else(|_| Err(failure("Pi prompt", "connection closed before prompt ack")))
        });
        match outcome {
            Ok(data) => {
                if data.get("disposition").and_then(Value::as_str) == Some("handled") {
                    let mut state = self.lock().map_err(OfferFailure::uncertain)?;
                    if let Some(turn) = state.active.take() {
                        state.completed.push(
                            turn.seal("end_turn".into())
                                .map_err(OfferFailure::uncertain)?,
                        );
                        state.phase_started = None;
                    }
                    drop(state);
                    self.signal();
                }
                Ok(id)
            }
            Err(err) => {
                if let Ok(mut state) = self.lock() {
                    state.active = None;
                    state.phase_started = None;
                }
                let err = if is_pi_auth_error(&err.body.message()) {
                    auth_failure("Pi prompt", err.body.message())
                } else {
                    err
                };
                let _ = self.fail(err.body.clone());
                Err(OfferFailure::uncertain(err))
            }
        }
    }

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
            if state.active.is_none() {
                return Ok(());
            }
            if state.cancelling != Cancellation::None {
                return Err(failure(
                    "Pi cancellation",
                    "original cancellation remains owned; observe its outcome without replay",
                ));
            }
            state.cancelling = Cancellation::Requested;
            state
                .permissions
                .iter()
                .map(|(req, p)| (*req, p.ui_id.clone()))
                .collect()
        };
        self.signal();
        for (req, ui_id) in pending_ui {
            self.connection
                .send_ui_response(
                    json!({"type": "extension_ui_response", "id": ui_id, "cancelled": true}),
                    remaining(&cx, deadline)?,
                )
                .await?;
            self.lock()?.permissions.remove(&req);
        }
        self.connection
            .request("abort", Map::new(), remaining(&cx, deadline)?)
            .await?;
        let mut state = self.lock()?;
        state.cancelling = if state.active.is_some() {
            Cancellation::Written
        } else {
            Cancellation::None
        };
        drop(state);
        self.signal();
        Ok(())
    }

    pub async fn finish_input(&self, cx: CallContext) -> Result<()> {
        self.connection.finish_input(cx).await
    }

    pub async fn drain_stream(&self, cx: &CallContext) -> Result<()> {
        let deadline = until(cx)?;
        let mut changed = self.connection.subscribe();
        loop {
            let obs = self.connection.diagnostics()?;
            if obs.stdout_terminal {
                self.synchronize(deadline).await?;
                if !obs.stdout_complete {
                    return self.fail(
                        failure("Pi capture", "stdout did not reach a complete protocol EOF").body,
                    );
                }
                return Ok(());
            }
            wait_until(
                deadline,
                changed.changed(),
                "Pi drain",
                "stdout still owned after wait bound",
            )
            .await?
            .map_err(|_| failure("Pi drain", "stream observation closed"))?;
        }
    }

    pub async fn close(&self, cx: CallContext) -> Result<()> {
        let deadline = until(&cx)?;
        let now = tokio::time::Instant::now();
        let client_close = self
            .client
            .close(now + deadline.saturating_duration_since(now) / 2)
            .await;
        let transport_close = self.finish_transport_close(cx, deadline).await;
        match (client_close, transport_close) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(reason), Ok(())) => Err(failure("Pi close", reason)),
            (Ok(()), Err(err)) => Err(err),
            (Err(reason), Err(err)) => Err(failure(
                "Pi close",
                format!("{err}; client cleanup also failed: {reason}"),
            )),
        }
    }

    async fn finish_transport_close(
        &self,
        cx: CallContext,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        self.connection.close(remaining(&cx, deadline)?).await?;
        self.synchronize(deadline).await?;
        self.closing.store(true, Ordering::Release);
        self.signal();
        let mut pump = wait_until(
            deadline,
            self.pump.lock(),
            "Pi close",
            "update-task join remains busy",
        )
        .await?;
        if let Some(task) = pump.as_mut() {
            wait_until(deadline, task, "Pi close", "update task remains retained")
                .await?
                .map_err(|_| failure("Pi close", "update task panicked"))?;
        }
        *pump = None;
        Ok(())
    }

    async fn synchronize(&self, deadline: tokio::time::Instant) -> Result<()> {
        let target = self.connection.diagnostics()?.events_queued;
        let mut changed = self.changed.subscribe();
        while self.lock()?.processed < target {
            wait_until(
                deadline,
                changed.changed(),
                "Pi updates",
                "queued updates remain unprocessed",
            )
            .await?
            .map_err(|_| failure("Pi updates", "observer closed"))?;
        }
        Ok(())
    }

    pub fn pending_approvals(&self) -> Result<Vec<PendingApproval>> {
        Ok(self
            .lock()?
            .permissions
            .values()
            .map(PiPermission::to_pending)
            .collect())
    }

    pub async fn resolve_approval(
        &self,
        harness_request_id: &str,
        decision: ApprovalDecision,
        reason: Option<&str>,
        cx: CallContext,
    ) -> Result<()> {
        let req_num = harness_request_id
            .parse::<u64>()
            .map_err(|_| failure("Pi approval", "approval request id must be numeric"))?;
        let (ui_id, approved) = {
            let mut state = self.lock()?;
            ready(&state)?;
            let perm = state
                .permissions
                .remove(&req_num)
                .ok_or_else(|| failure("Pi approval", "approval request is no longer pending"))?;
            let (approved, audit) = match decision {
                ApprovalDecision::Approve => (true, perm.describe_approval(reason)),
                ApprovalDecision::Deny => {
                    let msg = reason
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("Denied by Owner.");
                    (false, perm.describe_refusal(msg))
                }
            };
            if let Some(active) = state.active.as_mut() {
                if approved {
                    active.record_approval(audit)?;
                } else {
                    active.record_refusal(audit.clone())?;
                    state.permission_refusal = Some(PermissionRefusal {
                        request: req_num,
                        reason: audit,
                    });
                }
            }
            (perm.ui_id, approved)
        };
        self.signal();
        self.connection
            .send_ui_response(
                json!({"type": "extension_ui_response", "id": ui_id, "confirmed": approved}),
                cx,
            )
            .await
    }

    pub fn completed(&self, request: u64) -> Result<CompletedTurn> {
        self.lock()?
            .completed
            .iter()
            .find(|t| t.request == request)
            .cloned()
            .ok_or_else(|| failure("Pi capture", "completed turn is absent"))
    }

    pub fn acknowledge(&self, request: u64) -> Result<()> {
        let mut state = self.lock()?;
        if state.completed.first().is_none_or(|v| v.request != request) {
            return Err(failure(
                "Pi capture",
                "acknowledge only the original first completed turn",
            ));
        }
        state.completed.remove(0);
        drop(state);
        self.signal();
        Ok(())
    }

    pub fn discard_after_capture_opt_out(&self, request: u64) -> Result<()> {
        self.acknowledge(request)
    }

    pub fn active_progress(
        &self,
        input_key: &str,
        from_order: usize,
    ) -> Result<Option<ActiveProgress>> {
        let state = self.lock()?;
        Ok(state
            .active
            .as_ref()
            .filter(|a| a.input_key == input_key)
            .and_then(|a| a.active_progress(from_order)))
    }

    pub fn interrupted_prefix(&self) -> Result<Option<(String, Value)>> {
        let transport = self.connection.diagnostics()?;
        let state = self.lock()?;
        let eof_settled = transport.stdout_complete || state.failure.is_some();
        if !transport.stdout_terminal || !eof_settled || state.processed < transport.events_queued {
            return Err(failure(
                "Pi interrupted capture",
                "complete stream drain is unproved",
            ));
        }
        Ok(state.active.as_ref().map(|turn| {
            let mut prefix = turn.interrupted_prefix();
            prefix["failure"] = json!(state.failure.as_ref().or(transport.failure.as_ref()));
            prefix["permissions"] = json!(
                state
                    .permissions
                    .values()
                    .map(|p| &p.view)
                    .collect::<Vec<_>>()
            );
            (turn.input_key.clone(), prefix)
        }))
    }
}

pub(super) fn ready(state: &State) -> Result<()> {
    state
        .failure
        .as_ref()
        .map_or(Ok(()), |b| Err(SeError::from(b.clone())))
}

fn remaining(cx: &CallContext, deadline: tokio::time::Instant) -> Result<CallContext> {
    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
    if left.is_zero() {
        return Err(failure("Pi RPC timeout", "call deadline expired"));
    }
    Ok(CallContext {
        generation: cx.generation,
        timeout: left,
        cancellation: cx.cancellation.clone(),
    })
}

fn verify_guard_command(commands_data: &Value, expected: &str) -> Result<()> {
    let found = commands_data
        .get("commands")
        .and_then(Value::as_array)
        .is_some_and(|list| {
            list.iter().any(|entry| {
                entry.get("name").and_then(Value::as_str) == Some(expected)
                    && entry.get("source").and_then(Value::as_str) == Some("extension")
            })
        });
    if !found {
        return Err(failure(
            "Pi guard",
            "Pi did not register StateEngine's permission guard extension; verify @earendil-works/pi-coding-agent supports extensions and built-in MCP",
        ));
    }
    Ok(())
}

fn parse_state_open(
    state_data: &Value,
    expected_id: Option<&str>,
) -> Result<(String, Option<u64>, Option<String>)> {
    let raw_id = state_data
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| failure("Pi session", "get_state omitted sessionId"))?;
    let session_id = validate_session_id(raw_id)?.to_owned();
    if let Some(expected) = expected_id
        && session_id != expected
    {
        return Err(failure(
            "Pi resume",
            format!("resumed session {session_id:?} differs from saved {expected:?}"),
        ));
    }
    let model = state_data
        .get("model")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            auth_failure(
                "Pi model",
                "no model is configured for Pi (missing provider credentials or login)",
            )
        })?;
    let provider = model
        .get("provider")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let model_id = model.get("id").and_then(Value::as_str).unwrap_or("unknown");
    if provider.is_empty()
        || model_id.is_empty()
        || provider.eq_ignore_ascii_case("unknown")
        || model_id.eq_ignore_ascii_case("unknown")
    {
        return Err(auth_failure(
            "Pi authentication",
            "Pi started with no configured provider model or API key",
        ));
    }
    let context_window = model
        .get("contextWindow")
        .and_then(Value::as_u64)
        .filter(|&w| w > 0);
    let thinking = state_data
        .get("thinkingLevel")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    Ok((session_id, context_window, thinking))
}

fn parse_replay_messages(data: &Value) -> Result<Vec<CapturedMessage>> {
    let items = data
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| failure("Pi resume", "get_messages omitted messages array"))?;
    let mut out = Vec::new();
    for msg in items {
        let role = match msg.get("role").and_then(Value::as_str) {
            Some("user") => "user",
            Some("assistant") => "assistant",
            _ => continue,
        };
        let text = extract_message_text(msg);
        if !text.trim().is_empty() {
            out.push(CapturedMessage {
                role: role.into(),
                text,
            });
        }
    }
    Ok(out)
}
