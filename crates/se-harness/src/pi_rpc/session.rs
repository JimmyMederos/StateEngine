//! Retained Pi RPC conversation with serialized input/approval/cancel
//! boundaries, guard witness verification, replay verification, and
//! transcript path reporting for `se forget`.
use super::{
    Connection, Incoming,
    extension::normalize_thinking_level,
    failure,
    permission::PiPermission,
    state::{
        ActiveTurn, Cancellation, OpenPhase, SessionConfig, State, TurnPhase,
        parse_replay_messages, parse_state_open, ready, validate_session_file_blocking,
        verify_guard_command,
    },
    turn::PiTurn,
    wait_until,
};
use crate::{
    CallContext,
    acp::{
        ActiveProgress, CapturedMessage, CompletedTurn, Observation, OfferFailure,
        PermissionPolicy,
        client::Client,
        session::replay::{normalize_expected, same_history},
        until,
    },
    harness::binding::{ApprovalDecision, PendingApproval},
};
use se_types::{ErrorBody, Result, SeError};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    path::PathBuf,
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
    pub(super) mcp_server_name: String,
    sessions_dir: PathBuf,
    owner_wake: OnceLock<Arc<tokio::sync::Notify>>,
    provider_exit: crate::harness::ProviderExitProof,
    pub(super) client: Client,
}

impl Session {
    pub async fn retain(
        connection: Arc<Connection>,
        receiver: mpsc::Receiver<Incoming>,
        config: SessionConfig,
    ) -> Arc<Self> {
        let session = Arc::new(Self {
            connection,
            state: Mutex::new(State::default()),
            input: tokio::sync::Mutex::new(()),
            changed: watch::channel(0).0,
            pump: tokio::sync::Mutex::new(None),
            closing: AtomicBool::new(false),
            policy: config.policy,
            guard_tag: config.guard_tag,
            guard_command: config.guard_command,
            mcp_server_name: config.mcp_server_name,
            sessions_dir: config.sessions_dir,
            owner_wake: OnceLock::new(),
            provider_exit: config.provider_exit,
            client: Client::new(config.access, false),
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

    pub(super) fn record_failure(&self, body: ErrorBody) {
        if let Ok(mut state) = self.state.lock() {
            state.phase.fail(body);
        }
        self.signal();
    }

    pub fn context(&self) -> Result<Option<crate::harness::context_usage::ContextUsage>> {
        Ok(self.lock()?.context)
    }

    pub fn observe(&self) -> Result<Observation> {
        let state = self.lock()?;
        let transport = self.connection.diagnostics()?;
        let retained = state.phase.retained_turn();
        Ok(Observation {
            policy_notice: self.policy.notice(),
            permission_refusal: state.permission_refusal.clone(),
            conversation: state.open.conversation().map(str::to_owned),
            transcript_path: state.open.transcript_path(),
            active_input: retained.map(|a| a.turn.input_key.clone()),
            active_flushable: retained.map_or(0, |a| a.turn.flushable_order_len()),
            cancelling: retained.is_some_and(|a| a.cancelling != Cancellation::None),
            phase_started: state.phase.active().map(|a| a.started),
            last_event_at: transport.last_event_at,
            live_stderr_issue: transport.live_stderr_issue,
            current_mode: state.current_mode.clone(),
            permissions: retained
                .map(|a| a.permissions.values().map(|p| p.view.clone()).collect())
                .unwrap_or_default(),
            completed: state.completed.iter().map(|c| c.request).collect(),
            provisional_text: retained.map(|a| a.turn.preview()),
            failure: state.phase.failure().cloned().or(transport.failure),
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
            self.record_failure(err.body.clone());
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
                if (self.provider_exit)().await && self.connection.is_unsettled_eof() {
                    return Err(failure(
                        "Pi initialization",
                        "Pi exited before answering get_state. Verify @earendil-works/pi-coding-agent and your configured model, then retry launch.",
                    ));
                }
                return Err(err);
            }
        };
        let parsed = parse_state_open(&state_data, req.previous.as_ref().map(|(id, _)| *id))?;
        let (session_id, raw_session_file, context_window, mut thinking) = (
            parsed.session_id,
            parsed.session_file,
            parsed.context_window,
            parsed.thinking,
        );
        let sessions_dir = self.sessions_dir.clone();
        let transcript_path = wait_until(
            deadline,
            tokio::task::spawn_blocking(move || {
                validate_session_file_blocking(&sessions_dir, raw_session_file.as_deref())
            }),
            "Pi session",
            "session file validation timed out",
        )
        .await?
        .map_err(|e| failure("Pi session", format!("session file check failed: {e}")))??;
        let commands = self
            .connection
            .request("get_commands", Map::new(), remaining(cx, deadline)?)
            .await?;
        verify_guard_command(&commands, &self.guard_command)?;
        if let Some((_, expected_replay)) = req.previous {
            let replay_guard = self.connection.allow_replay_frame();
            let msgs = self
                .connection
                .request("get_messages", Map::new(), remaining(cx, deadline)?)
                .await?;
            drop(replay_guard);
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
            thinking = self
                .apply_thinking_level(raw_level, thinking, cx, deadline)
                .await?;
        }
        self.synchronize(deadline).await?;
        {
            let mut state = self.lock()?;
            ready(&state)?;
            state.context_window = context_window;
            state.current_mode = thinking;
            state.open = OpenPhase::Established {
                conversation: session_id.clone(),
                transcript_path,
            };
        }
        self.signal();
        Ok(session_id)
    }

    async fn apply_thinking_level(
        &self,
        raw_level: &str,
        current: Option<String>,
        cx: &CallContext,
        deadline: tokio::time::Instant,
    ) -> Result<Option<String>> {
        let wanted = normalize_thinking_level(raw_level)?;
        if current.as_deref() == Some(wanted) {
            return Ok(current);
        }
        let mut fields = Map::new();
        fields.insert("level".into(), Value::String(wanted.into()));
        self.connection
            .request("set_thinking_level", fields, remaining(cx, deadline)?)
            .await?;
        let refreshed = self
            .connection
            .request("get_state", Map::new(), remaining(cx, deadline)?)
            .await?;
        let observed = refreshed
            .get("thinkingLevel")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_owned);
        if observed.as_deref() != Some(wanted) {
            return Err(failure(
                "Pi thinking level",
                format!(
                    "Pi did not apply requested thinking level {wanted:?} (reported {observed:?})"
                ),
            ));
        }
        Ok(observed)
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
        if !matches!(state.phase, TurnPhase::Idle) || state.completed.len() >= 4 {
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
        state.phase = TurnPhase::Active(ActiveTurn {
            turn: PiTurn::new(id, key.to_owned(), text.to_owned())?,
            started: std::time::Instant::now(),
            permissions: BTreeMap::new(),
            cancelling: Cancellation::None,
        });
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
                    let _ = state.phase.take_active();
                    state.used_keys.remove(&key);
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
                    self.synchronize(deadline)
                        .await
                        .map_err(OfferFailure::uncertain)?;
                    let mut state = self.lock().map_err(OfferFailure::uncertain)?;
                    if let Some(active) = state.phase.take_active() {
                        state.completed.push(
                            active
                                .turn
                                .seal("end_turn".into())
                                .map_err(OfferFailure::uncertain)?,
                        );
                    }
                    drop(state);
                    self.signal();
                }
                Ok(id)
            }
            Err(err) => {
                self.record_failure(err.body.clone());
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
                .map(|(&id, p)| (id, p.ui_id.clone()))
                .collect()
        };
        for (id, ui_id) in pending_ui {
            let reply = json!({
                "type": "extension_ui_response",
                "id": ui_id,
                "cancelled": true,
            });
            let rem = match remaining(&cx, deadline) {
                Ok(rem) => rem,
                Err(err) => {
                    self.reset_cancelling();
                    return Err(err);
                }
            };
            match self.connection.send_notification_tracked(&reply, rem).await {
                Ok(()) => {
                    let mut state = self.lock()?;
                    if let Some(active) = state.phase.retained_turn_mut()
                        && let Some(perm) = active.permissions.remove(&id)
                    {
                        active
                            .turn
                            .record_refusal(perm.describe_refusal("Cancelled before approval:"))?;
                    }
                }
                Err(err) => {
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

    pub async fn finish_input(&self, cx: CallContext) -> Result<()> {
        let deadline = until(&cx)?;
        let _input = wait_until(
            deadline,
            self.input.lock(),
            "Pi input shutdown",
            "input queue remains owned",
        )
        .await?;
        self.connection
            .finish_input(remaining(&cx, deadline)?)
            .await
    }

    pub async fn drain_stream(&self, cx: &CallContext) -> Result<()> {
        let deadline = until(cx)?;
        let mut updates = self.connection.subscribe();
        loop {
            if self.connection.diagnostics()?.stdout_terminal {
                break;
            }
            wait_until(
                deadline,
                updates.changed(),
                "Pi stream drain",
                "stream did not reach EOF within deadline",
            )
            .await?
            .map_err(|_| failure("Pi stream drain", "stream watcher closed"))?;
        }
        self.synchronize(deadline).await?;
        let transport = self.connection.diagnostics()?;
        let state = self.lock()?;
        if !transport.stdout_complete && state.phase.failure().is_none() {
            return Err(transport.failure.map(SeError::from).unwrap_or_else(|| {
                failure("Pi stream drain", "stream closed before EOF settled")
            }));
        }
        Ok(())
    }

    pub(super) async fn synchronize(&self, deadline: tokio::time::Instant) -> Result<()> {
        let target = self.connection.diagnostics()?.events_queued;
        let mut updates = self.changed.subscribe();
        loop {
            if self.lock()?.processed >= target {
                return Ok(());
            }
            wait_until(
                deadline,
                updates.changed(),
                "Pi updates",
                "queued protocol events did not settle before deadline",
            )
            .await?
            .map_err(|_| failure("Pi updates", "event pump stopped before queue drained"))?;
        }
    }

    pub async fn close(&self, cx: CallContext) -> Result<()> {
        let deadline = until(&cx)?;
        self.closing.store(true, Ordering::Release);
        let mut first_err: Option<SeError> = None;
        let mut record = |res: Result<()>| {
            if let Err(err) = res
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        };
        record(
            self.client
                .close(deadline)
                .await
                .map_err(|r| failure("Pi client", r)),
        );
        record(match remaining(&cx, deadline) {
            Ok(rem) => self.connection.close(rem).await,
            Err(err) => Err(err),
        });
        record(self.synchronize(deadline).await);
        if let Some(handle) = self.pump.lock().await.take() {
            let join_res = wait_until(
                deadline,
                handle,
                "Pi pump",
                "event pump did not settle before close deadline",
            )
            .await
            .and_then(|res| res.map_err(|_| failure("Pi pump", "event pump task panicked")));
            record(join_res);
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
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
        let (ui_id, confirmed, detail) = {
            let state = self.lock()?;
            ready(&state)?;
            let active = state
                .phase
                .active()
                .ok_or_else(|| failure("Pi approval", "no active turn owns this approval"))?;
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
                        .map(|n| format!("Denied by Owner ({}):", crate::acp::sanitize_summary(n)))
                        .unwrap_or_else(|| "Denied by Owner:".into());
                    (false, perm.describe_refusal(&note))
                }
            };
            (perm.ui_id.clone(), confirmed, detail)
        };
        let reply = json!({
            "type": "extension_ui_response",
            "id": ui_id,
            "confirmed": confirmed,
        });
        match self
            .connection
            .send_notification_tracked(&reply, remaining(&cx, deadline)?)
            .await
        {
            Ok(()) => {
                let mut state = self.lock()?;
                if let Some(active) = state.phase.retained_turn_mut() {
                    active.permissions.remove(&id);
                    if confirmed {
                        active.turn.record_approval(detail)?;
                    } else {
                        active.turn.record_refusal(detail)?;
                    }
                }
                drop(state);
                self.signal();
                Ok(())
            }
            Err(err) => {
                self.record_uncertain_permission(id, &err);
                Err(err.error)
            }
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

    pub fn completed(&self, request: u64) -> Result<CompletedTurn> {
        self.lock()?
            .completed
            .iter()
            .find(|t| t.request == request)
            .cloned()
            .ok_or_else(|| failure("Pi capture", "completed turn not found"))
    }

    pub fn acknowledge(&self, request: u64) -> Result<()> {
        let mut state = self.lock()?;
        if state.completed.first().map(|t| t.request) != Some(request) {
            return Err(failure(
                "Pi capture",
                "acknowledge must name the oldest completed turn",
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
            .phase
            .retained_turn()
            .filter(|a| a.turn.input_key == input_key)
            .and_then(|a| a.turn.active_progress(from_order)))
    }

    pub fn interrupted_prefix(&self) -> Result<Option<(String, Value)>> {
        let transport = self.connection.diagnostics()?;
        let state = self.lock()?;
        let eof_settled = transport.stdout_complete
            || state.phase.failure().is_some()
            || transport.failure.is_some();
        if !transport.stdout_terminal || !eof_settled || state.processed < transport.events_queued {
            return Err(failure(
                "Pi interrupted capture",
                "complete stream drain is unproved",
            ));
        }
        Ok(state.phase.retained_turn().map(|active| {
            let mut prefix = active.turn.interrupted_prefix();
            prefix["failure"] = json!(state.phase.failure().or(transport.failure.as_ref()));
            prefix["permissions"] = json!(
                active
                    .permissions
                    .values()
                    .map(|p| &p.view)
                    .collect::<Vec<_>>()
            );
            (active.turn.input_key.clone(), prefix)
        }))
    }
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
