//! One retained ACP conversation with a serialized input boundary and an owned
//! update pump. Replayed history never enters the new-turn capture queue.
mod approvals;
mod durability;
mod events;
mod forms;
mod mode;
pub(crate) mod replay;
mod setup;
use super::{
    Connection, Incoming, Message, OfferFailure,
    client::{Client, Refusal},
    config_options::{
        ManualApprovalKind, ManualApprovalSlot, ManualPermissionsPolicy, SelectOptionSlot,
        SelectedModel,
    },
    failure,
    permission::{
        Permission, PermissionPolicy, PermissionRefusal, PermissionView, WorkspaceAccess,
    },
    turn::{ActiveProgress, CapturedMessage, CompletedTurn, Turn, text},
    valid_id,
    wire::PromptErrorState,
};
use crate::CallContext;
use replay::{ExpectedHistory, append, normalize_expected, same_history};
use se_types::{ErrorBody, Result, SeError};
use serde_json::{Value, json};
pub use setup::{OpenAuth, OpenRequest};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{mpsc, watch};

/// Owns protocol state only. The coordinator still owns native containment,
/// the durable input journal and canonical capture/readback.
pub struct Session {
    connection: Arc<Connection>,
    state: Mutex<State>,
    input: tokio::sync::Mutex<()>,
    changed: watch::Sender<u64>,
    pump: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    closing: AtomicBool,
    policy: PermissionPolicy,
    owner_wake: OnceLock<Arc<tokio::sync::Notify>>,
    provider_exit: crate::harness::ProviderExitProof,
    client: Client,
}
#[derive(Clone)]
pub struct Observation {
    pub policy_notice: &'static str,
    pub permission_refusal: Option<PermissionRefusal>,
    pub conversation: Option<String>,
    pub transcript_path: Option<se_types::NativePath>,
    pub active_input: Option<String>,
    pub active_flushable: usize,
    pub cancelling: bool,
    pub phase_started: Option<std::time::Instant>,
    pub last_event_at: Option<std::time::Instant>,
    pub live_stderr_issue: Option<crate::harness::failure_class::FailureCategory>,
    pub current_mode: Option<String>,
    pub permissions: Vec<PermissionView>,
    /// Whether a form still waits for an answer or for that answer to be written.
    pub form_open: bool,
    pub completed: Vec<u64>,
    pub autonomous_pending: bool,
    pub last_prompt_error: Option<PromptErrorState>,
    pub provisional_text: Option<super::turn::ProvisionalText>,
    pub failure: Option<ErrorBody>,
    pub processed: u64,
}
#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum Handshake {
    #[default]
    Idle,
    Initializing,
    Initialized,
}
#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum Cancellation {
    #[default]
    None,
    Requested,
    Written,
}
#[derive(Default)]
enum OpenPhase {
    #[default]
    Idle,
    Opening {
        provisional_conversation: Option<String>,
        loading: Option<ExpectedHistory>,
        auth_retry_allowed: bool,
    },
    Established {
        conversation: String,
    },
}

impl OpenPhase {
    fn conversation(&self) -> Option<&str> {
        match self {
            Self::Established { conversation } => Some(conversation.as_str()),
            Self::Idle | Self::Opening { .. } => None,
        }
    }
    fn expected_session(&self) -> Option<&str> {
        match self {
            Self::Established { conversation } => Some(conversation.as_str()),
            Self::Opening {
                provisional_conversation,
                ..
            } => provisional_conversation.as_deref(),
            Self::Idle => None,
        }
    }
}

#[derive(Default)]
enum ModePolicy {
    #[default]
    Unconstrained,
    Switching {
        target: String,
        saw_mismatch: Option<String>,
    },
    Enforced {
        required: String,
    },
}

#[derive(Default)]
struct State {
    permission_refusal: Option<PermissionRefusal>,
    handshake: Handshake,
    agent_name: Option<String>,
    configured_manual: Option<ManualApprovalKind>,
    configured_antigravity: bool,
    allow_permission_bypass: bool,
    auth_remedy: Option<&'static str>,
    auth_methods: Vec<String>,
    mode_policy: ModePolicy,
    current_mode: Option<String>,
    available_modes: Option<Vec<String>>,
    mode_mirror: Option<mode::ActiveModeMirror>,
    duplicate_mode_option: bool,
    manual_approval: ManualApprovalSlot,
    manual_permissions: ManualPermissionsPolicy,
    attached_stateengine_server: Option<String>,
    thought_level: SelectOptionSlot,
    model_option: SelectOptionSlot,
    selected_model: Option<SelectedModel>,
    context: Option<crate::harness::context_usage::ContextUsage>,
    capabilities: Value,
    open: OpenPhase,
    replay: Vec<CapturedMessage>,
    replay_bytes: usize,
    active: Option<Turn>,
    autonomous: Option<Turn>,
    next_autonomous: u64,
    carried_tools: durability::CarriedTools,
    completed: Vec<CompletedTurn>,
    last_prompt_error: Option<PromptErrorState>,
    prompt_errors: VecDeque<PromptErrorState>,
    used_keys: BTreeSet<String>,
    permissions: BTreeMap<u64, Permission>,
    forms: forms::Forms,
    next_permission: u64,
    cancelling: Cancellation,
    phase_started: Option<std::time::Instant>,
    processed: u64,
    failure: Option<ErrorBody>,
}
impl Session {
    pub async fn retain(
        connection: Arc<Connection>,
        receiver: mpsc::Receiver<Incoming>,
        policy: PermissionPolicy,
        access: WorkspaceAccess,
        provider_exit: crate::harness::ProviderExitProof,
    ) -> Arc<Self> {
        Self::retain_with_capabilities(connection, receiver, policy, access, false, provider_exit)
            .await
    }

    pub async fn retain_with_capabilities(
        connection: Arc<Connection>,
        receiver: mpsc::Receiver<Incoming>,
        policy: PermissionPolicy,
        access: WorkspaceAccess,
        allow_terminal: bool,
        provider_exit: crate::harness::ProviderExitProof,
    ) -> Arc<Self> {
        let initial_state = State {
            allow_permission_bypass: matches!(policy, PermissionPolicy::NeverAsk),
            ..State::default()
        };
        let session = Arc::new(Self {
            connection,
            state: Mutex::new(initial_state),
            input: tokio::sync::Mutex::new(()),
            changed: watch::channel(0).0,
            pump: tokio::sync::Mutex::new(None),
            closing: AtomicBool::new(false),
            policy,
            owner_wake: OnceLock::new(),
            provider_exit,
            client: Client::new(access, allow_terminal),
        });
        let owned = session.clone();
        *session.pump.lock().await = Some(tokio::spawn(async move {
            owned.consume(receiver).await;
        }));
        session
    }
    /// Coalesce terminal/permission/failure updates into the native owner's wake.
    pub fn arm(&self, wake: &Arc<tokio::sync::Notify>) -> Result<()> {
        if self.owner_wake.set(wake.clone()).is_err()
            && self
                .owner_wake
                .get()
                .is_none_or(|old| !Arc::ptr_eq(old, wake))
        {
            return Err(failure("ACP wake", "the original native owner differs"));
        }
        self.notify_owner();
        Ok(())
    }
    fn notify_owner(&self) {
        if let Some(wake) = self.owner_wake.get() {
            wake.notify_one();
        }
    }
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
    pub fn supports_http_mcp(&self, unadvertised: bool) -> Result<bool> {
        let state = self.lock()?;
        ready(&state)?;
        Ok(http_mcp_allowed(&state, unadvertised))
    }
    pub fn auth_methods(&self) -> Result<Vec<String>> {
        let state = self.lock()?;
        ready(&state)?;
        Ok(state.auth_methods.clone())
    }
    fn set_configured_manual(&self, kind: ManualApprovalKind) -> Result<()> {
        let mut state = self.lock()?;
        ready(&state)?;
        state.configured_manual = Some(kind);
        Ok(())
    }
    pub fn mark_configured_copilot(&self) -> Result<()> {
        self.set_configured_manual(ManualApprovalKind::CopilotAllowAll)
    }
    pub fn mark_configured_cline(&self) -> Result<()> {
        self.set_configured_manual(ManualApprovalKind::ClineAutoApprove)
    }
    pub fn mark_configured_amp(&self) -> Result<()> {
        self.set_configured_manual(ManualApprovalKind::AmpLocalDefault)
    }
    pub fn mark_configured_antigravity(&self) -> Result<()> {
        let mut state = self.lock()?;
        ready(&state)?;
        state.configured_antigravity = true;
        Ok(())
    }

    pub fn set_auth_remedy(&self, remedy: &'static str) -> Result<()> {
        let mut state = self.lock()?;
        ready(&state)?;
        state.auth_remedy = Some(remedy);
        Ok(())
    }

    /// The latest `usage_update`, without copying the rest of the observation.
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
            transcript_path: None,
            active_input: state.active.as_ref().map(|v| v.input_key.clone()),
            active_flushable: state.active.as_ref().map_or(0, Turn::flushable_order_len),
            cancelling: state.cancelling != Cancellation::None,
            phase_started: state.phase_started,
            last_event_at: transport.last_event_at,
            live_stderr_issue: transport.live_stderr_issue,
            current_mode: state.current_mode.clone(),
            permissions: state.permissions.values().map(|v| v.view.clone()).collect(),
            form_open: !state.forms.is_empty(),
            completed: state.completed.iter().map(|v| v.request).collect(),
            autonomous_pending: state.autonomous.as_ref().is_some_and(Turn::has_items),
            last_prompt_error: state.last_prompt_error.clone(),
            provisional_text: state.active.as_ref().map(Turn::preview),
            failure: state.failure.clone().or(transport.failure),
            processed: state.processed,
        })
    }
    pub fn live_idle(&self) -> crate::harness::binding::LiveIdle {
        use crate::harness::binding::LiveIdle;
        if self.closing.load(Ordering::Acquire) {
            return LiveIdle::Uncertain("ACP session is closing");
        }
        let Ok(state) = self.lock() else {
            return LiveIdle::Uncertain("ACP session state is unreadable");
        };
        let Ok(transport) = self.connection.diagnostics() else {
            return LiveIdle::Uncertain("ACP transport diagnostics are unreadable");
        };
        if state.failure.is_some() || transport.failure.is_some() {
            return LiveIdle::Uncertain("ACP session stream reported a failure");
        }
        if state.open.conversation().is_none() {
            return LiveIdle::Uncertain("ACP conversation is not established");
        }
        if !state.permissions.is_empty() {
            return LiveIdle::AtWork("pending tool approval awaits a decision");
        }
        if !state.forms.is_empty() {
            return LiveIdle::AtWork("pending elicitation form awaits a response");
        }
        if state.active.is_some() {
            return LiveIdle::AtWork("active turn in progress");
        }
        if state.cancelling != Cancellation::None {
            return LiveIdle::AtWork("turn cancellation is in progress");
        }
        if state.autonomous.is_some() {
            return LiveIdle::AtWork("autonomous turn activity is in progress");
        }
        if state.carried_tools.has_open() {
            return LiveIdle::AtWork("unsettled tool call is still open");
        }
        LiveIdle::Idle
    }
    pub async fn initialize(&self, cx: CallContext) -> Result<()> {
        let until = super::connection::until(&cx)?;
        let _input = self
            .lock_input(
                until,
                "ACP input queue",
                "original admission deadline expired",
            )
            .await?;
        {
            let mut state = self.lock()?;
            ready(&state)?;
            if state.handshake != Handshake::Idle {
                return Err(failure(
                    "ACP initialization",
                    "original handshake already owned; do not replay",
                ));
            }
            state.handshake = Handshake::Initializing;
        }
        let handshake = self
            .connection
            .request(
                "initialize",
                json!({"protocolVersion":1,
                    "clientInfo":{"name":"stateengine","version":env!("CARGO_PKG_VERSION")},
                    "clientCapabilities":forms::advertise(self.policy, self.client.capabilities())}),
                remaining(&cx, until)?,
            )
            .await;
        if handshake.is_err() && (self.provider_exit)().await {
            return Err(failure(
                "ACP initialization",
                "The provider exited before answering the protocol handshake. Its native entrypoint may have failed to start, often from a broken or incomplete first-run install or dependency setup. Reinstall or repair the harness, then retry launch with the same selection.",
            ));
        }
        handshake?;
        self.synchronize(until).await?;
        ready(&*self.lock()?)?;
        Ok(())
    }
    /// Offers one input once. The request ID proves neither durable provider
    /// acceptance nor canonical capture; keep its original key on uncertainty.
    pub async fn prompt(&self, key: String, text: String, cx: CallContext) -> Result<u64> {
        self.prompt_tracked(key, text, cx)
            .await
            .map_err(|e| e.error)
    }
    /// A definite zero-byte failure releases this key for the caller's retained
    /// mail offer. Partial or unobserved writes retain the original intent.
    pub async fn prompt_tracked(
        &self,
        key: String,
        text: String,
        cx: CallContext,
    ) -> std::result::Result<u64, OfferFailure> {
        let until = super::connection::until(&cx)?;
        let _input = self.lock_input(until, "ACP input queue", "The admission wait expired before writing. Inspect status, let the current input settle, then retry this retained offer.").await?;
        let (id, prior_phase, flushed) = {
            let mut state = self.lock()?;
            ready(&state)?;
            if state.active.is_some()
                || state.cancelling != Cancellation::None
                || state.completed.len() >= 4
                || !state.permissions.is_empty()
                || !state.forms.is_empty()
            {
                return Err(failure(
                    "ACP input",
                    "Prior input, capture or permission remains unsettled. Inspect status and resolve any permission request; retry this retained offer after capture settles. No new bytes were written.",
                ).into());
            }
            if state.used_keys.contains(&key) {
                return Err(failure(
                    "ACP input",
                    "The original input key is already owned. Inspect status and captured history for its outcome; do not replay it. Offer a new task only after the original input settles.",
                ).into());
            }
            if state.used_keys.len() >= 4096 {
                return Err(failure("ACP input", "The connection's 4096-input budget is exhausted. Stop the agent normally, then launch it again to resume the saved conversation on a fresh connection.").into());
            }
            let id = state
                .open
                .conversation()
                .map(str::to_owned)
                .ok_or_else(|| failure("ACP input", "No loaded conversation exists. Launch the agent and wait for readiness before offering this input."))?;
            let mut turn = Turn::new(key.clone(), text.clone())?;
            let flushed = state.flush_autonomous_into_completed().is_some();
            turn.seed_carried_tools(state.carried_tools.snapshot());
            let prior_phase = state.phase_started;
            state.used_keys.insert(key.clone());
            state.active = Some(turn);
            state.phase_started = Some(std::time::Instant::now());
            state.permission_refusal = None;
            state.last_prompt_error = None;
            state.cancelling = Cancellation::None;
            (id, prior_phase, flushed)
        };
        if flushed {
            self.notify_owner();
        }
        self.signal();
        // Publish intent before stdio; only a witnessed zero-byte outcome can
        // release it. Dropped caller waits leave that intent intact.
        let offered = match remaining(&cx, until) {
            Ok(cx) => {
                self.connection
                    .offer_tracked(
                        "session/prompt",
                        json!({"sessionId":id,"prompt":[{"type":"text","text":text}]}),
                        cx,
                    )
                    .await
            }
            Err(error) => Err(error.into()),
        };
        match offered {
            Ok(id) => {
                let mut state = self.lock().map_err(OfferFailure::uncertain)?;
                if let Some(turn) = state.active.as_mut() {
                    turn.request = Some(id);
                }
                Ok(id)
            }
            Err(offer_error) => {
                let mut state = self.lock().map_err(OfferFailure::uncertain)?;
                if offer_error.completed_bytes == Some(0) {
                    if state
                        .active
                        .as_ref()
                        .is_some_and(|turn| turn.input_key == key)
                    {
                        state.active = None;
                        state.used_keys.remove(&key);
                        state.phase_started = prior_phase;
                    }
                } else if state.failure.is_none() {
                    state.failure = Some(offer_error.error.body.clone());
                    state.phase_started = Some(std::time::Instant::now());
                }
                drop(state);
                self.signal();
                Err(offer_error)
            }
        }
    }
    pub async fn cancel(&self, cx: CallContext) -> Result<()> {
        let until = super::connection::until(&cx)?;
        let _input = self
            .lock_input(until, "ACP cancellation", "input queue remains owned")
            .await?;
        let (conversation, requests, forms) = {
            let mut state = self.lock()?;
            if state.active.is_none() {
                return Ok(());
            }
            if state.cancelling != Cancellation::None {
                return Err(failure(
                    "ACP cancellation",
                    "original cancellation remains owned; observe its outcome without replay",
                ));
            }
            state.cancelling = Cancellation::Requested;
            (
                state
                    .open
                    .conversation()
                    .map(str::to_owned)
                    .ok_or_else(|| failure("ACP cancellation", "conversation absent"))?,
                state
                    .permissions
                    .iter_mut()
                    .filter(|(_, permission)| !permission.view.response_uncertain)
                    .map(|(request, permission)| {
                        // Publish cancellation choices together before crossing stdio;
                        // a concurrent answer cannot approve after cancellation begins.
                        Ok((*request, permission.id.clone(), permission.select(None)?))
                    })
                    .collect::<Result<Vec<_>>>()?,
                state.forms.withdraw(),
            )
        };
        self.signal();
        // The host is woken first, so nothing withdrawn here is still on its
        // list when the agent reads the answer.
        self.notify_owner();
        for (request, id, response) in requests {
            self.connection
                .respond(id, response, remaining(&cx, until)?)
                .await?;
            self.lock()?.permissions.remove(&request);
        }
        self.send_form_replies(forms, remaining(&cx, until)?)
            .await?;
        self.connection
            .notify(
                "session/cancel",
                json!({"sessionId":conversation}),
                remaining(&cx, until)?,
            )
            .await?;
        let mut state = self.lock()?;
        state.cancelling = Cancellation::Written;
        if state.active.is_none() {
            state.cancelling = Cancellation::None;
        }
        drop(state);
        self.signal();
        Ok(())
    }
    /// Native scope exit must already be witnessed by the caller. Draining
    /// stdout and processing all queued updates precedes final capture/close.
    pub async fn drain(&self, cx: &CallContext) -> Result<()> {
        self.drain_stream(cx).await?;
        let state = self.lock()?;
        ready(&state)?;
        if state.active.is_some() {
            return Err(failure(
                "ACP capture",
                "original prompt never reached a terminal reply",
            ));
        }
        Ok(())
    }
    /// Native stream custody can finish even when protocol completion failed:
    /// an incomplete protocol EOF becomes this session's recorded failure, so
    /// capture saves every observed turn before reporting it and teardown is
    /// never wedged on a stream that can no longer complete.
    pub async fn drain_stream(&self, cx: &CallContext) -> Result<()> {
        let until = super::connection::until(cx)?;
        let mut changed = self.connection.subscribe();
        loop {
            let observation = self.connection.diagnostics()?;
            if observation.stdout_terminal {
                self.synchronize(until).await?;
                self.flush_autonomous()?;
                if !observation.stdout_complete {
                    let incomplete = "stdout did not reach a complete protocol EOF";
                    return self.fail(failure("ACP capture", incomplete).body);
                }
                return Ok(());
            }
            tokio::time::timeout_at(until, changed.changed())
                .await
                .map_err(|_| failure("ACP drain", "stdout still owned after wait bound"))?
                .map_err(|_| failure("ACP drain", "stream observation closed"))?;
        }
    }
    pub async fn finish_input(&self, cx: CallContext) -> Result<()> {
        self.connection.finish_input(cx).await
    }
    pub async fn close(&self, cx: CallContext) -> Result<()> {
        let until = super::connection::until(&cx)?;
        // No call starts from here on. Admitted calls get at most half the bound
        // to answer, so a stalled read cannot starve the connection's own close;
        // a late answer is then discarded.
        let now = tokio::time::Instant::now();
        let client_close = self
            .client
            .close(now + until.saturating_duration_since(now) / 2)
            .await;
        let transport_close = self.finish_transport_close(cx, until).await;
        match (client_close, transport_close) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(reason), Ok(())) => Err(failure("ACP close", reason)),
            (Ok(()), Err(err)) => Err(err),
            (Err(reason), Err(err)) => Err(failure(
                "ACP close",
                format!("{err}; client cleanup also failed: {reason}"),
            )),
        }
    }
    async fn finish_transport_close(
        &self,
        cx: CallContext,
        until: tokio::time::Instant,
    ) -> Result<()> {
        self.connection.close(remaining(&cx, until)?).await?;
        self.synchronize(until).await?;
        self.flush_autonomous()?;
        self.closing.store(true, Ordering::Release);
        self.signal();
        let mut pump = tokio::time::timeout_at(until, self.pump.lock())
            .await
            .map_err(|_| failure("ACP close", "original update-task join remains busy"))?;
        if let Some(task) = pump.as_mut() {
            tokio::time::timeout_at(until, task)
                .await
                .map_err(|_| failure("ACP close", "update task remains retained"))?
                .map_err(|_| failure("ACP close", "update task panicked"))?;
        }
        *pump = None;
        Ok(())
    }
    async fn synchronize(&self, until: tokio::time::Instant) -> Result<()> {
        let target = self.connection.diagnostics()?.events_queued;
        let mut changed = self.subscribe();
        loop {
            if self.lock()?.processed >= target {
                return Ok(());
            }
            tokio::time::timeout_at(until, changed.changed())
                .await
                .map_err(|_| failure("ACP updates", "queued updates remain unprocessed"))?
                .map_err(|_| failure("ACP updates", "observer closed"))?;
        }
    }
    async fn lock_input(
        &self,
        until: tokio::time::Instant,
        subject: &str,
        msg: &str,
    ) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        tokio::time::timeout_at(until, self.input.lock())
            .await
            .map_err(|_| failure(subject, msg))
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| failure("ACP session", "poisoned state"))
    }
    fn fail(&self, body: ErrorBody) -> Result<()> {
        self.lock()?.fail(body);
        self.notify_owner();
        self.signal();
        Ok(())
    }
    fn signal(&self) {
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
    }
}

impl State {
    /// The first failure ends the session and stays the one it reports.
    fn fail(&mut self, body: ErrorBody) {
        if self.failure.is_none() {
            self.failure = Some(body);
            self.phase_started = Some(std::time::Instant::now());
        }
    }

    /// Whether a request of the agent is still open under `id`. Permissions and
    /// forms arrive on one stream, so neither may reuse an ID of the other.
    fn holds_request(&self, id: &Value) -> bool {
        self.permissions.values().any(|open| &open.id == id) || self.forms.holds(id)
    }
}

fn ready(state: &State) -> Result<()> {
    state
        .failure
        .clone()
        .map_or(Ok(()), |error| Err(SeError::from(error)))
}

/// A client call names the open conversation exactly; none is admitted before
/// the agent has established one.
fn established(state: &State, params: &Value) -> Result<()> {
    let expected = state.open.conversation().ok_or_else(|| {
        failure(
            "ACP session",
            "no conversation is established yet, so no client call is admitted",
        )
    })?;
    if params.get("sessionId").and_then(Value::as_str) != Some(expected) {
        return Err(failure(
            "ACP session",
            "the call names another conversation or none",
        ));
    }
    Ok(())
}
fn session_matches(state: &State, params: &Value) -> Result<()> {
    if state.open.expected_session() != params.get("sessionId").and_then(Value::as_str) {
        return Err(failure(
            "ACP session",
            "update or request belongs to another conversation",
        ));
    }
    Ok(())
}

fn http_mcp_allowed(state: &State, unadvertised: bool) -> bool {
    unadvertised
        || state
            .capabilities
            .pointer("/mcpCapabilities/http")
            .and_then(Value::as_bool)
            == Some(true)
}

fn remaining(cx: &CallContext, until: tokio::time::Instant) -> Result<CallContext> {
    Ok(CallContext {
        generation: cx.generation,
        timeout: until
            .checked_duration_since(tokio::time::Instant::now())
            .ok_or_else(|| failure("ACP deadline", "original call deadline expired"))?,
        cancellation: cx.cancellation.clone(),
    })
}
