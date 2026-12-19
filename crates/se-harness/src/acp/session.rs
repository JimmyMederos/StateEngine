//! One retained ACP conversation with a serialized input boundary and an owned
//! update pump. Replayed history never enters the new-turn capture queue.
mod events;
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
};
use crate::CallContext;
use replay::{ExpectedTurn, append, normalize_expected, same_history};
use se_types::{ErrorBody, Result, SeError};
use serde_json::{Value, json};
pub use setup::{OpenAuth, OpenRequest};
use std::{
    collections::{BTreeMap, BTreeSet},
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
    pub completed: Vec<u64>,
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
        loading: Option<Vec<ExpectedTurn>>,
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
    completed: Vec<CompletedTurn>,
    used_keys: BTreeSet<String>,
    permissions: BTreeMap<u64, Permission>,
    next_permission: u64,
    cancelling: Cancellation,
    phase_started: Option<std::time::Instant>,
    processed: u64,
    failure: Option<ErrorBody>,
}
impl State {
    fn is_hermes_agent(&self) -> bool {
        self.auth_methods.iter().any(|id| id == "hermes-setup")
            || self.agent_name.as_deref().is_some_and(|name| {
                name.eq_ignore_ascii_case("hermes") || name.eq_ignore_ascii_case("hermes-acp")
            })
    }
    fn is_copilot_agent(&self) -> bool {
        match self.configured_manual {
            Some(ManualApprovalKind::CopilotAllowAll) => true,
            Some(_) => false,
            None => {
                self.auth_methods.iter().any(|id| id == "copilot-login")
                    || self
                        .agent_name
                        .as_deref()
                        .is_some_and(|name| name.eq_ignore_ascii_case("copilot"))
            }
        }
    }
    fn is_cline_agent(&self) -> bool {
        match self.configured_manual {
            Some(ManualApprovalKind::ClineAutoApprove) => true,
            Some(_) => false,
            None => {
                self.auth_methods
                    .iter()
                    .any(|id| id == "cline" || id == "cline-pass")
                    || self
                        .agent_name
                        .as_deref()
                        .is_some_and(|name| name.eq_ignore_ascii_case("cline"))
            }
        }
    }
    fn is_amp_agent(&self) -> bool {
        match self.configured_manual {
            Some(ManualApprovalKind::AmpLocalDefault | ManualApprovalKind::AmpLocalOnly) => true,
            Some(_) => false,
            None => self
                .agent_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case("amp-acp")),
        }
    }
    fn server_match_mode(&self) -> crate::acp::permission::ServerMatchMode {
        if self.is_copilot_agent() {
            crate::acp::permission::ServerMatchMode::CopilotOpeningOnly
        } else if self.configured_antigravity && self.configured_manual.is_none() {
            crate::acp::permission::ServerMatchMode::AntigravityDispatcherSuffix
        } else {
            crate::acp::permission::ServerMatchMode::Exact
        }
    }
    fn manual_approval_kind(&self) -> Option<ManualApprovalKind> {
        let detected = if let Some(kind) = self.configured_manual {
            Some(kind)
        } else if self.is_copilot_agent() {
            Some(ManualApprovalKind::CopilotAllowAll)
        } else if self.is_cline_agent() {
            Some(ManualApprovalKind::ClineAutoApprove)
        } else if self.is_amp_agent() {
            Some(ManualApprovalKind::AmpLocalDefault)
        } else {
            None
        };
        match (self.allow_permission_bypass, detected) {
            (
                true,
                Some(ManualApprovalKind::AmpLocalDefault | ManualApprovalKind::AmpLocalOnly),
            ) => Some(ManualApprovalKind::AmpLocalOnly),
            (true, _) => None,
            (false, kind) => kind,
        }
    }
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
    pub fn mark_configured_copilot(&self) -> Result<()> {
        let mut state = self.lock()?;
        ready(&state)?;
        state.configured_manual = Some(ManualApprovalKind::CopilotAllowAll);
        Ok(())
    }
    pub fn mark_configured_cline(&self) -> Result<()> {
        let mut state = self.lock()?;
        ready(&state)?;
        state.configured_manual = Some(ManualApprovalKind::ClineAutoApprove);
        Ok(())
    }
    pub fn mark_configured_amp(&self) -> Result<()> {
        let mut state = self.lock()?;
        ready(&state)?;
        state.configured_manual = Some(ManualApprovalKind::AmpLocalDefault);
        Ok(())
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
        Ok(self
            .state
            .lock()
            .map_err(|_| failure("ACP session", "poisoned state"))?
            .context)
    }
    pub fn observe(&self) -> Result<Observation> {
        let state = self
            .state
            .lock()
            .map_err(|_| failure("ACP session", "poisoned state"))?;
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
            completed: state.completed.iter().map(|v| v.request).collect(),
            provisional_text: state.active.as_ref().map(Turn::preview),
            failure: state.failure.clone().or(transport.failure),
            processed: state.processed,
        })
    }
    pub async fn initialize(&self, cx: CallContext) -> Result<()> {
        let until = super::connection::until(&cx)?;
        let _input = tokio::time::timeout_at(until, self.input.lock())
            .await
            .map_err(|_| failure("ACP input queue", "original admission deadline expired"))?;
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
                    "clientCapabilities":self.client.capabilities()}),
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
        let _input = tokio::time::timeout_at(until, self.input.lock())
            .await
            .map_err(|_| failure("ACP input queue", "The admission wait expired before writing. Inspect status, let the current input settle, then retry this retained offer."))?;
        let (id, prior_phase) = {
            let mut state = self.lock()?;
            ready(&state)?;
            if state.active.is_some()
                || state.cancelling != Cancellation::None
                || state.completed.len() >= 4
                || !state.permissions.is_empty()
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
            let turn = Turn::new(key.clone(), text.clone())?;
            let prior_phase = state.phase_started;
            state.used_keys.insert(key.clone());
            state.active = Some(turn);
            state.phase_started = Some(std::time::Instant::now());
            state.permission_refusal = None;
            state.cancelling = Cancellation::None;
            (id, prior_phase)
        };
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
        let _input = tokio::time::timeout_at(until, self.input.lock())
            .await
            .map_err(|_| failure("ACP cancellation", "input queue remains owned"))?;
        let (conversation, requests) = {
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
            )
        };
        self.signal();
        for (request, id, response) in requests {
            self.connection
                .respond(id, response, remaining(&cx, until)?)
                .await?;
            self.lock()?.permissions.remove(&request);
        }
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
    /// Snapshot permanently sealed items from the active turn after `from_order`.
    pub fn active_progress(
        &self,
        input_key: &str,
        from_order: usize,
    ) -> Result<Option<ActiveProgress>> {
        let state = self.lock()?;
        Ok(state
            .active
            .as_ref()
            .filter(|turn| turn.input_key == input_key)
            .and_then(|turn| turn.active_progress(from_order)))
    }
    pub fn completed(&self, request: u64) -> Result<CompletedTurn> {
        self.lock()?
            .completed
            .iter()
            .find(|v| v.request == request)
            .cloned()
            .ok_or_else(|| failure("ACP capture", "original completed turn is absent"))
    }
    /// Called after outside canonical readback, never merely after a write.
    pub fn acknowledge(&self, request: u64) -> Result<()> {
        self.remove_completed(request)
    }
    /// The caller has the owner’s explicit capture opt-out. No persisted reply
    /// or delivery witness is claimed when releasing this in-memory payload.
    pub fn discard_after_capture_opt_out(&self, request: u64) -> Result<()> {
        self.remove_completed(request)
    }
    fn remove_completed(&self, request: u64) -> Result<()> {
        let mut state = self.lock()?;
        if state.completed.first().is_none_or(|v| v.request != request) {
            return Err(failure(
                "ACP capture",
                "acknowledge only the original first completed turn",
            ));
        }
        state.completed.remove(0);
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
    /// Call only after the stream is drained. This is a provisional
    /// prefix, never a completed turn or proof the offered input was accepted.
    pub fn interrupted_prefix(&self) -> Result<Option<(String, Value)>> {
        let transport = self.connection.diagnostics()?;
        let state = self.lock()?;
        let eof_settled = transport.stdout_complete || state.failure.is_some();
        if !transport.stdout_terminal || !eof_settled || state.processed < transport.events_queued {
            return Err(failure(
                "ACP interrupted capture",
                "complete stream drain is unproved",
            ));
        }
        Ok(state.active.as_ref().map(|turn| {
            let mut prefix = turn.interrupted_prefix();
            // Preserve the parsed prefix and its failure together. Neither is
            // a terminal protocol response or permission to offer more input.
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
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| failure("ACP session", "poisoned state"))
    }
    fn fail(&self, body: ErrorBody) -> Result<()> {
        let mut state = self.lock()?;
        if state.failure.is_none() {
            state.failure = Some(body);
            state.phase_started = Some(std::time::Instant::now());
        }
        drop(state);
        self.notify_owner();
        self.signal();
        Ok(())
    }
    fn signal(&self) {
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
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
