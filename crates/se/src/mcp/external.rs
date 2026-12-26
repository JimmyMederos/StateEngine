//! Dedicated stdio MCP bridge for an owner-approved external seat (`se mcp --as <name>`).
//! One immutable seat per bridge connection: no in-band identity switching, no
//! capability in prompts/argv/env/logs/files, and clean fenced disconnect on EOF.
use se_core::ops::{AnyOp, IdentityWhoami};
use se_host::{
    EndpointRecord, IpcEnvelope, IpcRequest,
    client::{
        BlockingIpcClient, ClientOptions, lease::ClientCredential, wire::DEFAULT_REPLY_BYTES,
    },
    external::{
        ExternalClaimApproved, ExternalClaimBootstrap, ExternalClaimOpenOutput, ExternalRequest,
    },
    mcp::{McpBackend, McpPrincipal},
};
use se_types::{AgentId, NativePath, ProjectId, Result, SeError, Secret, SessionId};
use serde_json::Value;
use std::{
    io::Write as _,
    num::NonZeroU32,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

pub(super) struct ExternalConnectOptions {
    pub home: Option<PathBuf>,
    pub agent: String,
    pub project: Option<String>,
    pub require_approval: bool,
    pub no_role: bool,
}

struct ExternalSeatSpec {
    state_home: PathBuf,
    project_id: ProjectId,
    project_name: Option<String>,
    agent_id: AgentId,
    agent_name: String,
    cwd: NativePath,
    chief: bool,
    /// Whether this bridge's claims wait for the Owner. Latched on once the
    /// seat is seen to end on a live host (an Owner revoke or expiry), so
    /// the bridge never approves itself again after that.
    require_approval: bool,
    /// Omit the saved agent role from MCP `initialize` instructions (`--no-role`).
    no_role: bool,
    /// The data home to name in `se external approve`, when it is not the
    /// default one another terminal would select.
    approve_home: Option<PathBuf>,
}

/// Why a running bridge opens a fresh claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReopenReason {
    /// The seat ended on the same live host: an Owner revoke, an expiry, or
    /// a claim that closed. The bridge never approves itself again.
    SeatEnded,
    /// The host restarted onto a new generation, which ends every seat.
    HostRestarted,
}

struct OpenedClaim {
    endpoint: EndpointRecord,
    project_id: ProjectId,
    agent_id: AgentId,
    agent_name: String,
    state: Arc<Mutex<ClaimState>>,
    watcher: ClaimWatcher,
}

enum CapabilitySnapshot {
    Approved(Arc<Secret>),
    Pending(String),
    Failed(String),
}

struct ApprovedSeat {
    project: ProjectId,
    agent: AgentId,
    session: SessionId,
    secret: Arc<Secret>,
}

enum ClaimState {
    Pending { claim_id: String },
    Approved(ApprovedSeat),
    Failed(String),
}

struct ClaimWatcher {
    handle: std::thread::JoinHandle<()>,
    retire: Arc<AtomicBool>,
}

impl ClaimWatcher {
    fn retire(self) {
        self.retire.store(true, Ordering::Release);
        self.handle.thread().unpark();
    }
}

pub struct ExternalBackend {
    spec: ExternalSeatSpec,
    endpoint: EndpointRecord,
    state: Arc<Mutex<ClaimState>>,
    /// Kept alive for the bridge's lifetime so host-side connection drop
    /// triggers lease-generation-fenced cleanup on stdio EOF.
    watcher: Option<ClaimWatcher>,
    /// The session of the last seat this bridge was approved for, whose
    /// recorded ending decides whether a restart may self-approve.
    last_session: Option<SessionId>,
}

impl Drop for ExternalBackend {
    fn drop(&mut self) {
        self.retire_watcher();
    }
}

impl ExternalBackend {
    pub fn connect(options: ExternalConnectOptions) -> Result<Self> {
        let ExternalConnectOptions {
            home,
            agent,
            project,
            require_approval,
            no_role,
        } = options;
        let state_home = crate::bootstrap::state_home(home)?;
        let approve_home = super::approve_hint::home(&state_home);
        let cwd = std::env::current_dir()
            .map_err(|e| se_core::scope::unreadable("current directory", &e.to_string()))?;
        let cwd = NativePath::from_local(cwd)?;
        let chief = crate::route::chief::seat(&state_home, &agent, &cwd.to_local()?)?;
        let (project_name, project) = match (project, &chief) {
            // The Chief of Staff's seat lives in its coordination home, which
            // no project selector names.
            (None, Some((home, _))) => (None, Some(home.clone())),
            (None, None) => (None, None),
            (Some(selector), chief) => {
                let project =
                    crate::route::select::resolve_project_selector(&state_home, &selector)?;
                if let Some((_, id)) = chief {
                    crate::route::chief::refuse_project(&state_home, &project, &agent, id)?;
                }
                (Some(selector), Some(project))
            }
        };
        let opened = open_claim(
            &state_home,
            approve_home.as_deref(),
            project,
            &agent,
            &cwd,
            require_approval,
        )?;
        let chief = chief.is_some_and(|(_, id)| id == opened.agent_id);
        // Pin canonical (ProjectId, AgentId) from the first successful ClaimOpen
        // so reconnects can never re-resolve a renamed/reused agent name.
        let spec = ExternalSeatSpec {
            state_home,
            project_id: opened.project_id,
            project_name,
            agent_id: opened.agent_id,
            agent_name: opened.agent_name,
            cwd,
            chief,
            require_approval,
            no_role,
            approve_home,
        };
        Ok(Self {
            spec,
            endpoint: opened.endpoint,
            state: opened.state,
            watcher: Some(opened.watcher),
            last_session: None,
        })
    }

    /// Remember the approved seat's session, if the current claim has one.
    fn remember_seat(&mut self) {
        let session = self.state.lock().ok().and_then(|state| match &*state {
            ClaimState::Approved(seat) => Some(seat.session.clone()),
            _ => None,
        });
        if session.is_some() {
            self.last_session = session;
        }
    }

    /// Whether this reopen's claim must wait for the Owner. A seat seen to
    /// end on a live host latches that for the bridge's lifetime. After a
    /// host restart, the bridge approves itself only when the store proves
    /// its previous seat ended because the host stopped: an Owner revoke
    /// recorded before the restart latches too, and an unreadable record
    /// keeps just this claim waiting.
    fn requires_approval(&mut self, reason: ReopenReason) -> bool {
        self.remember_seat();
        if reason == ReopenReason::SeatEnded || self.spec.require_approval {
            self.spec.require_approval = true;
            return true;
        }
        let Some(previous) = &self.last_session else {
            // No seat was ever bound, so no ending could be forgotten.
            return false;
        };
        match super::seat_ending::prior_ending(
            &self.spec.state_home,
            &self.spec.project_id,
            previous,
            self.endpoint.generation.get(),
        ) {
            super::seat_ending::PriorEnding::HostStopped => false,
            super::seat_ending::PriorEnding::Other => {
                self.spec.require_approval = true;
                true
            }
            super::seat_ending::PriorEnding::Unknown => true,
        }
    }

    fn retire_watcher(&mut self) {
        if let Some(watcher) = self.watcher.take() {
            watcher.retire();
        }
    }

    /// Clear stale claim/seat state and open a fresh claim for the same
    /// canonical `(ProjectId, AgentId)` without restarting the stdio MCP bridge.
    /// After a host restart a bridge that approves itself does so again, with
    /// the same Owner checks. Once its seat ended on a live host (an Owner
    /// revoke or expiry) it never self-approves again: that claim and every
    /// later one waits for the Owner. Returns the new capability only if it
    /// was approved at once; otherwise the refusal names the claim.
    fn reopen_claim(&mut self, reason: ReopenReason, previous_reason: &str) -> Result<Arc<Secret>> {
        let require_approval = self.requires_approval(reason);
        self.retire_watcher();
        match open_claim(
            &self.spec.state_home,
            self.spec.approve_home.as_deref(),
            Some(self.spec.project_id.clone()),
            self.spec.agent_id.as_str(),
            &self.spec.cwd,
            require_approval,
        ) {
            Ok(opened) => {
                if opened.project_id != self.spec.project_id
                    || opened.agent_id != self.spec.agent_id
                {
                    opened.watcher.retire();
                    let err = SeError::invalid(
                        "external seat bridge",
                        "the original canonical (project_id, agent_id); seat identity cannot change across reconnect",
                    );
                    self.state = Arc::new(Mutex::new(ClaimState::Failed(err.to_string())));
                    return Err(err);
                }
                self.endpoint = opened.endpoint;
                self.state = opened.state;
                self.watcher = Some(opened.watcher);
                self.remember_seat();
                match snapshot(&self.state)? {
                    CapabilitySnapshot::Approved(secret) => Ok(secret),
                    CapabilitySnapshot::Failed(reason) => Err(SeError::invalid(
                        "external seat bridge",
                        &format!(
                            "a reopened seat (previous seat or claim ended: {previous_reason}); the fresh claim also failed: {reason}"
                        ),
                    )),
                    CapabilitySnapshot::Pending(claim_id) => Err(SeError::invalid(
                        "external seat approval",
                        &format!(
                            "out-of-band Owner approval first (previous seat or claim ended: {previous_reason}); opened fresh claim {claim_id}; run `{}`",
                            super::approve_hint::command(
                                self.spec.approve_home.as_deref(),
                                &claim_id
                            )
                        ),
                    )),
                }
            }
            Err(err) => {
                self.state = Arc::new(Mutex::new(ClaimState::Failed(err.to_string())));
                Err(err)
            }
        }
    }

    fn call_sync(&mut self, capability: &Secret, operation: AnyOp) -> Result<Value> {
        let timeout = if let AnyOp::MessageWait(ref input) = operation {
            Duration::from_secs(input.bounded_timeout_seconds().saturating_add(10))
        } else {
            Duration::from_secs(30)
        };
        let options = ClientOptions {
            expected_generation: Some(self.endpoint.generation),
            timeout,
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let output = match self.forward(capability, operation, &options) {
            Ok(output) => output,
            Err(err) => {
                let Some(reason) = reopen_reason(
                    &err,
                    || self.seat_ended(capability, &options),
                    || endpoint_changed(&self.spec.state_home, &self.endpoint),
                ) else {
                    return Err(err);
                };
                // The call may have run before the seat ended, so never replay it.
                return Err(match self.reopen_claim(reason, &err.to_string()) {
                    Ok(_) => SeError::invalid(
                        "external seat call",
                        &format!(
                            "a retry: the previous seat ended ({err}) and this Owner bridge bound a fresh seat automatically; run the call again"
                        ),
                    ),
                    Err(refusal) => refusal,
                });
            }
        };
        serde_json::to_value(output).map_err(|_| {
            SeError::invalid("MCP result", "the complete registered core output family")
        })
    }
}

impl ExternalBackend {
    fn forward(
        &self,
        capability: &Secret,
        operation: AnyOp,
        options: &ClientOptions,
    ) -> Result<se_core::ops::AnyOutput> {
        // As for the command: naming the project says which checkout is meant.
        let folder = self.spec.project_name.is_none().then_some(&self.spec.cwd);
        crate::ipc::forward_seat(&self.endpoint, capability, operation, folder, options)
    }

    /// Whether the seat's own session ended, not just one operation's target:
    /// an agent operation can refuse with the same codes (a control denial
    /// is `CapabilityInvalid`) while the lease is healthy. Ask as the seat
    /// itself; only the same refusal proves the seat is gone.
    fn seat_ended(&self, capability: &Secret, options: &ClientOptions) -> bool {
        self.forward(capability, AnyOp::IdentityWhoami(IdentityWhoami), options)
            .is_err_and(|probe| seat_ended_code(probe.code()))
    }
}

fn seat_ended_code(code: se_types::Code) -> bool {
    matches!(
        code,
        se_types::Code::CapabilityInvalid
            | se_types::Code::SessionAlreadyEnded
            | se_types::Code::SessionNotActive
    )
}

/// Reopen only when the seat itself proved ended (its own `whoami` refuses
/// with `CapabilityInvalid`, `SessionAlreadyEnded` or `SessionNotActive`) or
/// when a transport failure is backed by an absent/restarted host endpoint.
/// An operation's own refusal, transient transport errors and handovers keep
/// the live watcher and approved seat intact.
fn reopen_reason(
    error: &SeError,
    seat_ended: impl FnOnce() -> bool,
    host_endpoint_changed: impl FnOnce() -> bool,
) -> Option<ReopenReason> {
    match error.code() {
        code if seat_ended_code(code) => seat_ended().then_some(ReopenReason::SeatEnded),
        se_types::Code::IpcUnavailable
        | se_types::Code::RuntimeNotRunning
        | se_types::Code::ListenerUnavailable => {
            host_endpoint_changed().then_some(ReopenReason::HostRestarted)
        }
        _ => None,
    }
}

fn endpoint_changed(state_home: &std::path::Path, current: &EndpointRecord) -> bool {
    let Ok(files) = se_host::state_files::Files::open(state_home) else {
        return false;
    };
    match crate::route::execute::endpoint(&files) {
        Ok(se_types::Read::Present { value: live }) => {
            live.generation != current.generation || live.epoch != current.epoch
        }
        Ok(se_types::Read::Absent { .. }) => true,
        Ok(se_types::Read::Unreadable { .. } | se_types::Read::Unknown { .. }) | Err(_) => false,
    }
}

fn snapshot(state: &Mutex<ClaimState>) -> Result<CapabilitySnapshot> {
    let guard = state
        .lock()
        .map_err(|_| se_core::scope::unreadable("external seat state", "lock poisoned"))?;
    Ok(match &*guard {
        ClaimState::Approved(seat) => CapabilitySnapshot::Approved(Arc::clone(&seat.secret)),
        ClaimState::Pending { claim_id } => CapabilitySnapshot::Pending(claim_id.clone()),
        ClaimState::Failed(reason) => CapabilitySnapshot::Failed(reason.clone()),
    })
}

/// Wait briefly for the watcher to leave `Pending` after an approval.
fn await_delivery(state: &Mutex<ClaimState>, grace: Duration) {
    let until = std::time::Instant::now() + grace;
    while std::time::Instant::now() < until
        && state
            .lock()
            .is_ok_and(|state| matches!(&*state, ClaimState::Pending { .. }))
    {
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn claim_notice(
    opened: &ExternalClaimOpenOutput,
    state: &CapabilitySnapshot,
    self_approval: Option<&Result<()>>,
    approve_home: Option<&std::path::Path>,
) -> String {
    let (claim, agent) = (&opened.claim_id, &opened.agent_name);
    let approve = super::approve_hint::command(approve_home, claim);
    match (state, self_approval) {
        (CapabilitySnapshot::Approved(_), _) => format!(
            "External seat for {agent} is bound: approved as the verified Owner outside every StateEngine agent tree"
        ),
        (CapabilitySnapshot::Failed(reason), _) => format!(
            "External seat claim {claim} for {agent} ended before its capability arrived ({reason}); the bridge opens a fresh claim on its next call"
        ),
        (CapabilitySnapshot::Pending(_), Some(Err(err))) => format!(
            "Pending external seat claim {claim} for {agent} (not approved automatically: {err}); approve with: {approve}"
        ),
        (CapabilitySnapshot::Pending(_), Some(Ok(()))) => format!(
            "External seat claim {claim} for {agent} was approved; its capability has not arrived yet"
        ),
        (CapabilitySnapshot::Pending(_), None) => {
            format!("Pending external seat claim {claim} for {agent}; approve with: {approve}")
        }
    }
}

fn open_claim(
    state_home: &std::path::Path,
    approve_home: Option<&std::path::Path>,
    project: Option<ProjectId>,
    agent: &str,
    cwd: &NativePath,
    require_approval: bool,
) -> Result<OpenedClaim> {
    // A pending claim belongs to its channel. ClaimOpen only reads that
    // claim. Neither approval nor tool execution can run inside this retry.
    let mut observed_generation = None;
    let (endpoint, conn, opened) = super::connect::session(|limit| {
        let deadline = super::connect::claim_deadline(limit)?;
        let files = se_host::state_files::Files::open(state_home)
            .map_err(|e| se_core::store_error::store_error(&e))?;
        let record = crate::route::execute::endpoint(&files)?;
        if matches!(record, se_types::Read::Absent { .. })
            && let Some(generation) = observed_generation.clone()
        {
            return Err(SeError::new(se_types::Detail::RuntimeHandoverInProgress(
                se_types::details::RuntimeHandoverInProgress { generation },
            )));
        }
        let endpoint = se_core::scope::require_present(
            record,
            "external seat host",
            "Start the local StateEngine host (`se up`) before connecting an external MCP bridge.",
        )?;
        observed_generation = Some(endpoint.generation.get().to_string());
        // Reuse the protected digest only after rechecking the pinned image.
        // Native server and caller verification still run on every connection.
        se_proc::native_ipc::restore_image_hint(
            &files.0,
            endpoint.image_sha256,
            Some(&endpoint.epoch.owner),
            &deadline.native_bound(),
        )
        .map_err(|error| {
            se_core::scope::unreadable("protected executable cache", &error.to_string())
        })?;
        let connection_nonce = se_host::client::auth::fresh_nonce()?;
        let bootstrap = ExternalClaimBootstrap {
            project: project.clone(),
            cwd: cwd.clone(),
            agent: agent.to_owned(),
            connection_nonce,
        };
        let mut options = ClientOptions {
            expected_generation: Some(endpoint.generation),
            timeout: deadline.remaining()?,
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let mut conn = BlockingIpcClient::connect_authenticated(
            &endpoint,
            ClientCredential::ExternalClaim(Box::new(bootstrap)),
            NonZeroU32::new(DEFAULT_REPLY_BYTES)
                .ok_or_else(|| SeError::invalid("reply budget", "positive"))?,
            &options,
        )?;
        let open_env = IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: endpoint.generation,
            authority: None,
            presence: None,
            cli_selections: None,
            request: IpcRequest::External(Box::new(ExternalRequest::ClaimOpen)),
        };
        options.timeout = deadline.remaining()?;
        let open_out = conn.exchange(open_env, &options)?;
        let opened: ExternalClaimOpenOutput = serde_json::from_value(open_out.value)
            .map_err(|e| se_core::scope::unreadable("external claim open", &e.to_string()))?;

        Ok((endpoint, conn, opened))
    })?;
    let claim_id = opened.claim_id.clone();
    let state = Arc::new(Mutex::new(ClaimState::Pending {
        claim_id: claim_id.clone(),
    }));
    let retire = Arc::new(AtomicBool::new(false));
    // Park on ClaimWait before any approval so its delivery is never missed.
    let handle = spawn_claim_watcher(
        conn,
        endpoint.generation,
        claim_id.clone(),
        Arc::clone(&state),
        Arc::clone(&retire),
    );
    // Approve our own claim with the same Owner proof as `se external approve`;
    // the host refuses it inside any StateEngine agent tree.
    let self_approval =
        (!require_approval).then(|| crate::external::approve_own_claim(state_home, &claim_id));
    if let Some(outcome) = &self_approval {
        // An approval, even one reported with a warning, delivers on ClaimWait.
        let grace = if outcome.is_ok() { 10_000 } else { 1_000 };
        await_delivery(&state, Duration::from_millis(grace));
    }
    let notice = claim_notice(
        &opened,
        &snapshot(&state)?,
        self_approval.as_ref(),
        approve_home,
    );

    // Stderr only: stdout is strictly reserved for MCP JSON-RPC frames.
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{notice}");
    let _ = stderr.flush();
    drop(stderr);

    Ok(OpenedClaim {
        endpoint,
        project_id: opened.project_id,
        agent_id: opened.agent_id,
        agent_name: opened.agent_name,
        state,
        watcher: ClaimWatcher { handle, retire },
    })
}

impl McpBackend for ExternalBackend {
    fn is_external_seat(&self) -> bool {
        true
    }

    fn initialize_seat_identity(&self) -> Option<se_host::mcp::SeatIdentityHeader> {
        Some(se_host::mcp::SeatIdentityHeader {
            seat_name: self.spec.agent_name.clone(),
            agent_id: Some(self.spec.agent_id.clone()),
            project_name: self.spec.project_name.clone(),
            project_id: Some(self.spec.project_id.clone()),
            chief: self.spec.chief,
        })
    }

    fn external_seat_approved(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| matches!(&*state, ClaimState::Approved(_)))
    }

    fn configured_atlas(&mut self) -> Option<Result<bool>> {
        // The Chief of Staff's coordination home never has Atlas, before
        // approval and in its `initialize` instructions alike.
        if self.spec.chief {
            return Some(Ok(false));
        }
        Some(super::backend::configured_atlas(Some(
            self.spec.state_home.clone(),
        )))
    }

    /// Read the external seat's saved role locally once Owner-approved, unless
    /// `--no-role` suppressed role injection for this bridge.
    async fn initialize_agent_role(
        &mut self,
        _capability: Option<Arc<Secret>>,
    ) -> Result<Option<String>> {
        if self.spec.no_role || !self.external_seat_approved() {
            return Ok(None);
        }
        let (home, project, agent) = (
            &self.spec.state_home,
            &self.spec.project_id,
            self.spec.agent_id.clone(),
        );
        crate::route::select::owner_read(home, project, move |s| {
            se_core::ops::agent::read_agent_role(s, agent)
        })
    }

    /// Read locally, like the seat identity, and only once the Owner approved
    /// this seat: an external seat is started locally, never by a remote peer.
    async fn initialize_project_instructions(
        &mut self,
        _capability: Option<Arc<Secret>>,
    ) -> Result<Option<String>> {
        use se_host::project_instructions::{SeatOrigin, resolve};
        if !self.external_seat_approved() {
            return Ok(None);
        }
        let (home, project) = (&self.spec.state_home, &self.spec.project_id);
        let configuration = super::backend::configuration(Some(home.clone()))?;
        let local = SeatOrigin::Local;
        let read = |s: &mut _| resolve(&configuration, s, project, local);
        crate::route::select::owner_read(home, project, read)?
            .map_or(Ok(None), |source| source.read())
    }

    async fn atlas_available(&mut self, capability: Arc<Secret>) -> Result<bool> {
        let status = self.call_sync(
            &capability,
            AnyOp::ProjectStatus(se_core::ops::ProjectStatus::default()),
        );
        super::backend::atlas_after_status(status, Some(self.spec.state_home.clone()))
    }

    fn capability(
        &mut self,
        metadata: Option<&Value>,
        supplied: Option<Arc<Secret>>,
    ) -> Result<Option<Arc<Secret>>> {
        if supplied.is_some()
            || metadata.is_some_and(|m| {
                !m.is_object() || m.get("stateengine.session-capability-v1").is_some()
            })
        {
            return Err(SeError::invalid(
                "external seat bridge",
                "one immutable seat per bridge connection; in-band capability switching is refused",
            ));
        }
        let restarted = || endpoint_changed(&self.spec.state_home, &self.endpoint);
        match snapshot(&self.state)? {
            CapabilitySnapshot::Approved(secret) => {
                self.remember_seat();
                Ok(Some(secret))
            }
            // A claim from a host generation that has since exited can never
            // be approved; open one on the new host instead.
            CapabilitySnapshot::Pending(_) if restarted() => self
                .reopen_claim(
                    ReopenReason::HostRestarted,
                    "the host restarted while this claim waited",
                )
                .map(Some),
            CapabilitySnapshot::Pending(claim_id) => Err(SeError::invalid(
                "external seat approval",
                &format!(
                    "out-of-band Owner approval first; run `{}`",
                    super::approve_hint::command(self.spec.approve_home.as_deref(), &claim_id)
                ),
            )),
            CapabilitySnapshot::Failed(reason) => {
                let why = if !self.spec.require_approval && restarted() {
                    ReopenReason::HostRestarted
                } else {
                    ReopenReason::SeatEnded
                };
                self.reopen_claim(why, &reason).map(Some)
            }
        }
    }

    async fn check_session(&mut self, capability: Arc<Secret>) -> Result<()> {
        self.call_sync(&capability, AnyOp::IdentityWhoami(IdentityWhoami))
            .map(drop)
    }

    async fn call(&mut self, capability: Arc<Secret>, operation: AnyOp) -> Result<Value> {
        self.call_sync(&capability, operation)
    }

    async fn bound_principal(&mut self, _capability: Arc<Secret>) -> Result<McpPrincipal> {
        let guard = self
            .state
            .lock()
            .map_err(|_| se_core::scope::unreadable("external seat state", "lock poisoned"))?;
        match &*guard {
            ClaimState::Approved(seat) => Ok(McpPrincipal {
                project: seat.project.clone(),
                agent: Some(seat.agent.clone()),
            }),
            _ => Err(SeError::invalid(
                "external seat",
                "an owner-approved external seat",
            )),
        }
    }

    fn response_limit(&self) -> usize {
        se_host::client::wire::DEFAULT_REPLY_BYTES as usize
    }
}

fn spawn_claim_watcher(
    mut conn: se_host::client::BlockingConnection,
    generation: se_types::Generation,
    claim_id: String,
    state_bg: Arc<Mutex<ClaimState>>,
    retire: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let outcome = await_approval(&mut conn, generation, &claim_id, &retire);
        let approved = matches!(outcome, ClaimState::Approved(_));
        if let Ok(mut guard) = state_bg.lock() {
            *guard = outcome;
        }
        if approved {
            hold_until_retired(&retire);
        }
    })
}

fn hold_until_retired(retire: &AtomicBool) {
    while !retire.load(Ordering::Acquire) {
        std::thread::park();
    }
}

/// Park on this bridge's own native connection until the host delivers the
/// approved capability, the claim closes, or the bridge retires.
fn await_approval(
    conn: &mut se_host::client::BlockingConnection,
    generation: se_types::Generation,
    claim_id: &str,
    retire: &Arc<AtomicBool>,
) -> ClaimState {
    let wait_opts = ClientOptions {
        expected_generation: Some(generation),
        timeout: Duration::from_secs(se_host::external::CLAIM_TTL_SECS + 10),
        cancelled: Arc::clone(retire),
    };
    let wait_env = IpcEnvelope {
        version: se_types::API_VERSION,
        request_id: 2,
        generation,
        authority: None,
        presence: None,
        cli_selections: None,
        request: IpcRequest::External(Box::new(ExternalRequest::ClaimWait {
            claim_id: claim_id.to_owned(),
        })),
    };
    let approved = conn
        .exchange_long_poll(wait_env, &wait_opts)
        .and_then(|out| {
            serde_json::from_value::<ExternalClaimApproved>(out.value)
                .map_err(|e| se_core::scope::unreadable("external claim approval", &e.to_string()))
        })
        .and_then(|approved| {
            Ok(ApprovedSeat {
                secret: Arc::new(Secret::new(approved.capability.into_bytes())?),
                project: approved.project_id,
                agent: approved.agent_id,
                session: approved.session_id,
            })
        });
    match approved {
        Ok(seat) => ClaimState::Approved(seat),
        Err(err) => ClaimState::Failed(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_transport_errors_preserve_approved_seat_while_revocation_or_restart_reopens() {
        let cap_invalid = SeError::new(se_types::Detail::CapabilityInvalid(
            se_types::details::CapabilityInvalid {
                subject: "external seat".into(),
                reason: "revoked".into(),
                next_step: "re-approve".into(),
            },
        ));
        assert_eq!(
            reopen_reason(&cap_invalid, || true, || false),
            Some(ReopenReason::SeatEnded)
        );
        // An operation refused with the same code while the seat's own
        // whoami still succeeds (a control denial) keeps the seat.
        assert_eq!(reopen_reason(&cap_invalid, || false, || false), None);

        let handover = SeError::new(se_types::Detail::RuntimeHandoverInProgress(
            se_types::details::RuntimeHandoverInProgress {
                generation: "2".into(),
            },
        ));
        assert_eq!(reopen_reason(&handover, || true, || true), None);

        let ipc_err = SeError::new(se_types::Detail::IpcUnavailable(
            se_types::details::IpcUnavailable {
                endpoint: "local".into(),
                reason: "transient busy".into(),
            },
        ));
        // Same host generation on disk -> transient error, keep live seat.
        assert_eq!(reopen_reason(&ipc_err, || true, || false), None);
        // Host restarted / endpoint changed or absent -> reopen fresh claim.
        assert_eq!(
            reopen_reason(&ipc_err, || false, || true),
            Some(ReopenReason::HostRestarted)
        );

        let timeout = SeError::new(se_types::Detail::DeadlineExceeded(
            se_types::details::DeadlineExceeded {
                op: "message.list".into(),
                deadline_ms: 30_000,
            },
        ));
        assert_eq!(reopen_reason(&timeout, || true, || true), None);
    }
}
