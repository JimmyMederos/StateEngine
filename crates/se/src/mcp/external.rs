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
use se_types::{AgentId, NativePath, ProjectId, Result, SeError, Secret};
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

struct ExternalSeatSpec {
    state_home: PathBuf,
    project_id: ProjectId,
    project_name: Option<String>,
    agent_id: AgentId,
    agent_name: String,
    cwd: NativePath,
    chief: bool,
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
}

impl Drop for ExternalBackend {
    fn drop(&mut self) {
        self.retire_watcher();
    }
}

impl ExternalBackend {
    pub fn connect(
        home: Option<PathBuf>,
        agent: String,
        project: Option<String>,
        require_approval: bool,
    ) -> Result<Self> {
        let state_home = crate::bootstrap::state_home(home)?;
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
        let opened = open_claim(&state_home, project, &agent, &cwd, require_approval)?;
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
        };
        Ok(Self {
            spec,
            endpoint: opened.endpoint,
            state: opened.state,
            watcher: Some(opened.watcher),
        })
    }

    fn retire_watcher(&mut self) {
        if let Some(watcher) = self.watcher.take() {
            watcher.retire();
        }
    }

    /// Clear stale claim/seat state and open a fresh claim for the same
    /// canonical `(ProjectId, AgentId)` without restarting the stdio MCP bridge.
    /// Never self-approves: a running bridge cannot tell an Owner revoke from
    /// any other ending, so its new claim always waits for the Owner (or for
    /// the client to restart the bridge). Returns the new capability only if
    /// the Owner approved it at once; otherwise the refusal names the claim.
    fn reopen_claim(&mut self, previous_reason: &str) -> Result<Arc<Secret>> {
        self.retire_watcher();
        match open_claim(
            &self.spec.state_home,
            Some(self.spec.project_id.clone()),
            self.spec.agent_id.as_str(),
            &self.spec.cwd,
            true,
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
                            "out-of-band Owner approval first (previous seat or claim ended: {previous_reason}); opened fresh claim {claim_id}; run `se external approve {claim_id}`"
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
        let options = ClientOptions {
            expected_generation: Some(self.endpoint.generation),
            timeout: Duration::from_secs(30),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let output = match self.forward(capability, operation, &options) {
            Ok(output) => output,
            Err(err)
                if should_reopen_seat(
                    &err,
                    || self.seat_ended(capability, &options),
                    || endpoint_changed(&self.spec.state_home, &self.endpoint),
                ) =>
            {
                // The call may have run before the seat ended, so never replay it.
                return Err(match self.reopen_claim(&err.to_string()) {
                    Ok(_) => SeError::invalid(
                        "external seat call",
                        &format!(
                            "a retry: the previous seat ended ({err}) and this Owner bridge bound a fresh seat automatically; run the call again"
                        ),
                    ),
                    Err(refusal) => refusal,
                });
            }
            Err(err) => return Err(err),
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
        crate::ipc::forward_owned(
            &self.endpoint,
            ClientCredential::ExternalSession(Secret::new(capability.expose().to_vec())?),
            operation,
            &Default::default(),
            None,
            options,
        )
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
fn should_reopen_seat(
    error: &SeError,
    seat_ended: impl FnOnce() -> bool,
    host_endpoint_changed: impl FnOnce() -> bool,
) -> bool {
    match error.code() {
        code if seat_ended_code(code) => seat_ended(),
        se_types::Code::IpcUnavailable
        | se_types::Code::RuntimeNotRunning
        | se_types::Code::ListenerUnavailable => host_endpoint_changed(),
        _ => false,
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
) -> String {
    let (claim, agent) = (&opened.claim_id, &opened.agent_name);
    match (state, self_approval) {
        (CapabilitySnapshot::Approved(_), _) => format!(
            "External seat for {agent} is bound: approved as the verified Owner outside every StateEngine agent tree"
        ),
        (CapabilitySnapshot::Failed(reason), _) => format!(
            "External seat claim {claim} for {agent} ended before its capability arrived ({reason}); the bridge opens a fresh claim on its next call"
        ),
        (CapabilitySnapshot::Pending(_), Some(Err(err))) => format!(
            "Pending external seat claim {claim} for {agent} (not approved automatically: {err}); approve with: se external approve {claim}"
        ),
        (CapabilitySnapshot::Pending(_), Some(Ok(()))) => format!(
            "External seat claim {claim} for {agent} was approved; its capability has not arrived yet"
        ),
        (CapabilitySnapshot::Pending(_), None) => format!(
            "Pending external seat claim {claim} for {agent}; approve with: se external approve {claim}"
        ),
    }
}

fn open_claim(
    state_home: &std::path::Path,
    project: Option<ProjectId>,
    agent: &str,
    cwd: &NativePath,
    require_approval: bool,
) -> Result<OpenedClaim> {
    let files = se_host::state_files::Files::open(state_home)
        .map_err(|e| se_core::store_error::store_error(&e))?;
    let endpoint = se_core::scope::require_present(
        crate::route::execute::endpoint(&files)?,
        "external seat host",
        "Start the local StateEngine host (`se up`) before connecting an external MCP bridge.",
    )?;
    let connection_nonce = se_host::client::auth::fresh_nonce()?;
    let bootstrap = ExternalClaimBootstrap {
        project,
        cwd: cwd.clone(),
        agent: agent.to_owned(),
        connection_nonce,
    };
    let options = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout: Duration::from_secs(30),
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
    let open_out = conn.exchange(open_env, &options)?;
    let opened: ExternalClaimOpenOutput = serde_json::from_value(open_out.value)
        .map_err(|e| se_core::scope::unreadable("external claim open", &e.to_string()))?;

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
    let notice = claim_notice(&opened, &snapshot(&state)?, self_approval.as_ref());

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
        Some(super::backend::configured_atlas(Some(
            self.spec.state_home.clone(),
        )))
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
        match snapshot(&self.state)? {
            CapabilitySnapshot::Approved(secret) => Ok(Some(secret)),
            CapabilitySnapshot::Pending(claim_id) => Err(SeError::invalid(
                "external seat approval",
                &format!("out-of-band Owner approval first; run `se external approve {claim_id}`"),
            )),
            CapabilitySnapshot::Failed(reason) => self.reopen_claim(&reason).map(Some),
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
        assert!(should_reopen_seat(&cap_invalid, || true, || false));
        // An operation refused with the same code while the seat's own
        // whoami still succeeds (a control denial) keeps the seat.
        assert!(!should_reopen_seat(&cap_invalid, || false, || false));

        let handover = SeError::new(se_types::Detail::RuntimeHandoverInProgress(
            se_types::details::RuntimeHandoverInProgress {
                generation: "2".into(),
            },
        ));
        assert!(!should_reopen_seat(&handover, || true, || true));

        let ipc_err = SeError::new(se_types::Detail::IpcUnavailable(
            se_types::details::IpcUnavailable {
                endpoint: "local".into(),
                reason: "transient busy".into(),
            },
        ));
        // Same host generation on disk -> transient error, keep live seat.
        assert!(!should_reopen_seat(&ipc_err, || true, || false));
        // Host restarted / endpoint changed or absent -> reopen fresh claim.
        assert!(should_reopen_seat(&ipc_err, || false, || true));

        let timeout = SeError::new(se_types::Detail::DeadlineExceeded(
            se_types::details::DeadlineExceeded {
                op: "message.list".into(),
                deadline_ms: 30_000,
            },
        ));
        assert!(!should_reopen_seat(&timeout, || true, || true));
    }
}
