//! Authenticate native observations and current protected credentials before an
//! admitted snapshot exists. An override is checked on its own, never retried
//! using the connection's earlier authority.
use super::{
    start::{allocate_facts, owner_budget},
    *,
};
use crate::{
    HandshakeInput, PeerProof, PendingIpcHandshake, PresentedAuthority, RawOperation,
    client::presence::OwnerPresence, decode_owner_inventory,
};
use se_core::{
    admission::HumanTerminal,
    ops::{self, CliSelections},
    store_error::store_error,
};
use se_store::{Actor, Admission, RuntimeLease, Scope, Snapshot};
use se_types::{Read, Result, SeError, Sha256};
use sha2::{Digest, Sha256 as Hasher};
use std::{
    io::Read as ByteRead,
    sync::{Arc, Weak},
};
use zeroize::Zeroizing;
mod adoption;
mod codex;
pub(crate) mod external;
mod http;
#[cfg(feature = "remote")]
mod remote;

/// Whether a still-prepared credential may be used: only for read-only tool
/// discovery during its launch, never for an operation.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Pending {
    Discover,
    Refuse,
    ValidateOnly,
}
const RELAUNCH: &str = "relaunch the agent with `se launch AGENT`";
/// Purpose of the pin capability (`sec1.`) CLI, hooks and IPC present.
pub(crate) const SESSION_CAPABILITY: &str = "session";
#[derive(Clone)]
pub(crate) struct AdmissionContext {
    pub reads: se_store::ReadPhasePool,
    // Retained routers borrow admission authority; only the runtime and its
    // writer obligations own the lease after the admission fence is joined.
    pub lease: Weak<HostLease>,
    pub owner: se_types::HumanId,
    pub generation: se_types::Generation,
    pub image_sha256: se_types::Sha256,
    pub state_directory: std::path::PathBuf,
    pub configuration: Option<se_config::config_policy::ConfigFile>,
    /// Exact selected configuration file; absent when the embedded caller
    /// configured values without a file. The origin label is derived here so
    /// the host never invents an origin for in-memory configuration.
    pub configuration_file: Option<std::path::PathBuf>,
    pub prepared_requests: Arc<std::sync::OnceLock<crate::PreparedRequestProofs>>,
    pub external: Arc<crate::external::ExternalRegistry>,
}
/// A successful owner MAC is channel-bound. Its digest lets each subsequent
/// call detect machine-key replacement without retaining another secret copy.
pub(crate) struct ConnectionGrant {
    pub owner_key: Option<Sha256>,
    pub(crate) guest: Option<crate::mcp_lease::LeaseGrant>,
    pub(crate) external_claim: Option<crate::external::PendingClaimHandle>,
    pub(crate) external_active: Arc<std::sync::Mutex<external::ActiveConnectionBinding>>,
}
impl ConnectionGrant {
    pub(crate) fn empty() -> Self {
        Self {
            owner_key: None,
            guest: None,
            external_claim: None,
            external_active: Default::default(),
        }
    }
    pub(crate) fn connection_ticket(&self) -> Option<crate::ConnectionTicket> {
        self.guest.as_ref().map(|guest| guest.ticket.clone())
    }
}
pub(crate) struct OperationMetadata {
    pub selections: Option<serde_json::Value>,
    pub presence: Option<crate::client::presence::OwnerPresence>,
}
impl AdmissionContext {
    /// Load the pinned original policy proof and validate its live session together.
    pub(crate) fn saved_session_capability(
        &self,
        profile: &std::path::Path,
        expected: Option<Sha256>,
        session: &crate::SessionIdentity,
    ) -> Result<se_types::Secret> {
        let expected = expected.ok_or_else(|| policy_error("original policy digest is absent"))?;
        let files = se_proc::NativeProfileFiles::open(profile).map_err(policy_error)?;
        let mut file = files
            .readback(&profile.join("host-policy.json"))
            .map_err(policy_error)?
            .ok_or_else(|| policy_error("original policy is absent"))?;
        let mut bytes = Zeroizing::new(Vec::new());
        std::io::Read::by_ref(&mut file)
            .take(1_048_577)
            .read_to_end(&mut bytes)
            .map_err(policy_error)?;
        if bytes.len() > 1_048_576
            || <[u8; 32]>::from(Hasher::digest(bytes.as_slice())) != *expected.as_bytes()
        {
            return Err(policy_error(
                "original policy digest differs or exceeds its bound",
            ));
        }
        let mut policy: serde_json::Value = serde_json::from_slice(&bytes).map_err(policy_error)?;
        let proof = policy
            .pointer_mut("/mcp/stateengine/headers/X-StateEngine-Session-Proof")
            .map(serde_json::Value::take)
            .ok_or_else(|| policy_error("session proof is absent"))?;
        let serde_json::Value::String(proof) = proof else {
            return Err(policy_error("session proof is not a string"));
        };
        let proof = Zeroizing::new(proof);
        let credential = se_types::Secret::new(proof.as_bytes().to_vec())?;
        self.verify_session_capability(&credential, session)?;
        Ok(credential)
    }

    pub(crate) fn lease(&self) -> Result<Arc<HostLease>> {
        self.lease.upgrade().ok_or_else(|| {
            SeError::new(se_types::Detail::RuntimeNotRunning(
                se_types::details::RuntimeNotRunning {
                    op: "host admission".into(),
                    reason: "this retained handle's original host lease has been released".into(),
                },
            ))
        })
    }
    pub fn handshake(&self, pending: &mut PendingIpcHandshake) -> Result<ConnectionGrant> {
        if let HandshakeInput::Call(crate::ClientHello {
            authority: PresentedAuthority::GuestBootstrap(cwd),
            ..
        }) = pending.input()
        {
            return self.guest_handshake(pending.peer(), cwd);
        }
        if let HandshakeInput::Call(crate::ClientHello {
            authority: PresentedAuthority::SessionBootstrap(secret),
            ..
        }) = pending.input()
        {
            return self.session_handshake(pending.peer(), secret);
        }
        if let HandshakeInput::Call(crate::ClientHello {
            authority: PresentedAuthority::ExternalClaim(claim),
            ..
        }) = pending.input()
        {
            return self.external_claim_handshake(pending.peer(), claim);
        }
        let mut phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let result = (|| {
            self.check_generation(&phase)?;
            match pending.input() {
                HandshakeInput::Call(hello) => match &hello.authority {
                    PresentedAuthority::OwnerProof { .. } => {
                        self.owner_handshake(&mut phase, pending)
                    }
                    PresentedAuthority::Session(secret) => {
                        self.session(&phase, secret)?;
                        Ok(ConnectionGrant::empty())
                    }
                    PresentedAuthority::ExternalSession(secret) => {
                        self.external_session(&phase, pending.peer(), secret)?;
                        Ok(ConnectionGrant::empty())
                    }
                    PresentedAuthority::ExternalClaim(_)
                    | PresentedAuthority::GuestBootstrap(_)
                    | PresentedAuthority::SessionBootstrap(_)
                    | PresentedAuthority::Lease(_) => Err(SeError::invalid(
                        "guest credential",
                        "the native bootstrap connection that issued it",
                    )),
                    PresentedAuthority::Launch(_) => Err(SeError::invalid(
                        "launch credential",
                        "the dedicated prepared launch-activation route",
                    )),
                },
                HandshakeInput::Stop(_) => self.owner_handshake(&mut phase, pending),
                HandshakeInput::Rebind(_) => Err(SeError::invalid(
                    "rebind",
                    "the dedicated native restart route",
                )),
            }
        })();
        super::executor::close_read(result, phase.close())
    }
    fn owner_handshake(
        &self,
        phase: &mut se_store::ReadPhase,
        pending: &mut PendingIpcHandshake,
    ) -> Result<ConnectionGrant> {
        self.owner_peer(phase, pending.peer())?;
        let key = self.machine_key()?;
        pending.verify_owner_mac(&key)?;
        Ok(ConnectionGrant {
            owner_key: Some(Sha256::from_bytes(Hasher::digest(key.expose()).into())),
            guest: None,
            external_claim: None,
            external_active: Default::default(),
        })
    }
    /// One native caller check shared by ordinary operations and the closed
    /// remote Owner controls. The latter still require actual human presence.
    pub(crate) fn caller(
        &self,
        phase: &mut se_store::ReadPhase,
        peer: &PeerProof,
        connection: &PresentedAuthority,
        override_authority: Option<&PresentedAuthority>,
        grant: &ConnectionGrant,
        presence: Option<&crate::client::presence::OwnerPresence>,
    ) -> Result<(Admission, HumanTerminal)> {
        if let Some(res) = self.external_caller(phase, peer, connection, override_authority) {
            return res;
        }
        Ok(match override_authority {
            Some(PresentedAuthority::Lease(secret)) => (
                self.lease_caller(phase, peer, connection, grant, secret)?,
                HumanTerminal::Refused {
                    reason: "a leased connection cannot become an owner terminal".into(),
                },
            ),
            Some(PresentedAuthority::Session(secret)) => (
                self.session(phase, secret)?,
                HumanTerminal::Refused {
                    reason: "session authority cannot become an owner terminal".into(),
                },
            ),
            Some(_) => {
                return Err(SeError::invalid(
                    "per-call authority",
                    "a valid session override; OwnerProof is one-use handshake-only and Launch uses activation",
                ));
            }
            None => match connection {
                PresentedAuthority::Session(secret) => (
                    self.session(phase, secret)?,
                    HumanTerminal::Refused {
                        reason: "session authority cannot become an owner terminal".into(),
                    },
                ),
                PresentedAuthority::ExternalSession(_) | PresentedAuthority::ExternalClaim(_) => {
                    return Err(SeError::invalid(
                        "external seat",
                        "the external caller admission path",
                    ));
                }
                PresentedAuthority::OwnerProof { .. } => {
                    let key = self.machine_key()?;
                    let current = Sha256::from_bytes(Hasher::digest(key.expose()).into());
                    if grant.owner_key != Some(current) {
                        return Err(SeError::invalid(
                            "owner connection",
                            "the same current protected machine credential",
                        ));
                    }
                    // This rechecks current owner/ancestry against a complete
                    // protected inventory for every request, not just connect.
                    self.owner_peer(phase, peer)?;
                    let peer_owner = match peer.native().principal() {
                        se_proc::native_ipc::IpcPrincipal::Unix { uid } => uid.to_string(),
                        se_proc::native_ipc::IpcPrincipal::Windows { sid } => sid.clone(),
                    };
                    // Raw Owner IPC callers without CLI presence are still verified by
                    // `self.owner_peer(phase, peer)?` above and receive `HumanTerminal::Refused`
                    // below, so `human_only` ops always fail closed when `presence` is absent.
                    if presence.is_some() {
                        OwnerPresence::require_owner_cli(presence, peer, "owner IPC")?;
                    }
                    let terminal = match presence {
                        Some(observed) if observed.passes(&peer_owner) => {
                            HumanTerminal::OutsideAgentTree
                        }
                        Some(observed) => HumanTerminal::Refused {
                            reason: observed.refusal_reason(&peer_owner),
                        },
                        None => HumanTerminal::Refused {
                            reason: "the native CLI's human-presence observation is absent".into(),
                        },
                    };
                    (
                        Admission {
                            scope: Scope::Registry,
                            actor: Actor::Human(self.owner.clone()),
                            session: None,
                            generation: self.generation.get(),
                        },
                        terminal,
                    )
                }
                PresentedAuthority::Launch(_) => {
                    return Err(SeError::invalid(
                        "launch authority",
                        "the dedicated activation route",
                    ));
                }
                PresentedAuthority::GuestBootstrap(_)
                | PresentedAuthority::SessionBootstrap(_)
                | PresentedAuthority::Lease(_) => {
                    return Err(SeError::invalid(
                        "guest connection",
                        "its current channel-bound guest ticket",
                    ));
                }
            },
        })
    }
    #[cfg(test)]
    pub fn operation(
        &self,
        peer: &PeerProof,
        connection: &PresentedAuthority,
        override_authority: Option<&PresentedAuthority>,
        grant: &ConnectionGrant,
        raw: RawOperation,
        metadata: OperationMetadata,
    ) -> Result<HostedCall> {
        self.with_operation(
            (peer, connection),
            override_authority,
            grant,
            raw,
            metadata,
            |phase, call| super::executor::close_read(Ok(call), phase.close()),
        )
    }
    pub fn with_operation<T>(
        &self,
        native: (&PeerProof, &PresentedAuthority),
        override_authority: Option<&PresentedAuthority>,
        grant: &ConnectionGrant,
        raw: RawOperation,
        metadata: OperationMetadata,
        finish: impl FnOnce(se_store::ReadPhase, HostedCall) -> Result<T>,
    ) -> Result<T> {
        let (peer, connection) = native;
        let mut phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let result = (|| {
            self.check_generation(&phase)?;
            let operation = ops::decode_operation(&raw.name, raw.arguments, raw.key.as_ref())?;
            let selections: Option<CliSelections> = metadata
                .selections
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| {
                    SeError::invalid("CLI selections", "the core's closed CliSelections object")
                })?;
            if let Some(selection) = &selections {
                selection.validate()?;
            }
            let (mut admission, terminal) = self.caller(
                &mut phase,
                peer,
                connection,
                override_authority,
                grant,
                metadata.presence.as_ref(),
            )?;
            if let Some(project) = selections.as_ref().and_then(|value| value.project.as_ref()) {
                match (&admission.actor, &admission.scope) {
                    (Actor::Agent(_), Scope::Project(bound)) if bound != project => {
                        return Err(SeError::invalid(
                            "CLI project selection",
                            "the authenticated session's exact project",
                        ));
                    }
                    (Actor::Human(_), _) => admission.scope = Scope::Project(project.clone()),
                    _ => (),
                }
            }
            // Principal/scope admission precedes execution; Kernel::plan applies
            // presence policy to this verified terminal fact before any effects.
            let is_external_seat = matches!(
                override_authority.unwrap_or(connection),
                PresentedAuthority::ExternalSession(_)
            );
            if is_external_seat {
                se_core::admission::authorize_external_seat(operation.meta(), &admission)?;
            } else {
                se_core::admission::authorize(operation.meta(), &admission)?;
            }
            if matches!(&operation, ops::AnyOp::ProjectInit(_)) {
                OwnerPresence::require_owner_cli(metadata.presence.as_ref(), peer, "project.init")?;
            }
            let mut facts = allocate_facts()?;
            facts.door = if matches!(&operation, ops::AnyOp::HookClaude(_)) {
                se_store::Door::Hook
            } else if selections.is_some() {
                se_store::Door::Cli
            } else {
                se_store::Door::Mcp
            };
            let remote_credential = if operation.is_remote() {
                match override_authority.unwrap_or(connection) {
                    PresentedAuthority::Session(secret) => Some(remote_credential(&phase, secret)?),
                    _ => None,
                }
            } else {
                None
            };
            Ok(HostedCall {
                remote_credential,
                input: HostedInput::Operation(operation),
                kernel: self.kernel(facts)?,
                admission,
                terminal,
                selections,
            })
        })();
        match result {
            Ok(call) => finish(phase, call),
            Err(error) => super::executor::close_read(Err(error), phase.close()),
        }
    }
    /// MCP over loopback HTTP: a current session bearer only. This transport has
    /// no owner proof, launch activation or per-call authority override (§7.3).
    /// The shared consumer has already decoded the tool through core's registry.
    pub fn with_mcp_call<T>(
        &self,
        secret: &se_types::Secret,
        operation: ops::AnyOp,
        finish: impl FnOnce(se_store::ReadPhase, HostedCall) -> Result<T>,
    ) -> Result<T> {
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let result = (|| {
            self.check_generation(&phase)?;
            let admission = self.credential(&phase, secret, crate::MCP_BEARER_PURPOSE)?;
            se_core::admission::authorize(operation.meta(), &admission)?;
            let mut facts = allocate_facts()?;
            facts.door = se_store::Door::Mcp;
            let remote_credential = operation
                .is_remote()
                .then(|| remote_credential(&phase, secret))
                .transpose()?;
            Ok(HostedCall {
                remote_credential,
                input: HostedInput::Operation(operation),
                kernel: self.kernel(facts)?,
                admission,
                terminal: HumanTerminal::Refused {
                    reason: "session authority cannot become an owner terminal".into(),
                },
                selections: None,
            })
        })();
        match result {
            Ok(call) => finish(phase, call),
            Err(error) => super::executor::close_read(Err(error), phase.close()),
        }
    }
    pub fn mcp_principal(&self, secret: &se_types::Secret) -> Result<crate::mcp::McpPrincipal> {
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let result = (|| {
            self.check_generation(&phase)?;
            let admission = self.credential(&phase, secret, crate::MCP_BEARER_PURPOSE)?;
            match (admission.scope, admission.actor) {
                (Scope::Project(project), Actor::Agent(agent)) => Ok(crate::mcp::McpPrincipal {
                    project,
                    agent: Some(agent),
                }),
                _ => Err(SeError::invalid(
                    "MCP caller",
                    "an authenticated agent in its bound project",
                )),
            }
        })();
        super::executor::close_read(result, phase.close())
    }
    /// Read-only MCP methods still require the same current session bearer.
    pub fn check_session(&self, secret: &se_types::Secret) -> Result<()> {
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let result = (|| {
            self.check_generation(&phase)?;
            self.credential_in(&phase, secret, crate::MCP_BEARER_PURPOSE, Pending::Discover)
                .map(drop)
        })();
        super::executor::close_read(result, phase.close())
    }
    /// Re-presenting a protected launch proof uses the normal current-session
    /// verifier, including expiry, revocation and unproved-stop fences.
    pub(crate) fn verify_session_capability(
        &self,
        secret: &se_types::Secret,
        expected: &crate::SessionIdentity,
    ) -> Result<()> {
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let admitted = match (|| -> Result<Admission> {
            self.check_generation(&phase)?;
            let admitted = self.session(&phase, secret)?;
            if admitted.scope != Scope::Project(expected.project.clone())
                || admitted.actor != Actor::Agent(expected.agent.clone())
                || admitted.session.as_ref() != Some(&expected.session)
            {
                return Err(SeError::new(se_types::Detail::CapabilityInvalid(
                    se_types::details::CapabilityInvalid {
                        subject: "presented".into(),
                        reason: "credential belongs to another launched session".into(),
                        next_step: "Present the original proof for this agent's current session."
                            .into(),
                    },
                )));
            }
            Ok(admitted)
        })() {
            Ok(admitted) => admitted,
            Err(error) => return super::executor::close_read(Err(error), phase.close()),
        };
        let mut read = phase
            .into_snapshot(se_core::admission::read_scope(&admitted))
            .map_err(|error| store_error(&error))?;
        let result = (|| {
            let current = se_core::scope::require_present(
                read.session(expected.session.clone())
                    .map_err(|error| store_error(&error))?,
                "session capability owner",
                "Reconcile the original launched session.",
            )?;
            if !matches!(
                current.current.body,
                se_store::EventBody::SessionActivated { .. }
            ) {
                return Err(SeError::new(se_types::Detail::CapabilityInvalid(
                    se_types::details::CapabilityInvalid {
                        subject: "presented".into(),
                        reason: "launched session is no longer active".into(),
                        next_step: RELAUNCH.into(),
                    },
                )));
            }
            Ok(())
        })();
        super::executor::close_read(result, read.close())
    }
    fn kernel(&self, facts: se_core::dispatch::CallFacts) -> Result<se_core::dispatch::Kernel> {
        let kernel =
            se_core::dispatch::Kernel::new(facts)?.with_command_home(&self.state_directory);
        match &self.configuration {
            Some(configuration) => {
                let mut kernel = kernel.with_configuration(configuration.clone())?;
                if let Some(file) = &self.configuration_file {
                    kernel = kernel.with_config_origin(format!("config.toml {}", file.display()));
                }
                Ok(kernel)
            }
            None => Ok(kernel),
        }
    }
    fn session(&self, phase: &se_store::ReadPhase, secret: &se_types::Secret) -> Result<Admission> {
        self.credential(phase, secret, SESSION_CAPABILITY)
    }
    /// One active credential of exactly `purpose`. The pin capability and the
    /// HTTP bearer are separate secrets (section 70 §2.2): neither is accepted
    /// on the other's transport.
    fn credential(
        &self,
        phase: &se_store::ReadPhase,
        secret: &se_types::Secret,
        purpose: &'static str,
    ) -> Result<Admission> {
        self.credential_in(phase, secret, purpose, Pending::Refuse)
    }
    fn credential_in(
        &self,
        phase: &se_store::ReadPhase,
        secret: &se_types::Secret,
        purpose: &'static str,
        pending: Pending,
    ) -> Result<Admission> {
        let hash: [u8; 32] = Hasher::digest(secret.expose()).into();
        let credential = match phase.credential(hash).map_err(|e| store_error(&e))? {
            Read::Present { value } => value,
            Read::Absent { .. } => {
                return Err(SeError::invalid(
                    "session credential",
                    "a present active session credential; no owner fallback",
                ));
            }
            Read::Unreadable { reason, .. } => {
                return Err(se_core::scope::unreadable("session credential", &reason));
            }
            Read::Unknown { what } => {
                return Err(se_core::scope::unreadable("session credential", &what));
            }
        };
        let now = super::start::now_unix_micros()?;
        // A launched provider lists its tools before its launch activates. Only
        // that discovery may use a still-prepared credential, and only while it
        // is the agent's current launch before its activation deadline. Each
        // refusal names its own reason and next step; none echoes the secret.
        let refusal =
            if credential.purpose != purpose {
                Some((
                    format!("issued for another purpose, not `{purpose}`"),
                    "present the credential this transport was issued",
                ))
            } else if credential.expires_at_us <= now {
                Some(("expired".to_owned(), RELAUNCH))
            } else {
                match credential.state {
                // Reconciliation could not prove this launch stopped: its agent
                // stays fenced until the owner releases it, active or not.
                _ if pending != Pending::Discover
                    && phase.credential_stop_unproved(hash).map_err(|e| store_error(&e))? =>
                {
                    Some((
                        "fenced: StateEngine could not prove this agent's earlier process stopped"
                            .to_owned(),
                        "the project owner checks the agent, then stops or releases it",
                    ))
                }
                se_store::CredentialState::Active => None,
                se_store::CredentialState::Revoked => Some((
                    "revoked: this launch was stopped or superseded".to_owned(),
                    RELAUNCH,
                )),
                // An expired or superseded preparation is invalid; only a live,
                // current one that has not finished starting is retryable.
                se_store::CredentialState::Prepared if now >= credential.activation_deadline_us => {
                    Some(("past its launch activation deadline".to_owned(), RELAUNCH))
                }
                se_store::CredentialState::Prepared
                    if phase.credential_superseded(hash).map_err(|e| store_error(&e))? =>
                {
                    Some(("superseded by a later launch of this agent".to_owned(), RELAUNCH))
                }
                se_store::CredentialState::Prepared => {
                    if pending != Pending::ValidateOnly {
                        self.observe_prepared(phase, &credential, hash, purpose)?;
                    }
                    if pending == Pending::Refuse {
                        return Err(SeError::new(se_types::Detail::SessionNotActive(
                            se_types::details::SessionNotActive {
                                subject: credential.session.as_str().to_owned(),
                            },
                        )));
                    }
                    None
                }
            }
            };
        if let Some((reason, next_step)) = refusal {
            return Err(SeError::new(se_types::Detail::CapabilityInvalid(
                se_types::details::CapabilityInvalid {
                    subject: "presented".into(),
                    reason,
                    next_step: next_step.into(),
                },
            )));
        }
        Ok(Admission {
            scope: Scope::Project(credential.project),
            actor: Actor::Agent(credential.agent),
            session: Some(credential.session),
            generation: self.generation.get(),
        })
    }
    pub(crate) fn machine_key(&self) -> Result<se_types::Secret> {
        let path = self.state_directory.join("credential");
        let lease = self.lease()?;
        let mut file = match lease.files().readback(&path).map_err(|e| store_error(&e))? {
            Read::Present { value } => value,
            _ => {
                return Err(SeError::invalid(
                    "machine credential",
                    "a present protected 32-byte credential from explicit init",
                ));
            }
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(33));
        (&mut file)
            .take(33)
            .read_to_end(&mut bytes)
            .map_err(|e| se_core::scope::unreadable("machine credential", &e.to_string()))?;
        if bytes.len() != 32 {
            return Err(SeError::invalid(
                "machine credential",
                "exactly 32 protected bytes",
            ));
        }
        se_types::Secret::new(std::mem::take(&mut *bytes))
    }
    fn owner_peer(&self, phase: &mut se_store::ReadPhase, peer: &PeerProof) -> Result<()> {
        // This finite auth phase deliberately retains its SQL pin through the
        // protected readback and bounded native ancestry observation below.
        // machine_key likewise reads a protected file before the phase closes;
        // none of these synchronous reads submits a write or awaits the network.
        let lease = self.lease()?;
        let inventory = phase
            .owner_guard(lease.files(), owner_budget()?)
            .map_err(|e| store_error(&e))?;
        if inventory.owners.as_slice() != [self.owner.clone()] {
            return Err(SeError::invalid(
                "host owner",
                "the same current protected store owner",
            ));
        }
        let records = decode_owner_inventory(&inventory)?;
        let native = peer.native();
        let start = crate::host_process::proc_start(native.started());
        let observed = se_proc::observe_owner(
            se_proc::OwnerTarget::Process {
                pid: se_proc::ProcessId(native.pid()),
                start: &start,
            },
            &records,
        )
        .map_err(|e| se_core::scope::unreadable("native IPC peer ancestry", &e.to_string()))?;
        let owner = match observed.owner() {
            se_proc::NativeOwner::Unix {
                real_uid,
                effective_uid,
            } if real_uid == effective_uid => effective_uid.to_string(),
            se_proc::NativeOwner::Windows { sid } => sid.clone(),
            _ => {
                return Err(SeError::invalid(
                    "native peer owner",
                    "matching real and effective OS users",
                ));
            }
        };
        let expected = match native.principal() {
            se_proc::native_ipc::IpcPrincipal::Unix { uid } => uid.to_string(),
            se_proc::native_ipc::IpcPrincipal::Windows { sid } => sid.clone(),
        };
        if owner != expected {
            return Err(SeError::new(se_types::Detail::OsUserMismatch(
                se_types::details::OsUserMismatch {
                    expected,
                    actual: owner,
                },
            )));
        }
        if !observed.agent_trees().is_empty() {
            return Err(SeError::new(se_types::Detail::OwnerRequired(
                se_types::details::OwnerRequired {
                    op: "IPC owner".into(),
                },
            )));
        }
        // Only peer OS identity and native ancestry were observed here. Local
        // CLI provenance checks ambient markers; host flags are never peer facts.
        Ok(())
    }

    pub(crate) fn check_generation(&self, phase: &se_store::ReadPhase) -> Result<()> {
        match phase.runtime_owner().map_err(|e| store_error(&e))? {
            Read::Present { value } if value.generation == self.generation => Ok(()),
            _ => Err(SeError::invalid(
                "host generation",
                "the same present committed runtime owner generation",
            )),
        }
    }
}
impl HostedRuntime {
    pub(crate) fn admission_context(&self) -> AdmissionContext {
        AdmissionContext {
            configuration: self.configuration.clone(),
            configuration_file: self.configuration_file.clone(),
            prepared_requests: self.prepared_requests.clone(),
            external: self.execution.external.clone(),
            reads: self.admission_reads.clone(),
            lease: Arc::downgrade(&self.lease),
            owner: self.owner.clone(),
            generation: self.generation(),
            image_sha256: self.image_sha256,
            state_directory: self.state_directory.clone(),
        }
    }
}

fn remote_credential(
    phase: &se_store::ReadPhase,
    secret: &se_types::Secret,
) -> Result<(se_store::RecordId, [u8; 32])> {
    let hash: [u8; 32] = Hasher::digest(secret.expose()).into();
    match phase.credential(hash).map_err(|e| store_error(&e))? {
        Read::Present { value } if value.state == se_store::CredentialState::Active => {
            Ok((value.credential, hash))
        }
        _ => Err(SeError::invalid(
            "remote source credential",
            "the exact already-admitted active credential",
        )),
    }
}

fn policy_error(cause: impl std::fmt::Display) -> SeError {
    se_core::scope::unreadable("SE Code capability policy", &cause.to_string())
}
