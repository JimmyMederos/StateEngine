//! Native admission for external seat claims, external session capabilities,
//! and out-of-band Owner external-seat controls.
use super::*;
use crate::external::{
    EXTERNAL_SESSION_CAPABILITY, ExternalClaimBootstrap, ExternalRequest, PendingClaimHandle,
    lifecycle::resolve_external_agent, wait::WaitPrincipal,
};
use se_store::{EventBody, SessionSurface};
use se_types::{AgentId, ProjectId, Result, SeError, SessionId};
use std::sync::Arc;

mod owner;

/// Admitted external IPC request ready for async execution in `serve.rs`.
pub(crate) enum ExternalCall {
    ClaimOpen {
        handle: PendingClaimHandle,
    },
    ClaimWait {
        claim_id: String,
        peer_binding: Vec<u8>,
        connection_nonce: [u8; 32],
    },
    /// `chief_home` keeps the Chief of Staff's seat beside a project scope.
    List {
        project: Option<ProjectId>,
        chief_home: Option<ProjectId>,
    },
    Approve {
        claim_id: String,
    },
    ApproveTarget {
        project: Option<ProjectId>,
        target: String,
    },
    Revoke {
        project: ProjectId,
        agent: String,
    },
    MailWait {
        principal: WaitPrincipal,
        after: Option<se_types::Cursor>,
        timeout_ms: u64,
    },
    /// The Owner waiting as an external seat that has no live lease.
    SeatMailWait {
        project: ProjectId,
        agent: AgentId,
        after: Option<se_types::Cursor>,
        timeout_ms: u64,
    },
    SessionActivity {
        lease: crate::external::ActiveLease,
        state: crate::external::ActivityState,
    },
    ToolApprovalList {
        project: Option<ProjectId>,
        chief_home: Option<ProjectId>,
    },
    ToolApprovalDecide {
        project: Option<ProjectId>,
        chief_home: Option<ProjectId>,
        target: String,
        exact_id: bool,
        approve: bool,
        reason: Option<String>,
    },
}

impl ExternalCall {
    /// Calls that mint or retire a seat run to completion on the host even if
    /// their client disconnects, so a committed seat is always recorded or rolled back.
    pub(crate) fn must_complete(&self) -> bool {
        matches!(
            self,
            Self::Approve { .. }
                | Self::ApproveTarget { .. }
                | Self::Revoke { .. }
                | Self::ToolApprovalDecide { .. }
        )
    }
}

impl AdmissionContext {
    pub(super) fn external_caller(
        &self,
        phase: &se_store::ReadPhase,
        peer: &PeerProof,
        connection: &PresentedAuthority,
        override_authority: Option<&PresentedAuthority>,
    ) -> Option<Result<(Admission, HumanTerminal)>> {
        if matches!(
            connection,
            PresentedAuthority::ExternalSession(_) | PresentedAuthority::ExternalClaim(_)
        ) && override_authority.is_some()
        {
            return Some(Err(SeError::invalid(
                "external seat connection",
                "one immutable seat per connection without in-band identity switching",
            )));
        }
        match (override_authority, connection) {
            (Some(PresentedAuthority::ExternalSession(secret)), _)
            | (None, PresentedAuthority::ExternalSession(secret)) => {
                Some(self.external_session(phase, peer, secret).map(|admission| {
                    (
                        admission,
                        HumanTerminal::Refused {
                            reason: "external seat authority cannot become an owner terminal"
                                .into(),
                        },
                    )
                }))
            }
            (None, PresentedAuthority::ExternalClaim(_)) => Some(Err(SeError::invalid(
                "external claim",
                "out-of-band Owner approval (`se external approve <claim-id>`) before running operations",
            ))),
            _ => None,
        }
    }

    /// Authenticate a local external harness or bridge opening a pending external claim.
    /// Verifies same OS account, a peer outside every managed agent tree, current host
    /// generation, registered project, and external-eligible agent, and records the
    /// peer's observed executable path and `peer_image_sha256` for Owner review and
    /// lease pinning on approval.
    pub(crate) fn external_claim_handshake(
        &self,
        peer: &PeerProof,
        claim: &ExternalClaimBootstrap,
    ) -> Result<ConnectionGrant> {
        claim.validate()?;
        let local = se_proc::native_ipc::observe_ipc_self().map_err(|error| {
            se_core::scope::unreadable("native host identity", &error.to_string())
        })?;
        if peer.native().principal() != local.principal() {
            return Err(SeError::invalid(
                "external seat bridge",
                "the same native OS account as the host",
            ));
        }
        #[cfg(target_os = "macos")]
        if peer.native().image_sha256() != self.image_sha256 {
            return Err(SeError::invalid(
                "external seat bridge",
                "the installed StateEngine executable (mapped-image pinning for non-`se` external harnesses is supported on Linux and Windows; macOS does not yet prove a mapped image backing)",
            ));
        }
        // Only the Owner outside every managed agent tree may open a claim. This
        // runs before any cwd, project or seat lookup and before a pending slot
        // is taken, so a managed agent learns nothing and holds no slot.
        let mut owner_phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let outside = self
            .check_generation(&owner_phase)
            .and_then(|()| self.owner_peer(&mut owner_phase, peer, OwnerInventoryMode::Write))
            .map(drop)
            .map_err(claim_refusal);
        crate::runtime::executor::close_read(outside, owner_phase.close())?;
        let project = match &claim.project {
            Some(project) => project.clone(),
            None => {
                let cwd = std::fs::canonicalize(claim.cwd.to_local()?).map_err(|error| {
                    se_core::scope::unreadable("current directory", &error.to_string())
                })?;
                self.guest_project(&cwd)?
            }
        };
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        if let Err(error) = self.check_generation(&phase) {
            return crate::runtime::executor::close_read(Err(error), phase.close());
        }
        let (agent_id, agent_name, _) = resolve_external_agent(
            phase,
            &project,
            &self.owner,
            self.generation.get(),
            &claim.agent,
            true,
        )?;
        let now_us = super::super::start::now_unix_micros()?;
        let bridge = Arc::new(std::sync::Mutex::new(BridgeBinding::default()));
        let handle = self
            .external
            .open_claim(crate::external::registry::NewClaim {
                project_id: project,
                agent_id,
                agent_name,
                peer_binding: peer.native().binding(),
                peer_pid: peer.native().pid(),
                peer_executable: peer_executable_display(peer),
                peer_image_sha256: *peer.native().image_sha256().as_bytes(),
                connection_nonce: claim.connection_nonce,
                host_generation: self.generation,
                now_us,
                bridge: Arc::clone(&bridge),
            })?;
        Ok(ConnectionGrant {
            owner_key: None,
            guest: None,
            external_claim: Some(handle),
            external_active: bridge,
        })
    }

    /// Authenticate an active external seat capability and verify host-generation
    /// binding, same native OS principal, and exact `peer_image_sha256` pinning.
    pub(crate) fn external_session(
        &self,
        phase: &se_store::ReadPhase,
        peer: &PeerProof,
        secret: &se_types::Secret,
    ) -> Result<Admission> {
        self.external_session_for_peer(phase, &ExternalPeerIdentity::from_peer(peer), secret)
    }

    /// Authenticate an active external seat capability against a previously
    /// observed native peer identity (for parked async waits and event streams).
    pub(crate) fn external_session_for_peer(
        &self,
        phase: &se_store::ReadPhase,
        peer: &ExternalPeerIdentity,
        secret: &se_types::Secret,
    ) -> Result<Admission> {
        let admission = self.credential(phase, secret, EXTERNAL_SESSION_CAPABILITY)?;
        let session_id = admission
            .session
            .clone()
            .ok_or_else(|| SeError::invalid("external seat", "an active session ID"))?;
        let (Scope::Project(project_id), Actor::Agent(agent_id)) =
            (&admission.scope, &admission.actor)
        else {
            return Err(SeError::invalid(
                "external seat",
                "a project-scoped external agent session",
            ));
        };
        let rec = se_core::scope::require_present(
            phase
                .agent_session(project_id, agent_id, &session_id)
                .map_err(|e| store_error(&e))?,
            "external seat session",
            "Reconnect your external bridge and re-approve with `se external approve`.",
        )?;
        let orig = rec.original.as_deref().unwrap_or(&rec.current);
        let EventBody::SessionPrepared {
            surface: Some(SessionSurface::External),
            generation,
            ..
        } = &orig.body
        else {
            return Err(SeError::invalid(
                "external seat session",
                "a session prepared for an external seat",
            ));
        };
        if *generation != self.generation.get() {
            return Err(SeError::new(se_types::Detail::CapabilityInvalid(
                se_types::details::CapabilityInvalid {
                    subject: "external seat".into(),
                    reason: "host restarted since this external seat was approved".into(),
                    next_step: "Approve your external bridge's new claim with `se external approve <agent>`, or restart the bridge (`se mcp --stdio --as <agent>`) as the Owner outside every agent tree.".into(),
                },
            )));
        }
        if !matches!(rec.current.body, EventBody::SessionActivated { .. }) {
            return Err(SeError::new(se_types::Detail::CapabilityInvalid(
                se_types::details::CapabilityInvalid {
                    subject: "external seat".into(),
                    reason: "external seat is no longer active".into(),
                    next_step: "Reconnect your external bridge and approve a fresh claim.".into(),
                },
            )));
        }
        let local = se_proc::native_ipc::observe_ipc_self().map_err(|error| {
            se_core::scope::unreadable("native host identity", &error.to_string())
        })?;
        if peer.principal != *local.principal() {
            return Err(SeError::new(se_types::Detail::CapabilityInvalid(
                se_types::details::CapabilityInvalid {
                    subject: "external seat".into(),
                    reason: "presenting process belongs to a different OS account than the host"
                        .into(),
                    next_step: "Present this external seat capability from the same native OS user and approved binary.".into(),
                },
            )));
        }
        let now_us = super::super::start::now_unix_micros()?;
        let lease = self
            .external
            .active_lease(project_id, agent_id, now_us)?
            .filter(|lease| lease.session_id == session_id)
            .ok_or_else(|| {
                SeError::new(se_types::Detail::CapabilityInvalid(
                    se_types::details::CapabilityInvalid {
                        subject: "external seat".into(),
                        reason: "external seat lease is no longer active".into(),
                        next_step: "Reconnect your external bridge and approve a fresh claim."
                            .into(),
                    },
                ))
            })?;
        if peer.image_sha256 != lease.peer_image_sha256 {
            return Err(SeError::new(se_types::Detail::CapabilityInvalid(
                se_types::details::CapabilityInvalid {
                    subject: "external seat".into(),
                    reason: "presenting executable image does not match the binary approved for this external seat".into(),
                    next_step: "Present this external seat capability only from the exact binary that opened and received approval for the claim.".into(),
                },
            )));
        }
        Ok(admission)
    }

    /// Admit an `IpcRequest::External` frame under strict per-variant authority rules.
    pub(crate) fn admit_external(
        &self,
        peer: &PeerProof,
        connection: &PresentedAuthority,
        override_authority: Option<&PresentedAuthority>,
        grant: &ConnectionGrant,
        presence: Option<&crate::client::presence::OwnerPresence>,
        request: ExternalRequest,
    ) -> Result<ExternalCall> {
        request.validate()?;
        let mut pin = Some(self.reads.read_phase().map_err(|e| store_error(&e))?);
        let res = (|| {
            self.check_generation(owner::pinned(&mut pin)?)?;
            let caller = (peer, connection, override_authority, grant, presence);
            let mut require_owner = |op: &str| -> Result<()> {
                self.require_external_owner(owner::pinned(&mut pin)?, caller, op)
            };
            match request {
                ExternalRequest::ClaimOpen => {
                    self.admit_claim_open(peer, connection, override_authority, grant)
                }
                ExternalRequest::ClaimWait { claim_id } => {
                    self.admit_claim_wait(peer, connection, override_authority, grant, claim_id)
                }
                ExternalRequest::List { project } => {
                    require_owner("external.list")?;
                    let chief_home = match project {
                        Some(_) => self.coordination_home(&mut pin)?,
                        None => None,
                    };
                    Ok(ExternalCall::List {
                        project,
                        chief_home,
                    })
                }
                ExternalRequest::Approve { claim_id } => {
                    require_owner("external.approve")?;
                    Ok(ExternalCall::Approve { claim_id })
                }
                ExternalRequest::ApproveTarget { project, target } => {
                    require_owner("external.approve")?;
                    Ok(ExternalCall::ApproveTarget { project, target })
                }
                ExternalRequest::Revoke { project, agent } => {
                    require_owner("external.revoke")?;
                    let project = project.ok_or_else(|| {
                        SeError::new(se_types::Detail::ProjectRequired(
                            se_types::details::ProjectRequired { choices: vec![] },
                        ))
                    })?;
                    Ok(ExternalCall::Revoke { project, agent })
                }
                ExternalRequest::MailWait {
                    project,
                    agent,
                    after,
                    timeout_ms,
                } => self.admit_mail_wait(&mut pin, caller, project, agent, after, timeout_ms),
                ExternalRequest::SessionActivity {
                    project,
                    agent,
                    state,
                } => self
                    .admit_session_activity(&mut pin, caller, project, agent)
                    .map(|lease| ExternalCall::SessionActivity { lease, state }),
                ExternalRequest::ToolApprovalList { project } => {
                    require_owner("approval.list")?;
                    let chief_home = match project {
                        Some(_) => self.coordination_home(&mut pin)?,
                        None => None,
                    };
                    Ok(ExternalCall::ToolApprovalList {
                        project,
                        chief_home,
                    })
                }
                ExternalRequest::ToolApprovalDecide {
                    project,
                    target,
                    approve,
                    reason,
                    exact_id,
                } => {
                    require_owner(if approve {
                        "approval.approve"
                    } else {
                        "approval.deny"
                    })?;
                    let chief_home = match project {
                        Some(_) if !target.starts_with("apr_") => {
                            self.coordination_home(&mut pin)?
                        }
                        _ => None,
                    };
                    Ok(ExternalCall::ToolApprovalDecide {
                        project,
                        chief_home,
                        target,
                        exact_id,
                        approve,
                        reason,
                    })
                }
            }
        })();
        crate::runtime::executor::close_read(res, pin.map_or(Ok(()), se_store::ReadPhase::close))
    }

    fn admit_claim_open(
        &self,
        peer: &PeerProof,
        connection: &PresentedAuthority,
        override_authority: Option<&PresentedAuthority>,
        grant: &ConnectionGrant,
    ) -> Result<ExternalCall> {
        if override_authority.is_some()
            || !matches!(connection, PresentedAuthority::ExternalClaim(_))
        {
            return Err(SeError::invalid(
                "external claim open",
                "the bridge connection that opened this pending claim",
            ));
        }
        let handle = grant.external_claim.clone().ok_or_else(|| {
            SeError::invalid(
                "external claim",
                "an active pending claim on this connection",
            )
        })?;
        if handle.peer_binding != peer.native().binding()
            || handle.peer_image_sha256 != *peer.native().image_sha256().as_bytes()
            || handle.host_generation != self.generation
        {
            return Err(SeError::invalid(
                "external claim peer",
                "the exact bridge process and host generation that opened this claim",
            ));
        }
        Ok(ExternalCall::ClaimOpen { handle })
    }

    fn admit_claim_wait(
        &self,
        peer: &PeerProof,
        connection: &PresentedAuthority,
        override_authority: Option<&PresentedAuthority>,
        grant: &ConnectionGrant,
        claim_id: String,
    ) -> Result<ExternalCall> {
        if override_authority.is_some()
            || !matches!(connection, PresentedAuthority::ExternalClaim(_))
        {
            return Err(SeError::invalid(
                "external claim wait",
                "the bridge connection that opened this pending claim",
            ));
        }
        let handle = grant.external_claim.as_ref().ok_or_else(|| {
            SeError::invalid(
                "external claim",
                "an active pending claim on this connection",
            )
        })?;
        if handle.claim_id != claim_id
            || handle.peer_binding != peer.native().binding()
            || handle.peer_image_sha256 != *peer.native().image_sha256().as_bytes()
        {
            return Err(SeError::invalid(
                "external claim binding",
                "the exact claim ID and bridge process bound to this connection",
            ));
        }
        Ok(ExternalCall::ClaimWait {
            claim_id,
            peer_binding: handle.peer_binding.clone(),
            connection_nonce: handle.connection_nonce,
        })
    }

    fn admit_mail_wait(
        &self,
        pin: &mut owner::AdmissionPin,
        (peer, connection, override_authority, grant, presence): OwnerCaller<'_>,
        project: Option<ProjectId>,
        agent: Option<String>,
        after: Option<String>,
        timeout_ms: Option<u64>,
    ) -> Result<ExternalCall> {
        if matches!(
            connection,
            PresentedAuthority::ExternalSession(_) | PresentedAuthority::ExternalClaim(_)
        ) && override_authority.is_some()
        {
            return Err(SeError::invalid(
                "external seat connection",
                "one immutable seat per connection without in-band identity switching",
            ));
        }
        let timeout_ms = timeout_ms.unwrap_or(crate::external::DEFAULT_WAIT_TIMEOUT_MS);
        // Validate once: a reply echoes exactly this cursor, never a substitute.
        let after = after
            .map(|raw| {
                raw.parse::<se_types::Cursor>().map_err(|_| {
                    SeError::invalid(
                        "mail wait cursor",
                        "a cursor returned by a previous `se msg wait`; omit --after to wait from now",
                    )
                })
            })
            .transpose()?;
        let effective = override_authority.unwrap_or(connection);
        match effective {
            PresentedAuthority::ExternalSession(secret) => {
                let secret = Arc::new(se_types::Secret::new(secret.expose().to_vec())?);
                let admission = self.external_session(owner::pinned(pin)?, peer, &secret)?;
                check_bound_project(&admission, project.as_ref())?;
                Ok(ExternalCall::MailWait {
                    principal: WaitPrincipal::Credential {
                        secret,
                        purpose: EXTERNAL_SESSION_CAPABILITY,
                        external_peer: Some(ExternalPeerIdentity::from_peer(peer)),
                    },
                    after,
                    timeout_ms,
                })
            }
            PresentedAuthority::Session(secret) => {
                let secret = Arc::new(se_types::Secret::new(secret.expose().to_vec())?);
                let admission = self.managed_session(owner::pinned(pin)?, peer, &secret)?;
                check_bound_project(&admission, project.as_ref())?;
                Ok(ExternalCall::MailWait {
                    principal: WaitPrincipal::Credential {
                        secret,
                        purpose: SESSION_CAPABILITY,
                        external_peer: None,
                    },
                    after,
                    timeout_ms,
                })
            }
            PresentedAuthority::OwnerProof { .. } => {
                let (project, agent) = self.owner_seat(
                    pin,
                    (peer, connection, override_authority, grant, presence),
                    "msg.wait",
                    project,
                    agent,
                )?;
                let now_us = super::super::start::now_unix_micros()?;
                // A connected seat keeps its reported turn gating; without a
                // lease the Owner waits on the seat's inbox directly.
                Ok(
                    match self.external.active_lease(&project, &agent, now_us)? {
                        Some(lease) => ExternalCall::MailWait {
                            principal: WaitPrincipal::OwnerForExternal {
                                project: lease.project_id,
                                agent: lease.agent_id,
                                session_id: lease.session_id,
                                credential_id: lease.credential_id,
                                lease_generation: lease.lease_generation,
                            },
                            after,
                            timeout_ms,
                        },
                        None => ExternalCall::SeatMailWait {
                            project,
                            agent,
                            after,
                            timeout_ms,
                        },
                    },
                )
            }
            _ => Err(SeError::invalid(
                "mail wait authority",
                "an active external seat capability, managed session capability, or owner terminal with `--as <agent>`",
            )),
        }
    }

    /// Re-check a stream's session that [`Self::managed_session`] admitted.
    pub(crate) fn verify_session(
        &self,
        phase: &se_store::ReadPhase,
        secret: &se_types::Secret,
    ) -> Result<Admission> {
        self.session(phase, secret)
    }

    pub(crate) fn credential_record_id(
        &self,
        phase: &se_store::ReadPhase,
        secret: &se_types::Secret,
    ) -> Result<se_store::RecordId> {
        let hash: [u8; 32] = Hasher::digest(secret.expose()).into();
        match phase.credential(hash).map_err(|e| store_error(&e))? {
            Read::Present { value } => Ok(value.credential),
            Read::Absent { .. } => Err(SeError::invalid(
                "session credential",
                "a present active session credential",
            )),
            Read::Unreadable { reason, .. } => {
                Err(se_core::scope::unreadable("session credential", &reason))
            }
            Read::Unknown { what, .. } => {
                Err(se_core::scope::unreadable("session credential", &what))
            }
        }
    }

    /// Only the seat's own external capability, or an Owner naming the seat,
    /// may report its turns. Managed seats' turns are observed by the host.
    fn admit_session_activity(
        &self,
        pin: &mut owner::AdmissionPin,
        (peer, connection, override_authority, grant, presence): OwnerCaller<'_>,
        project: Option<ProjectId>,
        agent: Option<String>,
    ) -> Result<crate::external::ActiveLease> {
        match (override_authority, connection) {
            (
                Some(_),
                PresentedAuthority::ExternalSession(_) | PresentedAuthority::ExternalClaim(_),
            ) => Err(SeError::invalid(
                "external seat connection",
                "one immutable seat per connection without in-band identity switching",
            )),
            (Some(PresentedAuthority::ExternalSession(secret)), _)
            | (None, PresentedAuthority::ExternalSession(secret)) => {
                if agent.is_some() {
                    return Err(SeError::invalid(
                        "session activity target",
                        "no `--as`: an external seat reports only its own turns",
                    ));
                }
                let admission = self.external_session(owner::pinned(pin)?, peer, secret)?;
                check_bound_project(&admission, project.as_ref())?;
                let (Scope::Project(project), Actor::Agent(agent), Some(session)) =
                    (&admission.scope, &admission.actor, &admission.session)
                else {
                    return Err(SeError::invalid(
                        "session activity",
                        "an external seat bound to one project, agent and session",
                    ));
                };
                let now_us = super::super::start::now_unix_micros()?;
                self.external
                    .active_lease(project, agent, now_us)?
                    .filter(|lease| lease.session_id == *session)
                    .ok_or_else(crate::external::inactive_seat)
            }
            (_, PresentedAuthority::Session(_)) | (Some(PresentedAuthority::Session(_)), _) => {
                Err(SeError::invalid(
                    "session activity",
                    "an external seat; StateEngine observes managed agents' turns itself, so they never report activity",
                ))
            }
            _ => self.owner_external_lease(
                pin,
                (peer, connection, override_authority, grant, presence),
                "session.activity",
                project,
                agent,
            ),
        }
    }
}

/// Shared bridge connection binding state, serialized under one mutex so
/// `Approve` handoff and connection-close/timeout cleanup can never race
/// into stranding a committed seat.
#[derive(Default)]
pub(crate) struct BridgeBinding {
    pub closed: bool,
    pub active: Option<(ProjectId, AgentId, SessionId, u64)>,
}

/// The native caller facts an Owner check needs, passed as one unit.
type OwnerCaller<'a> = (
    &'a PeerProof,
    &'a PresentedAuthority,
    Option<&'a PresentedAuthority>,
    &'a ConnectionGrant,
    Option<&'a crate::client::presence::OwnerPresence>,
);

/// Active external lease binding attached to a bridge's connection grant.
pub(crate) type ActiveConnectionBinding = BridgeBinding;

/// Observed native peer identity retained from `PeerProof` for pinned
/// `ExternalSession` rechecks on parked waits and event streams.
#[derive(Clone, Debug)]
pub(crate) struct ExternalPeerIdentity {
    pub(crate) principal: se_proc::native_ipc::IpcPrincipal,
    pub(crate) image_sha256: [u8; 32],
}

impl ExternalPeerIdentity {
    pub(crate) fn from_peer(peer: &PeerProof) -> Self {
        Self {
            principal: peer.native().principal().clone(),
            image_sha256: *peer.native().image_sha256().as_bytes(),
        }
    }
}

/// Format the observed native executable path losslessly without silently
/// dropping non-UTF-8 paths or collapsing distinct byte/code-unit sequences.
fn peer_executable_display(peer: &PeerProof) -> Option<String> {
    Some(match peer.native().image().encoded() {
        se_types::PathEncoding::UnixBytes(bytes) => match std::str::from_utf8(bytes) {
            Ok(text) => text.to_owned(),
            Err(_) => {
                let mut out = String::from("unix-bytes:");
                for &b in bytes {
                    if b.is_ascii_graphic() && b != b'\\' {
                        out.push(char::from(b));
                    } else {
                        use std::fmt::Write as _;
                        let _ = write!(out, "\\x{b:02x}");
                    }
                }
                out
            }
        },
        se_types::PathEncoding::WindowsUtf16(units) => match String::from_utf16(units) {
            Ok(text) => text,
            Err(_) => {
                let mut out = String::from("windows-utf16:");
                for decoded in char::decode_utf16(units.iter().copied()) {
                    match decoded {
                        Ok(c) if !c.is_control() && c != '\\' => out.push(c),
                        Ok(c) => {
                            use std::fmt::Write as _;
                            let _ = write!(out, "\\u{{{:04x}}}", c as u32);
                        }
                        Err(err) => {
                            use std::fmt::Write as _;
                            let _ = write!(out, "\\u{{{:04x}}}", err.unpaired_surrogate());
                        }
                    }
                }
                out
            }
        },
    })
}

fn check_bound_project(admission: &Admission, requested: Option<&ProjectId>) -> Result<()> {
    if let Some(project) = requested
        && admission.scope != Scope::Project(project.clone())
    {
        return Err(SeError::invalid(
            "project selection",
            "the authenticated session's bound project",
        ));
    }
    Ok(())
}

/// Name the claim, not the generic IPC owner, when a managed agent tries one.
fn claim_refusal(error: SeError) -> SeError {
    match error.body.detail() {
        se_types::Detail::OwnerRequired(_) => SeError::new(se_types::Detail::OwnerRequired(
            se_types::details::OwnerRequired {
                op: "external seat claim".into(),
            },
        )),
        _ => error,
    }
}
