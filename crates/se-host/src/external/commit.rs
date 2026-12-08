//! Durable store batch builders and commit helpers for external seat approval
//! and revocation.
use super::*;
use crate::{
    HostedRouter,
    client::lease::Deadline,
    runtime::{WriteIdentity, start::now_unix_micros},
};
use se_core::store_error::store_error;
use se_store::{
    Actor, Admission, AtomicBatch, Consent, ContainmentFact, Door, EventBody, EventHeader,
    Expected, InputText, NewEvent, RecordId, RecordIdentity, RequestIdentity, Revision, Scope,
    SessionSurface, Snapshot,
};
use se_types::{AgentId, EventId, IdempotencyKey, ProjectId, Result, SeError, SessionId};
use sha2::{Digest, Sha256};
use std::num::NonZeroU64;

/// Resolve an agent selector (exact ID or display name) and verify external eligibility.
pub(crate) fn resolve_external_agent(
    phase: se_store::ReadPhase,
    project: &ProjectId,
    owner: &se_types::HumanId,
    generation: u64,
    selector: &str,
    require_external: bool,
) -> Result<(AgentId, String, se_store::Provider)> {
    let admission = Admission {
        scope: Scope::Project(project.clone()),
        actor: Actor::Human(owner.clone()),
        session: None,
        generation,
    };
    let mut snapshot = phase
        .into_snapshot(se_core::admission::read_scope(&admission))
        .map_err(|e| store_error(&e))?;
    let result = se_core::external_seat::resolve(&mut snapshot, selector, require_external);
    let closed = snapshot.close();
    crate::runtime::executor::close_read(result, closed)
}

pub(crate) struct ActiveExternalSession {
    pub session_id: SessionId,
    pub session_rev: Revision,
    pub lease_generation: Option<u64>,
    pub cred: Option<(RecordId, Revision)>,
}

pub(crate) enum LiveSeatCheck {
    Clear,
    StaleExternal(ActiveExternalSession, &'static str),
    LiveConflict(String),
}

use se_core::ops::AgentCommand;

/// Whether `project` is the coordination home, whose seat is the Chief of
/// Staff's and is never addressed with --project.
fn chief_home(snap: &mut impl Snapshot, project: &ProjectId) -> Result<bool> {
    let record = snap.project(project.clone()).map_err(|e| store_error(&e))?;
    Ok(
        matches!(&record, se_types::Read::Present { value } if se_core::chief::home_named(value).is_some()),
    )
}

/// A live-seat conflict that names the exact command, or says honestly why
/// no portable command can name this data home.
fn conflict(what: &str, command: Option<AgentCommand>) -> String {
    match command {
        Some(command) => format!("{what} `{}`", command.command),
        None => format!(
            "{what} the command for this data home. {}",
            AgentCommand::HOME_UNAVAILABLE
        ),
    }
}

pub(crate) fn inspect_live_seat(
    phase: se_store::ReadPhase,
    home: &std::path::Path,
    project: &ProjectId,
    owner: &se_types::HumanId,
    generation: u64,
    agent_id: &AgentId,
) -> Result<LiveSeatCheck> {
    let admission = Admission {
        scope: Scope::Project(project.clone()),
        actor: Actor::Human(owner.clone()),
        session: None,
        generation,
    };
    let mut snap = phase
        .into_snapshot(se_core::admission::read_scope(&admission))
        .map_err(|e| store_error(&e))?;
    let res = (|| {
        let target = se_core::scope::require_present(
            snap.control_target(agent_id.clone())
                .map_err(|e| store_error(&e))?,
            "external seat target",
            "Verify the agent exists in this project.",
        )?;
        for session_rec in &target.sessions {
            let orig = session_rec
                .original
                .as_deref()
                .unwrap_or(&session_rec.current);
            let is_live = matches!(
                session_rec.current.body,
                EventBody::SessionPrepared { .. } | EventBody::SessionActivated { .. }
            );
            if !is_live {
                continue;
            }
            if let EventBody::SessionPrepared {
                surface: Some(SessionSurface::External),
                generation: sess_gen,
                ..
            } = &orig.body
            {
                if *sess_gen != generation {
                    let (session_id, lease_generation) = match &session_rec.current.body {
                        EventBody::SessionActivated {
                            session,
                            containment:
                                ContainmentFact::ExternalSeat {
                                    lease_generation, ..
                                },
                            ..
                        } => (session.clone(), Some(*lease_generation)),
                        EventBody::SessionActivated { session, .. }
                        | EventBody::SessionPrepared { session, .. } => (session.clone(), None),
                        _ => continue,
                    };
                    let cred_id = external_credential_id(&session_id)?;
                    return Ok(LiveSeatCheck::StaleExternal(
                        ActiveExternalSession {
                            session_id,
                            session_rev: session_rec.revision,
                            lease_generation,
                            cred: Some((cred_id, rev(2))),
                        },
                        super::HOST_GENERATION_EXITED_REASON,
                    ));
                }
                let revoke = AgentCommand::external_revoke(
                    agent_id,
                    home,
                    (!chief_home(&mut snap, project)?).then_some(project),
                );
                return Ok(LiveSeatCheck::LiveConflict(conflict(
                    "an external seat for this agent is live; revoke it first with",
                    revoke,
                )));
            }
            // The coordination home is never a --project choice, so the
            // Chief of Staff stops through its own command.
            let stop = if chief_home(&mut snap, project)? {
                AgentCommand::chief("stop", home, None)
            } else {
                AgentCommand::stop_in_home(agent_id, home, project)
            };
            return Ok(LiveSeatCheck::LiveConflict(conflict(
                "a managed session for this agent is live; stop it first with",
                stop,
            )));
        }
        Ok(LiveSeatCheck::Clear)
    })();
    crate::runtime::executor::close_read(res, snap.close())
}

pub(crate) async fn build_approve_batch(
    router: &HostedRouter,
    consumed: &registry::ConsumedClaim,
    lease_generation: u64,
    now_us: i64,
    expires_at_us: i64,
    secret_sha256: [u8; 32],
    deadline: &Deadline,
) -> Result<(AtomicBatch, SessionId, RecordId, IdempotencyKey)> {
    let context = router.context.clone();
    let project_id = consumed.project_id.clone();
    let agent_id = consumed.agent_id.clone();
    let claim_id = consumed.claim_id.clone();
    router
        .execution
        .blocking
        .run_owned(deadline, move || {
            let phase = context.reads.read_phase().map_err(|e| store_error(&e))?;
            if let Err(error) = context.check_generation(&phase) {
                return crate::runtime::executor::close_read(Err(error), phase.close());
            }
            let (_, _, provider) = lifecycle::resolve_external_agent(
                phase,
                &project_id,
                &context.owner,
                context.generation.get(),
                agent_id.as_str(),
                true,
            )?;
            let info_phase = context.reads.read_phase().map_err(|e| store_error(&e))?;
            let admission = Admission {
                scope: Scope::Project(project_id.clone()),
                actor: Actor::Human(context.owner.clone()),
                session: None,
                generation: context.generation.get(),
            };
            let snap = info_phase
                .into_snapshot(se_core::admission::read_scope(&admission))
                .map_err(|e| store_error(&e))?;
            let info = snap.info();
            let res = (|| {
                let session_id = allocate_session_id(now_us)?;
                let credential_id = external_credential_id(&session_id)?;
                let key = IdempotencyKey::new(format!("external-approve-{claim_id}"))?;
                let intent = serde_json::json!({
                    "claim_id": claim_id,
                    "agent": agent_id,
                    "session": session_id,
                    "lease_generation": lease_generation,
                });
                let intent_bytes = serde_json::to_vec(&intent)
                    .map_err(|_| SeError::invalid("external approve intent", "valid JSON"))?;
                let events = approve_events(&SeatApproval {
                    admission: &admission,
                    origin: &info.id,
                    session_id: &session_id,
                    credential_id,
                    agent_id: &agent_id,
                    provider,
                    claim_id: &claim_id,
                    lease_generation,
                    secret_sha256,
                    now_us,
                    expires_at_us,
                })?;
                let batch = AtomicBatch {
                    expected_incarnation: info.incarnation,
                    admission,
                    request: Some(RequestIdentity {
                        key: key.clone(),
                        intent: se_store::IntentDigest {
                            operation: "external.approve",
                            codec_version: 1,
                            sha256: Sha256::digest(&intent_bytes).into(),
                        },
                    }),
                    import_checkpoint: None,
                    delegated: None,
                    events,
                };
                Ok((batch, session_id, credential_id, key))
            })();
            crate::runtime::executor::close_read(res, snap.close())
        })
        .await
}

/// One external-seat approval as the durable write that commits it: the seat
/// being approved and the credential that will gate its first request.
struct SeatApproval<'a> {
    admission: &'a Admission,
    origin: &'a se_types::StoreId,
    session_id: &'a SessionId,
    credential_id: RecordId,
    agent_id: &'a AgentId,
    provider: se_store::Provider,
    claim_id: &'a str,
    lease_generation: u64,
    secret_sha256: [u8; 32],
    now_us: i64,
    expires_at_us: i64,
}

fn approve_events(approval: &SeatApproval<'_>) -> Result<Vec<NewEvent>> {
    let activation_deadline_us = approval
        .now_us
        .checked_add(600_000_000)
        .ok_or_else(|| SeError::invalid("activation deadline", "clock overflow"))?;
    Ok(vec![
        make_event(
            approval.admission,
            approval.origin,
            approval.now_us,
            EventBody::SessionPrepared {
                session: approval.session_id.clone(),
                agent: approval.agent_id.clone(),
                provider: approval.provider,
                surface: Some(SessionSurface::External),
                native_ref: format!("external:{}", approval.claim_id),
                consent: Consent::Suppressed,
                generation: approval.admission.generation,
                expected: Expected::Absent,
            },
        )?,
        make_event(
            approval.admission,
            approval.origin,
            approval.now_us,
            EventBody::SessionActivated {
                session: approval.session_id.clone(),
                expected: Expected::Revision(rev(1)),
                incumbent: None,
                process: None,
                containment: ContainmentFact::ExternalSeat {
                    lease_generation: approval.lease_generation,
                    observed_at_us: approval.now_us,
                },
                witnesses: Vec::new(),
            },
        )?,
        make_event(
            approval.admission,
            approval.origin,
            approval.now_us,
            EventBody::CredentialIssued {
                credential: approval.credential_id,
                session: approval.session_id.clone(),
                purpose: EXTERNAL_SESSION_CAPABILITY.to_owned(),
                secret_sha256: approval.secret_sha256,
                expires_at_us: approval.expires_at_us,
                activation_deadline_us,
                expected: Expected::Absent,
            },
        )?,
        make_event(
            approval.admission,
            approval.origin,
            approval.now_us,
            EventBody::CredentialActivated {
                credential: approval.credential_id,
                session: approval.session_id.clone(),
                first_request: None,
                expected: Expected::Revision(rev(1)),
            },
        )?,
    ])
}

pub(crate) async fn session_is_active_on_store(
    store: &crate::runtime::store::Store,
    owner: &se_types::HumanId,
    project: &ProjectId,
    session_id: &SessionId,
    deadline: &Deadline,
) -> Result<bool> {
    let reads = store.reads.clone();
    let generation = store.generation;
    let project = project.clone();
    let owner = owner.clone();
    let target = session_id.clone();
    store
        .pool
        .run_owned(deadline, move || {
            let phase = reads.read_phase().map_err(|e| store_error(&e))?;
            let admission = Admission {
                scope: Scope::Project(project),
                actor: Actor::Human(owner),
                session: None,
                generation: generation.get(),
            };
            let mut snap = phase
                .into_snapshot(se_core::admission::read_scope(&admission))
                .map_err(|e| store_error(&e))?;
            let active = match snap.session(target).map_err(|e| store_error(&e)) {
                Ok(se_types::Read::Present { value }) => Ok(matches!(
                    value.current.body,
                    EventBody::SessionPrepared { .. } | EventBody::SessionActivated { .. }
                )),
                Ok(se_types::Read::Absent { .. }) => Ok(false),
                Ok(se_types::Read::Unreadable { reason, .. }) => Err(se_core::scope::unreadable(
                    "external seat session verification",
                    &reason,
                )),
                Ok(se_types::Read::Unknown { what }) => Err(se_core::scope::unreadable(
                    "external seat session verification",
                    &what,
                )),
                Err(err) => Err(err),
            };
            crate::runtime::executor::close_read(active, snap.close())
        })
        .await
}

pub(crate) async fn session_is_active(
    execution: &crate::runtime::ExecutionContext,
    owner: &se_types::HumanId,
    project: &ProjectId,
    session_id: &SessionId,
    deadline: &Deadline,
) -> Result<bool> {
    let store = crate::runtime::store::Store::for_execution(execution);
    session_is_active_on_store(&store, owner, project, session_id, deadline).await
}

pub(crate) fn revoke_request_identity(
    session_id: &SessionId,
    key: IdempotencyKey,
) -> Result<RequestIdentity> {
    let intent = serde_json::json!({ "session": session_id });
    let intent_bytes = serde_json::to_vec(&intent)
        .map_err(|_| SeError::invalid("external revoke intent", "valid JSON"))?;
    Ok(RequestIdentity {
        key,
        intent: se_store::IntentDigest {
            operation: "external.revoke",
            codec_version: 1,
            sha256: Sha256::digest(&intent_bytes).into(),
        },
    })
}

pub(crate) async fn revocation_receipt_committed_on_store(
    store: &crate::runtime::store::Store,
    owner: &se_types::HumanId,
    project: &ProjectId,
    session_id: &SessionId,
    key: IdempotencyKey,
    deadline: &Deadline,
) -> Result<bool> {
    let request = revoke_request_identity(session_id, key)?;
    let reads = store.reads.clone();
    let generation = store.generation;
    let project = project.clone();
    let owner = owner.clone();
    store
        .pool
        .run_owned(deadline, move || {
            let phase = reads.read_phase().map_err(|e| store_error(&e))?;
            let admission = Admission {
                scope: Scope::Project(project),
                actor: Actor::Human(owner),
                session: None,
                generation: generation.get(),
            };
            let mut snap = phase
                .into_snapshot(se_core::admission::read_scope(&admission))
                .map_err(|e| store_error(&e))?;
            let committed = match snap.resolve_request(&request).map_err(|e| store_error(&e)) {
                Ok(se_types::Read::Present { .. }) => Ok(true),
                Ok(se_types::Read::Absent { .. }) => Ok(false),
                Ok(se_types::Read::Unreadable { reason, .. }) => Err(se_core::scope::unreadable(
                    "external revoke receipt verification",
                    &reason,
                )),
                Ok(se_types::Read::Unknown { what }) => Err(se_core::scope::unreadable(
                    "external revoke receipt verification",
                    &what,
                )),
                Err(err) => Err(err),
            };
            crate::runtime::executor::close_read(committed, snap.close())
        })
        .await
}

pub(crate) fn fresh_revoke_identity(session_id: &SessionId) -> Result<WriteIdentity> {
    let nonce = crate::client::auth::fresh_nonce()?;
    let key = IdempotencyKey::new(format!(
        "external-revoke-{}-{}",
        session_id,
        se_types::hex_lower(&nonce[..8])
    ))?;
    Ok(WriteIdentity {
        operation: "external.revoke",
        key: Some(key),
        natural_key: None,
        natural_events: Vec::new(),
    })
}

/// One durable external-seat revocation: the seat and credential being
/// revoked, the write identity that makes the revocation idempotent, and the
/// deadline bounding the commit.
pub(crate) struct Revocation<'a> {
    pub project: &'a ProjectId,
    pub session_id: &'a SessionId,
    pub session_rev: Revision,
    pub cred: Option<(RecordId, Revision)>,
    pub reason: &'a str,
    pub identity: WriteIdentity,
    pub deadline: &'a Deadline,
}

/// The owned revocation payload the blocking batch builder needs once the
/// read phase runs off the async task.
struct RevocationWrite {
    owner: se_types::HumanId,
    project: ProjectId,
    session_id: SessionId,
    session_rev: Revision,
    cred: Option<(RecordId, Revision)>,
    reason: String,
    key: IdempotencyKey,
    now_us: i64,
}

pub(crate) async fn commit_revocation(
    router: &HostedRouter,
    revocation: Revocation<'_>,
) -> Result<Option<SeError>> {
    commit_revocation_on_execution(&router.execution, &router.context.owner, revocation).await
}

fn build_revocation_batch(
    reads: &se_store::ReadPhasePool,
    generation: se_types::Generation,
    write: RevocationWrite,
) -> Result<AtomicBatch> {
    let phase = reads.read_phase().map_err(|e| store_error(&e))?;
    let current_owner = phase.runtime_owner().map_err(|e| store_error(&e))?;
    if !matches!(current_owner, se_types::Read::Present { value } if value.generation == generation)
    {
        return crate::runtime::executor::close_read(
            Err(se_core::scope::unreadable(
                "external revoke generation",
                "host generation changed",
            )),
            phase.close(),
        );
    }
    let admission = Admission {
        scope: Scope::Project(write.project),
        actor: Actor::Human(write.owner),
        session: None,
        generation: generation.get(),
    };
    let snap = phase
        .into_snapshot(se_core::admission::read_scope(&admission))
        .map_err(|e| store_error(&e))?;
    let info = snap.info();
    let res = (|| {
        let request = revoke_request_identity(&write.session_id, write.key)?;
        let mut events = Vec::new();
        if let Some((cred_id, cred_rev)) = write.cred {
            events.push(make_event(
                &admission,
                &info.id,
                write.now_us,
                EventBody::CredentialRevoked {
                    credential: cred_id,
                    expected: Expected::Revision(cred_rev),
                    reason: InputText::Inline(write.reason.clone()),
                },
            )?);
        }
        events.push(make_event(
            &admission,
            &info.id,
            write.now_us,
            EventBody::SessionRevoked {
                session: write.session_id,
                expected: Expected::Revision(write.session_rev),
                reason: InputText::Inline(write.reason),
            },
        )?);
        Ok(AtomicBatch {
            expected_incarnation: info.incarnation,
            admission,
            request: Some(request),
            import_checkpoint: None,
            delegated: None,
            events,
        })
    })();
    crate::runtime::executor::close_read(res, snap.close())
}

pub(crate) async fn commit_revocation_on_store(
    store: &crate::runtime::store::Store,
    owner: &se_types::HumanId,
    revocation: Revocation<'_>,
) -> Result<Option<SeError>> {
    let Revocation {
        project,
        session_id,
        session_rev,
        cred,
        reason,
        identity,
        deadline,
    } = revocation;
    let key = identity
        .key
        .clone()
        .ok_or_else(|| SeError::invalid("external revoke key", "idempotency key"))?;
    let now_us = now_unix_micros()?;
    let reads = store.reads.clone();
    let generation = store.generation;
    let write = RevocationWrite {
        owner: owner.clone(),
        project: project.clone(),
        session_id: session_id.clone(),
        session_rev,
        cred,
        reason: reason.to_owned(),
        key,
        now_us,
    };
    let batch = store
        .pool
        .run_owned(deadline, move || {
            build_revocation_batch(&reads, generation, write)
        })
        .await?;
    let observer_warning = match store
        .submit_batch_retained(batch, identity, deadline)
        .await?
    {
        crate::runtime::submit::RetainedCommit::Committed { observer_warning } => observer_warning,
        crate::runtime::submit::RetainedCommit::OutcomeUnknown(err)
        | crate::runtime::submit::RetainedCommit::ObserverLost(err) => return Err(err),
    };
    let mut revocations = crate::runtime::mail::Revocations::default();
    revocations
        .sessions
        .push((project.clone(), session_id.clone()));
    if let Some((cred_id, _)) = cred {
        revocations.credentials.push((project.clone(), cred_id));
    }
    let _ = store.mail_waits.revoked(&revocations);
    Ok(observer_warning)
}

pub(crate) async fn commit_revocation_on_execution(
    execution: &crate::runtime::ExecutionContext,
    owner: &se_types::HumanId,
    revocation: Revocation<'_>,
) -> Result<Option<SeError>> {
    let store = crate::runtime::store::Store::for_execution(execution);
    commit_revocation_on_store(&store, owner, revocation).await
}

pub(crate) fn find_active_external_session(
    phase: se_store::ReadPhase,
    project: &ProjectId,
    owner: &se_types::HumanId,
    generation: u64,
    agent_id: &AgentId,
) -> Result<Option<ActiveExternalSession>> {
    let admission = Admission {
        scope: Scope::Project(project.clone()),
        actor: Actor::Human(owner.clone()),
        session: None,
        generation,
    };
    let mut snap = phase
        .into_snapshot(se_core::admission::read_scope(&admission))
        .map_err(|e| store_error(&e))?;
    let res = (|| {
        let target = se_core::scope::require_present(
            snap.control_target(agent_id.clone())
                .map_err(|e| store_error(&e))?,
            "external revoke target",
            "Verify the agent exists in this project.",
        )?;
        for session_rec in &target.sessions {
            let orig = session_rec
                .original
                .as_deref()
                .unwrap_or(&session_rec.current);
            let is_external = matches!(
                orig.body,
                EventBody::SessionPrepared {
                    surface: Some(SessionSurface::External),
                    ..
                }
            );
            if !is_external {
                continue;
            }
            let (session_id, lease_generation) = match &session_rec.current.body {
                EventBody::SessionActivated {
                    session,
                    containment:
                        ContainmentFact::ExternalSeat {
                            lease_generation, ..
                        },
                    ..
                } => (session.clone(), Some(*lease_generation)),
                EventBody::SessionActivated { session, .. }
                | EventBody::SessionPrepared { session, .. } => (session.clone(), None),
                _ => continue,
            };
            let cred_id = external_credential_id(&session_id)?;
            return Ok(Some(ActiveExternalSession {
                session_id,
                session_rev: session_rec.revision,
                lease_generation,
                cred: Some((cred_id, rev(2))),
            }));
        }
        Ok(None)
    })();
    crate::runtime::executor::close_read(res, snap.close())
}

pub(crate) fn rev(v: u64) -> Revision {
    Revision {
        value: NonZeroU64::new(v).unwrap_or(NonZeroU64::MIN),
    }
}

fn allocate_session_id(now_us: i64) -> Result<SessionId> {
    let millis = u64::try_from(now_us.max(0) / 1000).unwrap_or(0);
    let nonce = crate::client::auth::fresh_nonce()?;
    let mut random = [0u8; 10];
    random.copy_from_slice(&nonce[..10]);
    SessionId::from_parts(millis, random)
}

fn external_credential_id(session: &SessionId) -> Result<RecordId> {
    let mut hasher = Sha256::new();
    hasher.update(b"se.external.credential.v1");
    hasher.update(session.as_str().as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    RecordId::from_bytes(bytes).map_err(|e| store_error(&e))
}

fn allocate_event_id(now_us: i64) -> Result<EventId> {
    let millis = u64::try_from(now_us.max(0) / 1000).unwrap_or(0);
    let nonce = crate::client::auth::fresh_nonce()?;
    let mut random = [0u8; 10];
    random.copy_from_slice(&nonce[..10]);
    EventId::from_parts(millis, random)
}

fn make_event(
    admission: &Admission,
    origin: &se_types::StoreId,
    now_us: i64,
    body: EventBody<InputText>,
) -> Result<NewEvent> {
    Ok(NewEvent {
        header: EventHeader {
            event: allocate_event_id(now_us)?,
            scope: admission.scope.clone(),
            actor: admission.actor.clone(),
            session: admission.session.clone(),
            origin: origin.clone(),
            door: Door::Host,
            occurred_at_us: now_us,
            cause: None,
            supersedes: None,
        },
        body,
    })
}
