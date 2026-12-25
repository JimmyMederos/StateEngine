//! Atomic host-writer Owner RPC lifecycle operations for external seats:
//! approve and revoke (reconciliation and disconnect cleanup live in `reconcile`).
use super::{commit, reconcile, *};
use crate::{
    HostedRouter,
    client::lease::Deadline,
    runtime::{WriteIdentity, start::now_unix_micros, submit},
};
use se_core::store_error::store_error;
use se_types::{AgentId, HumanId, ProjectId, Result, SeError, Secret, SessionId};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub(crate) use commit::{resolve_external_agent, session_is_active_on_store};
pub(crate) use reconcile::{
    DisconnectTarget, EXPIRED_LEASE_REASON, fenced_disconnect_with_retry, reconcile_expired_leases,
    reconcile_expired_on_execution, reconcile_external_for_launch_on_store,
};

async fn ensure_agent_clear_locked(
    router: &HostedRouter,
    project_id: &ProjectId,
    agent_id: &AgentId,
    deadline: &Deadline,
) -> Result<()> {
    reconcile::reconcile_pending_revocations_on_execution(
        &router.execution,
        &router.context.owner,
        project_id,
        agent_id,
        deadline,
    )
    .await?;
    let now_us = now_unix_micros()?;
    for lease in router
        .execution
        .external
        .expired_leases(Some(project_id), now_us)?
    {
        if lease.agent_id == *agent_id {
            let outcome = reconcile::fenced_disconnect_locked_on_execution(
                &router.execution,
                &router.context.owner,
                DisconnectTarget {
                    project_id: &lease.project_id,
                    agent_id: &lease.agent_id,
                    session_id: &lease.session_id,
                    lease_generation: lease.lease_generation,
                },
                EXPIRED_LEASE_REASON,
                deadline,
            )
            .await?;
            if let Some(warn) = outcome.observer_warning {
                return Err(warn);
            }
        }
    }
    let context = router.context.clone();
    let project = project_id.clone();
    let agent = agent_id.clone();
    let live_check = router
        .execution
        .blocking
        .run_owned(deadline, move || {
            let phase = context.reads.read_phase().map_err(|e| store_error(&e))?;
            if let Err(error) = context.check_generation(&phase) {
                return crate::runtime::executor::close_read(Err(error), phase.close());
            }
            commit::inspect_live_seat(
                phase,
                &context.state_directory,
                &project,
                &context.owner,
                context.generation.get(),
                &agent,
            )
        })
        .await?;
    match live_check {
        commit::LiveSeatCheck::Clear => Ok(()),
        commit::LiveSeatCheck::StaleExternal(stale, reason) => {
            let revoke_identity = router.execution.external.ensure_revoke_identity(
                project_id,
                agent_id,
                &stale.session_id,
                false,
            )?;
            let warn = commit::commit_revocation(
                router,
                commit::Revocation {
                    project: project_id,
                    session_id: &stale.session_id,
                    session_rev: stale.session_rev,
                    cred: stale.cred,
                    reason,
                    identity: revoke_identity,
                    deadline,
                },
            )
            .await?;
            let _ = router.execution.external.settle_pending_revocation(
                &router.execution.pending_writes,
                project_id,
                agent_id,
                &stale.session_id,
                false,
            )?;
            if let Some(warn) = warn {
                return Err(warn);
            }
            Ok(())
        }
        commit::LiveSeatCheck::LiveConflict(remedy) => {
            Err(SeError::invalid("external seat approval", &remedy))
        }
    }
}

/// How long an approval waits for the agent's current external seat to retire
/// before the live-seat conflict check decides. A client restarting its bridge
/// opens the new claim moments before the old bridge's disconnect lands.
const SUPERSEDE_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Give a disconnecting bridge's seat a bounded chance to retire. A seat that
/// stays connected is never superseded: the conflict check refuses it.
async fn await_retiring_seat(
    router: &HostedRouter,
    project_id: &ProjectId,
    agent_id: &AgentId,
    shutdown: &tokio::sync::watch::Receiver<Option<Deadline>>,
) -> Result<()> {
    let Some(lease) =
        router
            .execution
            .external
            .active_lease(project_id, agent_id, now_unix_micros()?)?
    else {
        return Ok(());
    };
    let mut retired = lease.retired.subscribe();
    let mut shutdown = shutdown.clone();
    // Each outcome falls through to the conflict check, which decides.
    tokio::select! {
        _ = shutdown.changed() => {}
        _ = tokio::time::timeout(SUPERSEDE_GRACE, retired.wait_for(|retired| *retired)) => {}
    }
    Ok(())
}

/// Owner approves an exact pending claim ID, or else the single pending claim
/// open for an agent name or ID; zero or several matching claims refuse.
pub(crate) async fn approve_target(
    router: &HostedRouter,
    project: Option<&ProjectId>,
    target: &str,
    deadline: &Deadline,
    shutdown: &tokio::sync::watch::Receiver<Option<Deadline>>,
) -> Result<ExternalApproveOutput> {
    let now_us = now_unix_micros()?;
    let registry = &router.execution.external;
    // A claim-ID-shaped target names exactly that claim in any project and never
    // falls back to an agent; the project only narrows an agent name or ID.
    let claim_id = if validate_claim_id(target).is_ok() {
        target.to_owned()
    } else {
        let pending = registry.list((project, None), now_us)?.pending_claims;
        let mut matching: Vec<String> = pending
            .into_iter()
            .filter(|claim| claim.agent_id.as_str() == target || claim.agent_name == target)
            .map(|claim| claim.claim_id)
            .collect();
        match matching.len() {
            1 => matching.remove(0),
            0 => {
                return Err(SeError::invalid(
                    "external approve target",
                    &format!(
                        "a pending claim ID, or an agent with one pending claim; `{target}` has none. Start its bridge with `se mcp --stdio --as <agent>`, then check `se external list`"
                    ),
                ));
            }
            count => {
                return Err(SeError::invalid(
                    "external approve target",
                    &format!(
                        "an agent with exactly one pending claim; `{target}` has {count} ({}). Approve one by ID with `se external approve <claim-id>`",
                        matching.join(", ")
                    ),
                ));
            }
        }
    };
    approve_claim(router, &claim_id, deadline, shutdown).await
}

/// Owner approves a pending claim once. Serialized per `(project_id, agent_id)`
/// from preflight through registry publication and bridge handoff, and retained
/// through the writer's authoritative durable outcome.
pub(crate) async fn approve_claim(
    router: &HostedRouter,
    claim_id: &str,
    deadline: &Deadline,
    shutdown: &tokio::sync::watch::Receiver<Option<Deadline>>,
) -> Result<ExternalApproveOutput> {
    router.check_open()?;
    let host_generation = router.context.generation;
    let peeked = router
        .execution
        .external
        .peek_claim(claim_id, host_generation)?;
    await_retiring_seat(router, &peeked.project_id, &peeked.agent_id, shutdown).await?;
    let _agent_guard = router
        .execution
        .external
        .approval_lock(&peeked.project_id, &peeked.agent_id)?
        .lock_owned()
        .await;
    ensure_agent_clear_locked(router, &peeked.project_id, &peeked.agent_id, deadline).await?;
    let consumed = router
        .execution
        .external
        .consume_claim(claim_id, host_generation)?;
    let lease_generation = router.execution.external.allocate_lease_generation();
    let now_us = now_unix_micros()?;
    let expires_at_us = now_us
        .checked_add((EXTERNAL_LEASE_TTL_SECS as i64) * 1_000_000)
        .ok_or_else(|| SeError::invalid("external lease expiry", "clock overflow"))?;

    let raw_nonce = crate::client::auth::fresh_nonce()?;
    let token_str = format!("sext1.{}", se_types::hex_lower(&raw_nonce));
    let secret = Arc::new(Secret::new(token_str.as_bytes().to_vec())?);
    let secret_sha256: [u8; 32] = Sha256::digest(secret.expose()).into();

    let (batch, session_id, credential_id, key) = commit::build_approve_batch(
        router,
        &consumed,
        lease_generation,
        now_us,
        expires_at_us,
        secret_sha256,
        deadline,
    )
    .await?;

    let identity = WriteIdentity {
        operation: "external.approve",
        key: Some(key),
        natural_key: None,
        natural_events: Vec::new(),
    };
    let (retired_tx, retired_rx) = tokio::sync::watch::channel(false);
    let active = ActiveLease {
        project_id: consumed.project_id.clone(),
        agent_id: consumed.agent_id.clone(),
        agent_name: consumed.agent_name.clone(),
        session_id: session_id.clone(),
        credential_id,
        lease_generation,
        peer_pid: consumed.peer_pid,
        peer_executable: consumed.peer_executable.clone(),
        peer_image_sha256: consumed.peer_image_sha256,
        host_generation,
        expires_at_us,
        reconcile_required: false,
        pending_write: None,
        approval_observer_lost: false,
        retired: Arc::new(retired_tx),
        activity: super::activity::idle(),
    };
    let observer_warning =
        settle_approve_commit(router, batch, &identity, &active, deadline).await?;
    router
        .execution
        .external
        .record_active_lease(active.clone())?;
    let output =
        handoff_to_bridge_locked(router, consumed, &active, secret, retired_rx, shutdown).await?;
    if let Some(warn) = observer_warning {
        return Err(warn);
    }
    Ok(output)
}

async fn settle_approve_commit(
    router: &HostedRouter,
    batch: se_store::AtomicBatch,
    identity: &WriteIdentity,
    active: &ActiveLease,
    deadline: &Deadline,
) -> Result<Option<SeError>> {
    match submit::submit_retained(&router.execution, batch, identity, deadline).await? {
        submit::RetainedCommit::Committed { observer_warning } => Ok(observer_warning),
        submit::RetainedCommit::ObserverLost(err) => {
            let mut pending = active.clone();
            pending.reconcile_required = true;
            pending.pending_write = Some(identity.clone());
            pending.approval_observer_lost = true;
            let _ = router.execution.external.record_active_lease(pending);
            Err(err)
        }
        submit::RetainedCommit::OutcomeUnknown(err) => {
            let check_deadline =
                crate::runtime::serve::options(std::time::Duration::from_secs(10))?;
            match commit::session_is_active(
                &router.execution,
                &router.context.owner,
                &active.project_id,
                &active.session_id,
                &check_deadline,
            )
            .await
            {
                Ok(true) => {
                    router.execution.pending_writes.resolve(identity)?;
                    Ok(None)
                }
                Ok(false) => {
                    router.execution.pending_writes.resolve(identity)?;
                    Err(err)
                }
                Err(read_err) => {
                    let mut pending = active.clone();
                    pending.reconcile_required = true;
                    pending.pending_write = Some(identity.clone());
                    let _ = router.execution.external.record_active_lease(pending);
                    Err(err.with_cause(read_err))
                }
            }
        }
    }
}

async fn handoff_to_bridge_locked(
    router: &HostedRouter,
    consumed: registry::ConsumedClaim,
    active: &ActiveLease,
    secret: Arc<Secret>,
    retired: tokio::sync::watch::Receiver<bool>,
    shutdown: &tokio::sync::watch::Receiver<Option<Deadline>>,
) -> Result<ExternalApproveOutput> {
    let session_id = active.session_id.clone();
    let lease_generation = active.lease_generation;
    let expires_at_us = active.expires_at_us;
    let handoff_ok = {
        let mut bridge = consumed
            .bridge
            .lock()
            .map_err(|_| se_core::scope::unreadable("external bridge binding", "lock poisoned"))?;
        if bridge.closed {
            false
        } else {
            bridge.active = Some((
                consumed.project_id.clone(),
                consumed.agent_id.clone(),
                session_id.clone(),
                lease_generation,
            ));
            true
        }
    };
    let delivered = handoff_ok
        && consumed
            .delivery
            .send(ClaimApprovalDelivery {
                project_id: consumed.project_id.clone(),
                agent_id: consumed.agent_id.clone(),
                agent_name: consumed.agent_name.clone(),
                session_id: session_id.clone(),
                lease_generation,
                expires_at_us,
                secret,
                retired,
            })
            .is_ok();
    if !delivered {
        match reconcile::fenced_disconnect_locked_with_retry(
            router,
            DisconnectTarget {
                project_id: &consumed.project_id,
                agent_id: &consumed.agent_id,
                session_id: &session_id,
                lease_generation,
            },
            "external bridge disconnected before capability delivery",
            Some(shutdown.clone()),
        )
        .await
        {
            Ok(outcome) => {
                if let Ok(mut b) = consumed.bridge.lock()
                    && b.active
                        .as_ref()
                        .is_some_and(|(_, _, s, g)| *s == session_id && *g == lease_generation)
                {
                    b.active = None;
                }
                let refusal = SeError::invalid(
                    "external claim approval",
                    "a still-connected bridge waiting on this claim; the bridge disconnected so the seat was revoked",
                );
                return Err(match outcome.observer_warning {
                    Some(warn) => refusal.with_cause(warn),
                    None => refusal,
                });
            }
            Err(revoke_err) => {
                router.execution.external.mark_reconcile_required(
                    &consumed.project_id,
                    &consumed.agent_id,
                    &session_id,
                    lease_generation,
                );
                return Err(SeError::invalid(
                    "external claim approval",
                    "a still-connected bridge waiting on this claim; the bridge disconnected and rollback could not be confirmed, so run `se external revoke`",
                )
                .with_cause(revoke_err));
            }
        }
    }
    Ok(ExternalApproveOutput {
        claim_id: consumed.claim_id,
        project_id: consumed.project_id,
        agent_id: consumed.agent_id,
        agent_name: consumed.agent_name,
        session_id,
        lease_generation,
        peer_executable: consumed.peer_executable,
        peer_image_sha256: se_types::hex_lower(&consumed.peer_image_sha256),
        expires_at_us,
    })
}

async fn resolve_agent_id_for_revoke(
    router: &HostedRouter,
    project: &ProjectId,
    agent_selector: &str,
    deadline: &Deadline,
) -> Result<AgentId> {
    let context = router.context.clone();
    let project = project.clone();
    let selector = agent_selector.to_owned();
    router
        .execution
        .blocking
        .run_owned(deadline, move || {
            let phase = context.reads.read_phase().map_err(|e| store_error(&e))?;
            if let Err(error) = context.check_generation(&phase) {
                return crate::runtime::executor::close_read(Err(error), phase.close());
            }
            let (agent_id, _, _) = resolve_external_agent(
                phase,
                &project,
                &context.owner,
                context.generation.get(),
                &selector,
                false,
            )?;
            Ok(agent_id)
        })
        .await
}

/// What revoking an agent's live external seat left to report.
pub(crate) struct RevokedSeat {
    pub session_id: SessionId,
    pub lease_generation: Option<u64>,
    /// The revocation committed, but a later observer of it failed.
    pub observer_warning: Option<SeError>,
}

/// Settle earlier revocations of this agent, then revoke its live external
/// seat for the Owner; `None` when it has none. The caller holds its agent lock.
pub(crate) async fn revoke_live_seat(
    store: &crate::runtime::store::Store,
    external: &ExternalRegistry,
    owner: &HumanId,
    (project, agent): (&ProjectId, &AgentId),
    reason: &str,
    deadline: &Deadline,
) -> Result<Option<RevokedSeat>> {
    reconcile::reconcile_pending_revocations_on_store(
        store, external, owner, project, agent, deadline,
    )
    .await?;
    let Some(active) =
        commit::active_external_session_on_store(store, owner, project, agent, deadline).await?
    else {
        return Ok(None);
    };
    let identity = external.ensure_revoke_identity(project, agent, &active.session_id, true)?;
    let observer_warning = commit::commit_revocation_on_store(
        store,
        owner,
        commit::Revocation {
            project,
            session_id: &active.session_id,
            session_rev: active.session_rev,
            cred: active.cred,
            reason,
            identity,
            deadline,
        },
    )
    .await?;
    // This revocation supersedes an earlier outcome nobody collected.
    let _ = external.take_settled_revocation(project, agent)?;
    let removed = external.settle_pending_revocation(
        &store.pending,
        project,
        agent,
        &active.session_id,
        false,
    )?;
    Ok(Some(RevokedSeat {
        session_id: active.session_id,
        lease_generation: removed
            .map(|lease| lease.lease_generation)
            .or(active.lease_generation),
        observer_warning,
    }))
}

/// Owner revokes an active external seat by agent name or ID, serialized per
/// agent. Its temporary helpers stop before this returns.
pub(crate) async fn revoke_seat(
    router: &HostedRouter,
    project: ProjectId,
    agent_selector: &str,
    reason: &str,
    deadline: &Deadline,
) -> Result<ExternalRevokeOutput> {
    router.check_open()?;
    let agent_id = resolve_agent_id_for_revoke(router, &project, agent_selector, deadline).await?;
    let external = &router.execution.external;
    let _agent_guard = external.agent_lock(&project, &agent_id)?.lock_owned().await;
    let revoked = revoke_live_seat(
        &crate::runtime::store::Store::for_execution(&router.execution),
        external,
        &router.context.owner,
        (&project, &agent_id),
        reason,
        deadline,
    )
    .await?;
    let revoked = match revoked {
        Some(revoked) => revoked,
        None => {
            let (session_id, lease_generation) = external
                .take_settled_revocation(&project, &agent_id)?
                .ok_or_else(|| {
                    SeError::invalid("external seat", "an active external seat for this agent")
                })?;
            RevokedSeat {
                session_id,
                lease_generation,
                observer_warning: None,
            }
        }
    };
    // The seat is revoked either way: helpers that would not stop yet go back
    // to the registry, already due, and the sweep it asks for stops them.
    if let Some(custody) = router.execution.custody.get()
        && let Err(failure) = custody
            .external_seat_revoked(&project, &agent_id, deadline)
            .await
    {
        diagnostic!("Helpers of revoked external agent {agent_id}: {failure}");
        external.mark_orphan_now(&project, &agent_id)?;
    }
    if let Some(warning) = revoked.observer_warning {
        return Err(warning);
    }
    Ok(ExternalRevokeOutput {
        project_id: project,
        agent_id,
        session_id: revoked.session_id,
        lease_generation: revoked.lease_generation,
        revoked: true,
    })
}
