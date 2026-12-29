//! Durable reconciliation and fenced disconnect cleanup for external seats:
//! lease expiry, pending-revocation settlement, managed-launch preflight, and
//! lease-generation-fenced disconnect retries.
use super::{commit, *};
use crate::{
    HostedRouter,
    client::lease::Deadline,
    runtime::{ExecutionContext, start::now_unix_micros},
};
use se_core::store_error::store_error;
use se_store::{EventBody, RecordId, Revision, Snapshot};
use se_types::{AgentId, HumanId, ProjectId, Result, SeError, SessionId};
use tokio::sync::watch;

pub(crate) const EXPIRED_LEASE_REASON: &str = se_core::external_seat::LEASE_EXPIRED;

/// Result of a fenced disconnect cleanup: preserves any post-commit observer
/// warning separately from pre-commit retryable errors so retries never erase it.
pub(crate) struct DisconnectOutcome {
    pub revoked: bool,
    pub observer_warning: Option<SeError>,
}

/// Settle any tracked pending revocation identities for `(project_id, agent_id)`:
/// when the exact revocation write receipt is durably present, retires the lease
/// and `PendingWrites` and records the verified outcome on `ExternalRegistry` so
/// a subsequent Owner `revoke_seat` can report it even after a read failure or
/// intervening managed launch. Also retires terminal-session entries whose
/// receipt did not commit without recording a verified revoke outcome.
pub(crate) async fn reconcile_pending_revocations_on_store(
    store: &crate::runtime::store::Store,
    external: &ExternalRegistry,
    owner: &HumanId,
    project_id: &ProjectId,
    agent_id: &AgentId,
    deadline: &Deadline,
) -> Result<()> {
    for rev in external.pending_revocations_for_agent(project_id, agent_id)? {
        let receipt_committed = match rev.identity.key.clone() {
            Some(key) => {
                commit::revocation_receipt_committed_on_store(
                    store,
                    owner,
                    project_id,
                    &rev.session_id,
                    key,
                    deadline,
                )
                .await?
            }
            None => false,
        };
        if receipt_committed {
            let _ = external.settle_pending_revocation(
                &store.pending,
                project_id,
                agent_id,
                &rev.session_id,
                rev.owner_initiated,
            )?;
        } else if !commit::session_is_active_on_store(
            store,
            owner,
            project_id,
            &rev.session_id,
            deadline,
        )
        .await?
        {
            let _ = external.settle_pending_revocation(
                &store.pending,
                project_id,
                agent_id,
                &rev.session_id,
                false,
            )?;
        }
    }
    Ok(())
}

pub(crate) async fn reconcile_pending_revocations_on_execution(
    execution: &ExecutionContext,
    owner: &HumanId,
    project_id: &ProjectId,
    agent_id: &AgentId,
    deadline: &Deadline,
) -> Result<()> {
    let store = crate::runtime::store::Store::for_execution(execution);
    reconcile_pending_revocations_on_store(
        &store,
        &execution.external,
        owner,
        project_id,
        agent_id,
        deadline,
    )
    .await
}

/// Durably revoke any expired external leases still tracked in this host's registry.
/// Propagates reconciliation failures so callers never conceal a still-active row.
pub(crate) async fn reconcile_expired_leases(
    router: &HostedRouter,
    project: Option<&ProjectId>,
) -> Result<usize> {
    let deadline = crate::runtime::serve::options(std::time::Duration::from_secs(10))?;
    reconcile_expired_on_execution(
        &router.execution,
        &router.context.owner,
        project,
        None,
        &deadline,
    )
    .await
    .map(|outcome| outcome.disconnected)
}

/// Result of expired-lease reconciliation: `had_work` is true whenever any
/// matching expired lease entered revocation/disconnect (so a store write may
/// have committed even if `disconnected == 0`).
pub(crate) struct ReconcileOutcome {
    pub(crate) disconnected: usize,
    pub(crate) had_work: bool,
}

/// Shared durable expiry reconciliation usable by external RPCs, `se status`/`agent show`,
/// and managed `se launch` before checking live sessions.
pub(crate) async fn reconcile_expired_on_execution(
    execution: &ExecutionContext,
    owner: &HumanId,
    project: Option<&ProjectId>,
    agent_filter: Option<&AgentId>,
    deadline: &Deadline,
) -> Result<ReconcileOutcome> {
    let now_us = now_unix_micros()?;
    let expired = execution.external.expired_leases(project, now_us)?;
    let mut reconciled = 0usize;
    let mut had_work = false;
    for lease in expired {
        if agent_filter.is_some_and(|a| a != &lease.agent_id) {
            continue;
        }
        let prior = had_work;
        let _guard = execution
            .external
            .agent_lock(&lease.project_id, &lease.agent_id)
            .map_err(|error| crate::guard_prior_write(prior, error))?
            .lock_owned()
            .await;
        had_work = true;
        reconcile_pending_revocations_on_execution(
            execution,
            owner,
            &lease.project_id,
            &lease.agent_id,
            deadline,
        )
        .await
        .map_err(|error| crate::guard_prior_write(had_work, error))?;
        let outcome = fenced_disconnect_locked_on_execution(
            execution,
            owner,
            DisconnectTarget {
                project_id: &lease.project_id,
                agent_id: &lease.agent_id,
                session_id: &lease.session_id,
                lease_generation: lease.lease_generation,
            },
            lease.cleanup_reason.unwrap_or(EXPIRED_LEASE_REASON),
            deadline,
        )
        .await
        .map_err(|error| crate::guard_prior_write(had_work, error))?;
        if let Some(warn) = outcome.observer_warning {
            return Err(crate::guard_prior_write(had_work, warn));
        }
        if outcome.revoked {
            reconciled += 1;
        }
    }
    Ok(ReconcileOutcome {
        disconnected: reconciled,
        had_work,
    })
}

async fn revoke_expired_lease_on_store(
    store: &crate::runtime::store::Store,
    external: &ExternalRegistry,
    owner: &HumanId,
    lease: &ActiveLease,
    deadline: &Deadline,
) -> Result<bool> {
    let reads = store.reads.clone();
    let generation = store.generation;
    let owner_cloned = owner.clone();
    let project = lease.project_id.clone();
    let target_session = lease.session_id.clone();
    let rev_info = store
        .pool
        .run_owned(deadline, move || {
            let phase = reads.read_phase().map_err(|e| store_error(&e))?;
            commit::with_owner_snapshot(phase, &project, &owner_cloned, generation.get(), |snap| {
                active_revision(snap, target_session)
            })
        })
        .await?;
    if let Some(session_rev) = rev_info {
        let revoke_identity = external.ensure_revoke_identity(
            &lease.project_id,
            &lease.agent_id,
            &lease.session_id,
            false,
        )?;
        let warn = commit::commit_revocation_on_store(
            store,
            owner,
            commit::Revocation {
                project: &lease.project_id,
                session_id: &lease.session_id,
                session_rev,
                cred: Some((lease.credential_id, commit::rev(2))),
                reason: lease.cleanup_reason.unwrap_or(EXPIRED_LEASE_REASON),
                identity: revoke_identity,
                deadline,
            },
        )
        .await?;
        let _ = external.settle_pending_revocation(
            &store.pending,
            &lease.project_id,
            &lease.agent_id,
            &lease.session_id,
            false,
        )?;
        if let Some(err) = warn {
            return Err(err);
        }
        Ok(true)
    } else {
        if lease.approval_observer_lost {
            return Err(se_core::scope::unreadable(
                "external seat approval",
                "approval write has no writer settlement witness; run `se down` then `se up` to restart the host and clear the unsettled identity",
            ));
        }
        let _ = external.remove_if_matching_and_retire(
            &store.pending,
            &lease.project_id,
            &lease.agent_id,
            &lease.session_id,
            lease.lease_generation,
        )?;
        Ok(false)
    }
}

/// Retire crashed hosts' seats before publishing readiness, even if their
/// bridges never return. No read transaction spans a revocation.
pub(crate) async fn retire_prior_seats(
    store: &crate::runtime::store::Store,
    external: &ExternalRegistry,
    owner: &HumanId,
    deadline: &Deadline,
    unproved: &mut Vec<String>,
) -> Result<()> {
    let mut after = 0;
    loop {
        let reads = store.reads.clone();
        let generation = store.generation;
        let page = store
            .pool
            .run_owned(deadline, move || {
                let phase = commit::external_phase(&reads, generation, "external seat recovery")?;
                crate::runtime::executor::with_phase(phase, |pin| {
                    pin.prior_external_seats(after, generation)
                        .map_err(|error| store_error(&error))
                })
            })
            .await?;
        let Some(last) = page.last else { return Ok(()) };
        after = last;
        for (project, agent) in page.targets {
            if let Err(failure) = reconcile_external_for_launch_on_store(
                store, external, owner, &project, &agent, deadline, None,
            )
            .await
            {
                unproved.push(format!(
                    "External seat recovery for {project}/{agent}: {}",
                    failure.body
                ));
            }
        }
    }
}

/// Reconcile any expired, pending-revocation, or stale-generation external seat
/// for one agent before a managed `se launch` evaluates whether live takeover is required.
pub(crate) async fn reconcile_external_for_launch_on_store(
    store: &crate::runtime::store::Store,
    external: &ExternalRegistry,
    owner: &HumanId,
    project_id: &ProjectId,
    agent_id: &AgentId,
    deadline: &Deadline,
    preflight: Option<&se_grapt_service::Wake>,
) -> Result<bool> {
    // A launch can abandon the queue. Once admitted it must finish any
    // revocation it starts, even when the host is draining.
    let lock = external.agent_lock(project_id, agent_id)?.lock_owned();
    let _guard = match preflight {
        Some(wake) => {
            wake.readiness(crate::runtime::pool::within(deadline, lock))
                .await?
        }
        None => lock.await,
    };
    reconcile_pending_revocations_on_store(store, external, owner, project_id, agent_id, deadline)
        .await?;
    let now_us = now_unix_micros()?;
    let mut changed = false;
    for lease in external.expired_leases(Some(project_id), now_us)? {
        if lease.agent_id == *agent_id
            && revoke_expired_lease_on_store(store, external, owner, &lease, deadline).await?
        {
            changed = true;
        }
    }
    let reads = store.reads.clone();
    let generation = store.generation.get();
    let project = project_id.clone();
    let agent = agent_id.clone();
    let owner_cloned = owner.clone();
    let home = store.home.clone();
    let check = store
        .pool
        .run_owned(deadline, move || {
            let phase = reads.read_phase().map_err(|e| store_error(&e))?;
            commit::inspect_live_seat(phase, &home, &project, &owner_cloned, generation, &agent)
        })
        .await?;
    if let commit::LiveSeatCheck::StaleExternal(stale, reason) = check {
        let revoke_identity =
            external.ensure_revoke_identity(project_id, agent_id, &stale.session_id, false)?;
        let warn = commit::commit_revocation_on_store(
            store,
            owner,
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
        let _ = external.settle_pending_revocation(
            &store.pending,
            project_id,
            agent_id,
            &stale.session_id,
            false,
        )?;
        if let Some(err) = warn {
            return Err(err);
        }
        changed = true;
    }
    Ok(changed)
}

/// Exact fenced target for external-seat disconnect and rollback cleanup.
#[derive(Clone, Copy)]
pub(crate) struct DisconnectTarget<'a> {
    pub project_id: &'a ProjectId,
    pub agent_id: &'a AgentId,
    pub session_id: &'a SessionId,
    pub lease_generation: u64,
}

/// Awaits `fut` while adopting the live host shutdown deadline as soon as
/// shutdown begins.
async fn within_shutdown<F, T>(
    shutdown: Option<&mut watch::Receiver<Option<Deadline>>>,
    fut: F,
) -> Result<T>
where
    F: std::future::Future<Output = T>,
{
    let Some(rx) = shutdown else {
        return Ok(fut.await);
    };
    tokio::pin!(fut);
    loop {
        let current = rx.borrow_and_update().clone();
        if let Some(bound) = current {
            let remaining = bound.remaining()?;
            tokio::select! {
                biased;
                value = &mut fut => return Ok(value),
                _ = tokio::time::sleep(remaining) => {
                    return Err(match bound.remaining() {
                        Err(err) => err,
                        Ok(_) => SeError::new(se_types::Detail::DeadlineExceeded(
                            se_types::details::DeadlineExceeded {
                                op: "local IPC".into(),
                                deadline_ms: bound.budget().as_millis() as u64,
                            },
                        )),
                    });
                }
            }
        } else {
            tokio::select! {
                biased;
                value = &mut fut => return Ok(value),
                changed = rx.changed() => {
                    if changed.is_err() {
                        return Ok(fut.await);
                    }
                }
            }
        }
    }
}

/// Bounded retry wrapper for connection-drop and rollback cleanup.
pub(crate) async fn fenced_disconnect_with_retry(
    router: &HostedRouter,
    target: DisconnectTarget<'_>,
    reason: &str,
    mut shutdown: Option<watch::Receiver<Option<Deadline>>>,
) -> Result<DisconnectOutcome> {
    let lock = router
        .execution
        .external
        .agent_lock(target.project_id, target.agent_id)?;
    let _agent_guard = within_shutdown(shutdown.as_mut(), lock.lock_owned()).await?;
    fenced_disconnect_locked_with_retry(router, target, reason, shutdown).await
}

pub(crate) async fn fenced_disconnect_locked_with_retry(
    router: &HostedRouter,
    target: DisconnectTarget<'_>,
    reason: &str,
    mut shutdown: Option<watch::Receiver<Option<Deadline>>>,
) -> Result<DisconnectOutcome> {
    let mut last_err: Option<SeError> = None;
    for attempt in 0..3u64 {
        let current_bound = shutdown.as_ref().and_then(|rx| rx.borrow().clone());
        let deadline = match current_bound.as_ref() {
            Some(bound) => match bound.stage(std::time::Duration::from_secs(10)) {
                Ok(deadline) => deadline,
                Err(deadline_err) => {
                    return Err(match last_err {
                        Some(err) => err.with_cause(deadline_err),
                        None => deadline_err,
                    });
                }
            },
            None => crate::runtime::serve::options(std::time::Duration::from_secs(10))?,
        };
        match fenced_disconnect_locked_on_execution(
            &router.execution,
            &router.context.owner,
            target,
            reason,
            &deadline,
        )
        .await
        {
            Ok(outcome) => return Ok(outcome),
            Err(err) => {
                last_err = Some(err);
                if attempt < 2 {
                    let backoff = std::time::Duration::from_millis(50 * (attempt + 1));
                    if let Err(deadline_err) =
                        within_shutdown(shutdown.as_mut(), tokio::time::sleep(backoff)).await
                    {
                        return Err(match last_err {
                            Some(err) => err.with_cause(deadline_err),
                            None => deadline_err,
                        });
                    }
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        SeError::invalid("external disconnect cleanup", "settled durable revocation")
    }))
}

fn active_revision(
    snap: &mut se_store::SqliteSnapshot,
    session: SessionId,
) -> Result<Option<Revision>> {
    let value = match snap.session(session).map_err(|e| store_error(&e))? {
        // An approval with an indeterminate outcome may never have committed.
        se_types::Read::Absent { .. } => return Ok(None),
        read => se_core::scope::require_present(
            read,
            "external seat cleanup",
            "Restore the recorded session before reconciling its lease.",
        )?,
    };
    Ok(matches!(
        value.current.body,
        EventBody::SessionPrepared { .. } | EventBody::SessionActivated { .. }
    )
    .then_some(value.revision))
}

async fn read_live_session_rev_on_execution(
    execution: &ExecutionContext,
    owner: &HumanId,
    project_id: &ProjectId,
    session_id: &SessionId,
    credential_id: RecordId,
    deadline: &Deadline,
) -> Result<Option<(Revision, RecordId, Revision)>> {
    let reads = execution.reads.clone();
    let generation = execution.generation;
    let owner = owner.clone();
    let project = project_id.clone();
    let target_session = session_id.clone();
    execution
        .blocking
        .run_owned(deadline, move || {
            let phase =
                commit::external_phase(&reads, generation, "external disconnect generation")?;
            commit::with_owner_snapshot(phase, &project, &owner, generation.get(), |snap| {
                Ok(active_revision(snap, target_session)?
                    .map(|rev| (rev, credential_id, commit::rev(2))))
            })
        })
        .await
}

pub(crate) async fn fenced_disconnect_locked_on_execution(
    execution: &ExecutionContext,
    owner: &HumanId,
    target: DisconnectTarget<'_>,
    reason: &str,
    deadline: &Deadline,
) -> Result<DisconnectOutcome> {
    let Some(lease) = execution.external.matching_lease(
        target.project_id,
        target.agent_id,
        target.session_id,
        target.lease_generation,
    )?
    else {
        return Ok(DisconnectOutcome {
            revoked: false,
            observer_warning: None,
        });
    };
    let rev_info = read_live_session_rev_on_execution(
        execution,
        owner,
        target.project_id,
        target.session_id,
        lease.credential_id,
        deadline,
    )
    .await?;
    let Some((session_rev, cred_id, cred_rev)) = rev_info else {
        if lease.approval_observer_lost {
            return Err(se_core::scope::unreadable(
                "external seat approval",
                "approval write has no writer settlement witness; run `se down` then `se up` to restart the host and clear the unsettled identity",
            ));
        }
        let _ = execution.external.remove_if_matching_and_retire(
            &execution.pending_writes,
            target.project_id,
            target.agent_id,
            target.session_id,
            target.lease_generation,
        )?;
        return Ok(DisconnectOutcome {
            revoked: false,
            observer_warning: None,
        });
    };
    // Wall time may have passed the deadline while the host was asleep.
    let reason = if reason != se_core::external_seat::TAKEN_BACK
        && now_unix_micros()? >= lease.expires_at_us
    {
        EXPIRED_LEASE_REASON
    } else {
        reason
    };
    let revoke_identity = execution.external.ensure_revoke_identity(
        target.project_id,
        target.agent_id,
        target.session_id,
        false,
    )?;
    let observer_warning = commit::commit_revocation_on_execution(
        execution,
        owner,
        commit::Revocation {
            project: target.project_id,
            session_id: target.session_id,
            session_rev,
            cred: Some((cred_id, cred_rev)),
            reason,
            identity: revoke_identity,
            deadline,
        },
    )
    .await?;
    let _ = execution.external.settle_pending_revocation(
        &execution.pending_writes,
        target.project_id,
        target.agent_id,
        target.session_id,
        false,
    )?;
    Ok(DisconnectOutcome {
        revoked: true,
        observer_warning,
    })
}
