//! Async execution and connection-drop cleanup for admitted external seat calls.
use super::*;
use crate::{
    HostedConnection, HostedRouter, OperationOutput,
    client::lease::Deadline,
    runtime::admission::external::{ActiveConnectionBinding, ExternalCall},
};
use se_types::{Result, SeError};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

/// Witness state returned when `ClaimWait` delivers an approved lease so the
/// host holds the bridge connection on peer-close/expiry/revoke/shutdown
/// instead of returning it to the 300s idle request reader.
pub(crate) struct ApprovedBridgeWitness {
    pub expires_at_us: i64,
    pub retired: watch::Receiver<bool>,
}

pub(crate) struct DispatchOutput {
    pub output: OperationOutput,
    pub bridge_witness: Option<ApprovedBridgeWitness>,
}

impl DispatchOutput {
    fn plain(output: OperationOutput) -> Self {
        Self {
            output,
            bridge_witness: None,
        }
    }
}

pub(crate) async fn execute(
    router: &HostedRouter,
    call: ExternalCall,
    active_binding: &Arc<Mutex<ActiveConnectionBinding>>,
    deadline: &Deadline,
    shutdown: &mut watch::Receiver<Option<Deadline>>,
) -> Result<DispatchOutput> {
    match call {
        ExternalCall::ClaimOpen { handle } => Ok(DispatchOutput::plain(encode(
            "se.external-claim-open/v1",
            &ExternalClaimOpenOutput {
                claim_id: handle.claim_id,
                project_id: handle.project_id,
                agent_id: handle.agent_id,
                agent_name: handle.agent_name,
                scope: EXTERNAL_SEAT_SCOPE.to_owned(),
                peer_executable: handle.peer_executable,
                peer_image_sha256: se_types::hex_lower(&handle.peer_image_sha256),
                expires_at_us: handle.expires_at_us,
            },
        )?)),
        ExternalCall::ClaimWait {
            claim_id,
            peer_binding,
            connection_nonce,
        } => {
            execute_claim_wait(
                router,
                claim_id,
                peer_binding,
                connection_nonce,
                active_binding,
                shutdown,
            )
            .await
        }
        ExternalCall::List {
            project,
            chief_home,
        } => execute_list(router, project.as_ref(), chief_home.as_ref()).await,
        ExternalCall::Approve { claim_id } => {
            approved(lifecycle::approve_claim(router, &claim_id, deadline, shutdown).await?)
        }
        ExternalCall::ApproveTarget { project, target } => approved(
            lifecycle::approve_target(router, project.as_ref(), &target, deadline, shutdown)
                .await?,
        ),
        ExternalCall::Revoke { project, agent } => {
            let output = lifecycle::revoke_seat(
                router,
                project,
                &agent,
                "revoked by owner via `se external revoke`",
                deadline,
            )
            .await?;
            Ok(DispatchOutput::plain(encode(
                "se.external-revoke/v1",
                &output,
            )?))
        }
        ExternalCall::MailWait {
            principal,
            after,
            timeout_ms,
        } => mail_waited(wait::wait_mail(router, principal, after, timeout_ms, shutdown).await?),
        ExternalCall::SeatMailWait {
            project,
            agent,
            after,
            timeout_ms,
        } => mail_waited(
            wait::wait_seat_mail(router, (project, agent), after, timeout_ms, shutdown).await?,
        ),
        ExternalCall::ToolApprovalList {
            project,
            chief_home,
        } => execute_tool_approval_list(router, project.as_ref(), chief_home.as_ref()),
        ExternalCall::ToolApprovalDecide {
            project,
            chief_home,
            target,
            exact_id,
            approve,
            option_id,
            reason,
        } => {
            let decision = crate::OwnerDecision {
                project: project.as_ref(),
                chief_home: chief_home.as_ref(),
                target: &target,
                exact_id,
                approve,
                option_id: option_id.as_deref(),
                reason: reason.as_deref(),
            };
            execute_tool_approval_decide(router, decision, deadline).await
        }
        ExternalCall::SessionActivity {
            lease,
            state,
            session_pinned,
        } => execute_session_activity(router, lease, state, session_pinned),
    }
}

async fn execute_list(
    router: &HostedRouter,
    project: Option<&se_types::ProjectId>,
    chief_home: Option<&se_types::ProjectId>,
) -> Result<DispatchOutput> {
    lifecycle::reconcile_expired_leases(router, project).await?;
    if chief_home.is_some() {
        lifecycle::reconcile_expired_leases(router, chief_home).await?;
    }
    let now_us = crate::runtime::start::now_unix_micros()?;
    let output = router
        .execution
        .external
        .list((project, chief_home), now_us)?;
    Ok(DispatchOutput::plain(encode(
        "se.external-list/v1",
        &output,
    )?))
}

fn execute_session_activity(
    router: &HostedRouter,
    lease: ActiveLease,
    state: ActivityState,
    session_pinned: bool,
) -> Result<DispatchOutput> {
    let now_us = crate::runtime::start::now_unix_micros()?;
    let previous = router
        .execution
        .external
        .report_activity(&lease, state, now_us, &router.execution.live)?
        .ok_or_else(|| {
            if session_pinned {
                SeError::new(se_types::Detail::StateConflict(
                    se_types::details::StateConflict {
                        subject: "session_activity".into(),
                        reason: "the active external session changed or ended before activity was recorded".into(),
                        next_step: "Inspect the agent's active external seat (`external.list` or `agent.show`) to obtain its current session_id before retrying.".into(),
                    },
                ))
            } else {
                inactive_seat()
            }
        })?;
    Ok(DispatchOutput::plain(encode(
        "se.session-activity/v1",
        &ExternalSessionActivityOutput {
            project_id: lease.project_id,
            agent_id: lease.agent_id,
            session_id: lease.session_id,
            state,
            turn_ended: state == ActivityState::Idle && previous == activity::Phase::Busy,
        },
    )?))
}

fn execute_tool_approval_list(
    router: &HostedRouter,
    project: Option<&se_types::ProjectId>,
    chief_home: Option<&se_types::ProjectId>,
) -> Result<DispatchOutput> {
    let custody = router.execution.custody.get().ok_or_else(|| {
        SeError::invalid("approval", "a live host coordinator with an approval queue")
    })?;
    let approvals = custody.list_approvals(project, chief_home)?;
    Ok(DispatchOutput::plain(encode(
        "se.approval-list/v1",
        &crate::approvals::bounded_list(approvals)?,
    )?))
}

async fn execute_tool_approval_decide(
    router: &HostedRouter,
    decision: crate::OwnerDecision<'_>,
    deadline: &Deadline,
) -> Result<DispatchOutput> {
    let custody = router.execution.custody.get().ok_or_else(|| {
        SeError::invalid("approval", "a live host coordinator with an approval queue")
    })?;
    let approve = decision.approve;
    let approval = custody.decide_approval(decision, deadline).await?;
    Ok(DispatchOutput::plain(encode(
        "se.approval-decide/v1",
        &ToolApprovalDecideOutput {
            approval,
            decision: if approve { "approved" } else { "denied" }.into(),
        },
    )?))
}

async fn execute_claim_wait(
    router: &HostedRouter,
    claim_id: String,
    peer_binding: Vec<u8>,
    connection_nonce: [u8; 32],
    active_binding: &Arc<Mutex<ActiveConnectionBinding>>,
    shutdown: &mut watch::Receiver<Option<Deadline>>,
) -> Result<DispatchOutput> {
    let (rx, expires_at) = router.execution.external.attach_waiter(
        &claim_id,
        &peer_binding,
        &connection_nonce,
        router.context.generation,
    )?;
    let until = tokio::time::Instant::from_std(expires_at);
    let delivery = tokio::select! {
        biased;
        _ = shutdown.changed() => {
            close_bridge_and_revoke(
                router,
                Some(&claim_id),
                active_binding,
                super::HOST_SHUTDOWN_REASON,
                Some(shutdown.clone()),
            )
            .await;
            return Err(SeError::invalid("external claim wait", "host is shutting down"));
        }
        _ = tokio::time::sleep_until(until) => {
            close_bridge_and_revoke(
                router,
                Some(&claim_id),
                active_binding,
                "external claim expired before bridge received capability",
                Some(shutdown.clone()),
            )
            .await;
            return Err(SeError::invalid(
                "external claim wait",
                "approval before claim expiry; reconnect to open a fresh claim",
            ));
        }
        res = rx => match res {
            Ok(delivery) => delivery,
            Err(_) => {
                close_bridge_and_revoke(
                    router,
                    Some(&claim_id),
                    active_binding,
                    "external claim closed before capability delivery",
                    Some(shutdown.clone()),
                )
                .await;
                return Err(SeError::invalid(
                    "external claim wait",
                    "owner approval before the claim closed",
                ));
            }
        },
    };
    let capability = std::str::from_utf8(delivery.secret.expose())
        .map_err(|_| SeError::invalid("external capability", "UTF-8 token"))?
        .to_owned();
    let witness = ApprovedBridgeWitness {
        expires_at_us: delivery.expires_at_us,
        retired: delivery.retired,
    };
    let output = encode(
        "se.external-claim-approved/v1",
        &ExternalClaimApproved {
            project_id: delivery.project_id,
            agent_id: delivery.agent_id,
            agent_name: delivery.agent_name,
            session_id: delivery.session_id,
            lease_generation: delivery.lease_generation,
            expires_at_us: delivery.expires_at_us,
            capability,
        },
    )?;
    Ok(DispatchOutput {
        output,
        bridge_witness: Some(witness),
    })
}

/// Park an approved bridge's witness connection on native peer-close detection,
/// bounded by host shutdown, explicit revocation/retirement, and lease expiry.
/// Returns the close reason for the connection's single `release_connection` pass.
pub(crate) async fn hold_approved_bridge(
    connection: HostedConnection,
    mut witness: ApprovedBridgeWitness,
    shutdown: &mut watch::Receiver<Option<Deadline>>,
) -> Result<&'static str> {
    if shutdown.borrow().is_some() {
        return Ok(super::HOST_SHUTDOWN_REASON);
    }
    if *witness.retired.borrow() {
        return Ok("external bridge disconnected");
    }
    let now_us = crate::runtime::start::now_unix_micros()?;
    let remaining_us = witness.expires_at_us.saturating_sub(now_us);
    if remaining_us <= 0 {
        return Ok(lifecycle::EXPIRED_LEASE_REASON);
    }
    let expiry = tokio::time::sleep(std::time::Duration::from_micros(
        u64::try_from(remaining_us).unwrap_or(0),
    ));
    tokio::pin!(expiry);
    tokio::select! {
        biased;
        _ = shutdown.changed() => Ok(super::HOST_SHUTDOWN_REASON),
        _ = async { let _ = witness.retired.wait_for(|retired| *retired).await; } => {
            Ok("external bridge disconnected")
        }
        _ = &mut expiry => Ok(lifecycle::EXPIRED_LEASE_REASON),
        closed = connection.wait_for_peer_close() => {
            closed?;
            Ok("external bridge disconnected")
        }
    }
}

/// Atomically mark the bridge closed and spawn durable cleanup on a detached
/// host task so peer EOF cancelling `ClaimWait` can never drop the cleanup
/// before durable revocation settles. Cleanup ownership stays in `active_binding`
/// and `registry.active` until revocation succeeds.
async fn close_bridge_and_revoke(
    router: &HostedRouter,
    claim_id: Option<&str>,
    active_binding: &Arc<Mutex<ActiveConnectionBinding>>,
    reason: &str,
    shutdown: Option<watch::Receiver<Option<Deadline>>>,
) {
    let active = active_binding.lock().ok().and_then(|mut b| {
        b.closed = true;
        b.active.clone()
    });
    let undelivered = claim_id.and_then(|id| router.execution.external.cancel_pending_claim(id));
    if active.is_none() && undelivered.is_none() {
        return;
    }
    let router = router.clone();
    let binding = Arc::clone(active_binding);
    let reason = reason.to_owned();
    let handle = tokio::spawn(async move {
        if let Some((project_id, agent_id, session_id, lease_generation)) = &active {
            match lifecycle::fenced_disconnect_with_retry(
                &router,
                lifecycle::DisconnectTarget {
                    project_id,
                    agent_id,
                    session_id,
                    lease_generation: *lease_generation,
                },
                &reason,
                shutdown.clone(),
            )
            .await
            {
                Ok(outcome) => {
                    if let Ok(mut b) = binding.lock()
                        && b.active.as_ref().is_some_and(|(_, _, s, g)| {
                            *s == *session_id && *g == *lease_generation
                        })
                    {
                        b.active = None;
                    }
                    if let Some(warn) = outcome.observer_warning {
                        diagnostic!(
                            "stateengine: external disconnect cleanup committed with observer warning: session={session_id} lease_generation={lease_generation} error={warn}"
                        );
                    }
                }
                Err(err) => {
                    diagnostic!(
                        "stateengine: external disconnect cleanup failed; retaining lease for reconciliation: session={session_id} lease_generation={lease_generation} error={err}"
                    );
                    router.execution.external.mark_reconcile_required(
                        project_id,
                        agent_id,
                        session_id,
                        *lease_generation,
                    );
                }
            }
        }
        if let Some(undelivered) = undelivered
            && active.as_ref().is_none_or(|(_, _, s, g)| {
                *s != undelivered.session_id || *g != undelivered.lease_generation
            })
        {
            match lifecycle::fenced_disconnect_with_retry(
                &router,
                lifecycle::DisconnectTarget {
                    project_id: &undelivered.project_id,
                    agent_id: &undelivered.agent_id,
                    session_id: &undelivered.session_id,
                    lease_generation: undelivered.lease_generation,
                },
                &reason,
                shutdown,
            )
            .await
            {
                Ok(outcome) => {
                    if let Some(warn) = outcome.observer_warning {
                        diagnostic!(
                            "stateengine: external undelivered-claim cleanup committed with observer warning: session={} lease_generation={} error={warn}",
                            undelivered.session_id,
                            undelivered.lease_generation
                        );
                    }
                }
                Err(err) => {
                    diagnostic!(
                        "stateengine: external undelivered-claim cleanup failed; retaining lease for reconciliation: session={} lease_generation={} error={err}",
                        undelivered.session_id,
                        undelivered.lease_generation
                    );
                    router.execution.external.mark_reconcile_required(
                        &undelivered.project_id,
                        &undelivered.agent_id,
                        &undelivered.session_id,
                        undelivered.lease_generation,
                    );
                }
            }
        }
    });
    // Await the detached task; if the caller future is cancelled by peer EOF,
    // dropping `handle` detaches the task rather than cancelling cleanup.
    let _ = handle.await;
}

/// Clean up any pending claim or active external lease owned by a disconnecting bridge.
pub(crate) async fn release_connection(
    router: &HostedRouter,
    claim: Option<PendingClaimHandle>,
    active_binding: &Arc<Mutex<ActiveConnectionBinding>>,
    reason: &str,
    shutdown: watch::Receiver<Option<Deadline>>,
) {
    close_bridge_and_revoke(
        router,
        claim.as_ref().map(|h| h.claim_id.as_str()),
        active_binding,
        reason,
        Some(shutdown),
    )
    .await;
}

fn encode<T: serde::Serialize>(schema: &str, value: &T) -> Result<OperationOutput> {
    Ok(OperationOutput {
        schema: schema.to_owned(),
        value: serde_json::to_value(value)
            .map_err(|e| se_core::scope::unreadable("external seat output", &e.to_string()))?,
        window: None,
    })
}

fn approved(output: ExternalApproveOutput) -> Result<DispatchOutput> {
    Ok(DispatchOutput::plain(encode(
        "se.external-approve/v1",
        &output,
    )?))
}

fn mail_waited(output: ExternalMailWaitOutput) -> Result<DispatchOutput> {
    Ok(DispatchOutput::plain(encode(
        "se.external-mail-wait/v1",
        &output,
    )?))
}
