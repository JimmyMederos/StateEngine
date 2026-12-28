//! Store barriers for one owned native lifecycle. All batches use the ordinary
//! admitted writer and its canonical FULL commit; native effects occur between
//! these barriers, never inside a snapshot.
mod capture;
mod embedded;
pub use embedded::{embedded_session, retire_embedded};
pub use rebind::{RebindGrant, rebind};
mod launch;
#[path = "../rebind/grant.rs"]
mod rebind;
pub use capture::{capture_failure, capture_verified, final_capture_failure};
pub use launch::{
    Activation, CaptureActivation, CredentialActivation, activate, reserve, transition,
};

use super::agent_launch::LaunchPlan;
use crate::{commit::Cx, dispatch::Kernel, scope};
use se_store::{
    AtomicBatch, EventBody, Expected, InputText, ProcessIdentityRecord, ProcessState, RecordId,
    RecordIdentity, Revision, Snapshot,
};
use se_types::{EventId, IdempotencyKey, Result};
use sha2::{Digest, Sha256};
use std::num::NonZeroU64;

pub const ENDED_BY_REBOOT: &str = "ended-by-reboot";
pub fn credential_id(plan: &LaunchPlan, purpose: &str) -> Result<RecordId> {
    session_credential_id(&plan.session, purpose)
}
pub fn session_credential_id(session: &se_types::SessionId, purpose: &str) -> Result<RecordId> {
    let (time, random) = se_store::session_record_parts(session, purpose)?
        .ok_or_else(|| scope::unreadable("launch session", "noncanonical identity"))?;
    RecordId::from_parts(time, random).map_err(|e| crate::store_error::store_error(&e))
}
pub fn phase_key(key: &IdempotencyKey, phase: &str) -> Result<IdempotencyKey> {
    let value = Sha256::new()
        .chain_update(key.as_str())
        .chain_update([0])
        .chain_update(phase)
        .finalize();
    format!(
        "process-{}",
        value.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
    .parse()
}
pub(crate) fn revision(value: u64) -> Result<Expected> {
    Ok(Expected::Revision(Revision {
        value: NonZeroU64::new(value)
            .ok_or_else(|| scope::unreadable("lifecycle revision", "zero revision"))?,
    }))
}
/// This helper is private: adapters cannot submit arbitrary operation bodies
/// through this module. Each public barrier below fixes the required ordering.
pub(crate) fn batch<R: Snapshot>(
    kernel: &Kernel,
    operation: &'static str,
    key: IdempotencyKey,
    intent: serde_json::Value,
    bodies: Vec<EventBody<InputText>>,
    cx: &Cx<'_, R>,
) -> Result<AtomicBatch> {
    let mut events = Vec::with_capacity(bodies.len());
    for (index, body) in bodies.into_iter().enumerate() {
        let mut event = kernel.event(body, cx)?;
        if index != 0 {
            event.header.event = derived_event(kernel, index as u64)?;
        }
        events.push(event);
    }
    let mut events = events.into_iter();
    let first = events
        .next()
        .ok_or_else(|| scope::unreadable("lifecycle barrier", "empty transaction"))?;
    let mut batch = kernel.batch(operation, key, intent, first, cx)?;
    batch.events.extend(events);
    Ok(batch)
}
/// The ID of a batch's later event, derived from its one allocated seed.
pub(crate) fn derived_event(kernel: &Kernel, index: u64) -> Result<EventId> {
    let seed = kernel
        .facts()?
        .event
        .canonical_bytes()?
        .ok_or_else(|| scope::unreadable("lifecycle event", "noncanonical allocation"))?;
    let (time, random) = se_store::derived_parts(seed, &index.to_le_bytes());
    EventId::from_parts(time, random)
}
/// The credential's revocation; `None` when it is already terminal.
fn revocation<R: Snapshot>(
    cx: &Cx<'_, R>,
    session: &se_types::SessionId,
    purpose: &str,
    active: bool,
    reason: &str,
) -> Result<Option<EventBody<InputText>>> {
    let id = session_credential_id(session, purpose)?;
    let head = scope::require_present(
        cx.read
            .credential_head(id)
            .map_err(|error| crate::store_error::store_error(&error))?,
        "session credential head",
        "Restore the original credential history and retry cleanup.",
    )?;
    let expected_state = if active {
        se_store::CredentialState::Active
    } else {
        se_store::CredentialState::Prepared
    };
    if head.record.session != *session
        || head.record.purpose != purpose
        || (head.record.state != expected_state
            && head.record.state != se_store::CredentialState::Revoked)
    {
        return Err(scope::unreadable(
            "session credential head",
            "credential owner, purpose or state differs; preserve the session and reconcile the original grant",
        ));
    }
    Ok(
        (head.record.state != se_store::CredentialState::Revoked).then(|| {
            EventBody::CredentialRevoked {
                credential: id,
                expected: Expected::Revision(head.record.revision),
                reason: InputText::Inline(reason.into()),
            }
        }),
    )
}

/// Revocation is committed before the pin is removed or the session is terminal.
/// Failed preparations use SessionRevoked, so they cannot accumulate as live.
pub fn retire_session<R: Snapshot>(
    kernel: &Kernel,
    plan: &LaunchPlan,
    active: bool,
    reason: String,
    cx: &Cx<'_, R>,
) -> Result<AtomicBatch> {
    retire_binding(kernel, plan.session.clone(), active, reason, cx)
}
fn terminal_session(
    session: se_types::SessionId,
    active: bool,
    reason: String,
) -> Result<EventBody<InputText>> {
    Ok(if active {
        EventBody::SessionEnded {
            session,
            expected: revision(2)?,
            reason: InputText::Inline(reason),
            final_turn: None,
            final_cursor: None,
        }
    } else {
        EventBody::SessionRevoked {
            session,
            expected: revision(1)?,
            reason: InputText::Inline(reason),
        }
    })
}
pub fn retire_binding<R: Snapshot>(
    kernel: &Kernel,
    session: se_types::SessionId,
    active: bool,
    reason: String,
    cx: &Cx<'_, R>,
) -> Result<AtomicBatch> {
    let mut bodies = Vec::with_capacity(3);
    for purpose in ["session", "http"] {
        bodies.extend(revocation(cx, &session, purpose, active, &reason)?);
    }
    bodies.push(terminal_session(session.clone(), active, reason)?);
    batch(
        kernel,
        "agent.launch",
        phase_key(&session.as_str().parse()?, "retire-session")?,
        serde_json::json!({"session":session,"phase":"retire-session"}),
        bodies,
        cx,
    )
}

/// Close external admission before potentially failing final transcript capture;
/// `None` when both credentials are already revoked.
pub fn revoke_binding<R: Snapshot>(
    kernel: &Kernel,
    session: se_types::SessionId,
    active: bool,
    cx: &Cx<'_, R>,
) -> Result<Option<AtomicBatch>> {
    let mut bodies = Vec::with_capacity(2);
    let reason = "native lifecycle cleanup; external admission closed";
    for purpose in ["session", "http"] {
        bodies.extend(revocation(cx, &session, purpose, active, reason)?);
    }
    let key = phase_key(&session.as_str().parse()?, "revoke-credentials")?;
    let intent = serde_json::json!({"session":session,"phase":"revoke-credentials"});
    (!bodies.is_empty())
        .then(|| batch(kernel, "agent.launch", key, intent, bodies, cx))
        .transpose()
}
/// End the externally revoked session after its final capture completed.
pub fn end_binding<R: Snapshot>(
    kernel: &Kernel,
    session: se_types::SessionId,
    active: bool,
    reason: String,
    cx: &Cx<'_, R>,
) -> Result<AtomicBatch> {
    let body = terminal_session(session.clone(), active, reason)?;
    batch(
        kernel,
        "agent.launch",
        phase_key(&session.as_str().parse()?, "end-session")?,
        serde_json::json!({"session":session,"phase":"end-session"}),
        vec![body],
        cx,
    )
}

/// Terminally retire an ephemeral agent under host/owner or creator custody.
pub fn retire_agent<R: Snapshot>(
    kernel: &Kernel,
    agent: se_types::AgentId,
    reason: se_store::RetirementReason,
    final_session: Option<se_types::SessionId>,
    cx: &Cx<'_, R>,
) -> Result<AtomicBatch> {
    let key_tag = match reason {
        se_store::RetirementReason::Completed => "retire-completed",
        se_store::RetirementReason::Cancelled => "retire-cancelled",
        se_store::RetirementReason::ParentEnded => "retire-parent-ended",
        se_store::RetirementReason::Expired => "retire-expired",
    };
    let key = phase_key(&agent.as_str().parse()?, key_tag)?;
    let intent = serde_json::json!({"agent":agent,"reason":reason,"final_session":final_session});
    batch(
        kernel,
        "agent.retire",
        key,
        intent,
        vec![EventBody::AgentRetired {
            agent,
            reason,
            final_session,
        }],
        cx,
    )
}

/// One observed native transition under its original control request.
/// Lifecycle and prior revision identify the CAS barrier, including a new stop
/// attempt after StopUnproved under the same original control request.
pub struct ProcessChange {
    pub request: IdempotencyKey,
    pub phase: &'static str,
    pub previous: se_store::ProjectionRecord,
    pub identity: ProcessIdentityRecord,
    pub edge: (ProcessState, ProcessState),
}
pub fn advance<R: Snapshot>(
    kernel: &Kernel,
    change: ProcessChange,
    cx: &Cx<'_, R>,
) -> Result<AtomicBatch> {
    let lifecycle = change.identity.record.clone();
    let containment = change.identity.containment.clone();
    let key = phase_key(
        &change.request,
        &format!(
            "{lifecycle}/{}/{}",
            change.phase, change.previous.revision.value
        ),
    )?;
    let operation = if matches!(
        change.edge.1,
        ProcessState::StopRequested | ProcessState::StopUnproved
    ) {
        "agent.stop"
    } else {
        "agent.lifecycle"
    };
    batch(
        kernel,
        operation,
        key,
        serde_json::json!({"lifecycle":lifecycle,"phase":change.phase,"from":change.edge.0,"to":change.edge.1}),
        vec![EventBody::ProcessTransition {
            process: lifecycle,
            identity: Box::new(change.identity),
            expected: Expected::Revision(change.previous.revision),
            from: change.edge.0,
            to: change.edge.1,
            observation: change.previous.current.header.event,
            recovery_reason: (change.edge.1 == ProcessState::StopUnproved)
                .then_some(se_types::RecoveryPendingReason::OwnershipUnproved),
            outcome: change.phase.into(),
            containment,
        }],
        cx,
    )
}

/// The diagnostic stays readable by older hosts. A classified failure is
/// stored separately and never inferred from the wording.
pub struct Reconciliation {
    pub detail: String,
    pub recovery_reason: Option<se_types::RecoveryPendingReason>,
}

/// Publish reconciliation under successor ownership. Lost is an internal
/// transition in the same FULL batch, so no caller observes a temporary grant.
pub fn reconcile<R: Snapshot>(
    kernel: &Kernel,
    previous: se_store::ProjectionRecord,
    identity: ProcessIdentityRecord,
    target: ProcessState,
    reason: Reconciliation,
    cx: &Cx<'_, R>,
) -> Result<AtomicBatch> {
    let from = match previous.current.body {
        EventBody::ProcessRegistered { initial, .. } => initial,
        EventBody::ProcessTransition { to, .. } => to,
        _ => {
            return Err(scope::unreadable(
                "reconciliation projection",
                "wrong process event",
            ));
        }
    };
    if !matches!(
        target,
        ProcessState::Running | ProcessState::StopUnproved | ProcessState::Exited
    ) {
        return Err(se_types::SeError::invalid(
            "reconciliation result",
            "running, proved exited or explicitly unproved",
        ));
    }
    // Native custody can be proved before provider reconnect fails. Each
    // distinct result is its own retryable barrier in this host generation.
    let key: IdempotencyKey = format!(
        "reconcile-{}-{}-{target:?}",
        cx.admission.generation, identity.record
    )
    .parse()?;
    let mut bodies = Vec::new();
    let mut expected = previous.revision;
    let mut observation = previous.current.header.event;
    let mut current = from;
    if target != ProcessState::Exited
        && from != ProcessState::Lost
        && !(from == ProcessState::StopRequested && target == ProcessState::StopUnproved)
    {
        bodies.push(EventBody::ProcessTransition {
            process: identity.record.clone(),
            identity: Box::new(identity.clone()),
            expected: Expected::Revision(expected),
            from,
            to: ProcessState::Lost,
            observation,
            recovery_reason: None,
            outcome: "successor host reconciling retained custody".into(),
            containment: identity.containment.clone(),
        });
        expected = Revision {
            value: NonZeroU64::new(
                expected
                    .value
                    .get()
                    .checked_add(1)
                    .ok_or_else(|| scope::unreadable("recovery revision", "exhausted"))?,
            )
            .ok_or_else(|| scope::unreadable("recovery revision", "zero"))?,
        };
        observation = kernel.facts()?.event.clone();
        current = ProcessState::Lost;
    }
    let lifecycle = identity.record.clone();
    bodies.push(EventBody::ProcessTransition {
        process: lifecycle.clone(),
        identity: Box::new(identity.clone()),
        expected: Expected::Revision(expected),
        from: current,
        to: target,
        observation,
        recovery_reason: reason.recovery_reason,
        outcome: reason.detail,
        containment: identity.containment,
    });
    batch(
        kernel,
        "agent.reconcile",
        key,
        serde_json::json!({"lifecycle":lifecycle,"generation":cx.admission.generation,"result":format!("{target:?}")}),
        bodies,
        cx,
    )
}
