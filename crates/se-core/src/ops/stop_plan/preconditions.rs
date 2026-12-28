//! Structured stop conflict constructors, exhaustive event classification,
//! and optimistic `expected_session_id` verification.
use crate::scope;
use se_store::{ControlTarget, EventBody};
use se_types::{Result, SeError, SessionId};

/// Refusal returned when `agent.stop`'s `expected_session_id` does not match.
pub fn expected_session_conflict(reason: &str, current: Option<SessionId>) -> SeError {
    let reason_text = match &current {
        Some(session) => format!("{reason} (current session: {session})"),
        None => reason.into(),
    };
    SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: "agent.stop".into(),
            reason: reason_text,
            next_step:
                "Inspect the agent with `agent.list` or `agent.show` to read its current session ID before stopping."
                    .into(),
            stop_conflict: Some(Box::new(se_types::StopConflict {
                reason: se_types::StopConflictReason::AnotherSession,
                session_id: current,
            })),
        },
    ))
    .with_committed(se_types::ErrorCommitted::No)
}

/// Refusal returned when `agent.stop` with `if_idle: true` finds the target at
/// work or cannot prove its live activity is idle.
pub fn stop_at_work_conflict(current: Option<SessionId>, cause: &str) -> SeError {
    let reason = match &current {
        Some(session) => format!("session {session} is at work: {cause}"),
        None => format!("the agent is at work: {cause}"),
    };
    SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: "agent.stop".into(),
            reason,
            next_step:
                "Wait until the session is idle and retry, or omit --if-idle to stop it now."
                    .into(),
            stop_conflict: Some(Box::new(se_types::StopConflict {
                reason: se_types::StopConflictReason::AtWork,
                session_id: current,
            })),
        },
    ))
    .with_committed(se_types::ErrorCommitted::No)
}

/// Classify the session or process lifecycle fact carried by an `EventBody`
/// without catch-all wildcards so new lifecycle variants force compile-time review.
pub enum StopEventFact<'a> {
    LiveSession {
        session: &'a SessionId,
        external: bool,
    },
    EndedSession(&'a SessionId),
    Process {
        identity: &'a se_store::ProcessIdentityRecord,
        state: se_store::ProcessState,
    },
    Other,
}

/// Exhaustively extract stop-relevant session or process facts from an `EventBody`.
pub fn classify_stop_event<T>(body: &EventBody<T>) -> StopEventFact<'_> {
    match body {
        EventBody::SessionPrepared {
            session, surface, ..
        } => StopEventFact::LiveSession {
            session,
            external: *surface == Some(se_store::SessionSurface::External),
        },
        EventBody::SessionActivated { session, .. } => StopEventFact::LiveSession {
            session,
            external: false,
        },
        EventBody::SessionEnded { session, .. } | EventBody::SessionRevoked { session, .. } => {
            StopEventFact::EndedSession(session)
        }
        EventBody::ProcessRegistered { identity, initial } => StopEventFact::Process {
            identity,
            state: *initial,
        },
        EventBody::ProcessTransition { identity, to, .. } => StopEventFact::Process {
            identity,
            state: *to,
        },
        EventBody::ChannelRecorded { .. }
        | EventBody::RemoteSecurity { .. }
        | EventBody::RemoteMessageAttributed { .. }
        | EventBody::RemoteLaunchAttributed { .. }
        | EventBody::RemoteDelegateAttributed { .. }
        | EventBody::RemoteMailboxRecorded { .. }
        | EventBody::ProjectCaptainChanged { .. }
        | EventBody::CaptainMessageRouted { .. }
        | EventBody::CoordinationHomeCreated { .. }
        | EventBody::ChiefDesignated { .. }
        | EventBody::ProjectAttached { .. }
        | EventBody::ProjectAttachmentRevoked { .. }
        | EventBody::ChiefDirectiveRouted { .. }
        | EventBody::AssignmentOpened { .. }
        | EventBody::AssignmentTransitioned { .. }
        | EventBody::ProjectRegistered { .. }
        | EventBody::ProjectUpdated { .. }
        | EventBody::ProjectMoved { .. }
        | EventBody::ProjectRemoved { .. }
        | EventBody::PrincipalRegistered { .. }
        | EventBody::PrincipalRenamed { .. }
        | EventBody::PrincipalRoleUpdated { .. }
        | EventBody::AgentRetired { .. }
        | EventBody::AgentMoved { .. }
        | EventBody::AliasImported { .. }
        | EventBody::ProfileSaved { .. }
        | EventBody::GrantRecorded { .. }
        | EventBody::CredentialIssued { .. }
        | EventBody::CredentialActivated { .. }
        | EventBody::CredentialRotated { .. }
        | EventBody::CredentialRevoked { .. }
        | EventBody::MessageSent { .. }
        | EventBody::WorkMessageSent { .. }
        | EventBody::MessageDelivered { .. }
        | EventBody::MessageRead { .. }
        | EventBody::MessageDismissed { .. }
        | EventBody::MessageSuperseded { .. }
        | EventBody::DecisionProposed { .. }
        | EventBody::DecisionRatified { .. }
        | EventBody::DecisionRejected { .. }
        | EventBody::DecisionRetracted { .. }
        | EventBody::DecisionSuperseded { .. }
        | EventBody::SessionTurn { .. }
        | EventBody::SessionTurnPublished { .. }
        | EventBody::CaptureSource { .. }
        | EventBody::CaptureProgress { .. }
        | EventBody::CaptureVerified { .. }
        | EventBody::CaptureFailed { .. }
        | EventBody::CaptureSuppressed { .. }
        | EventBody::WorkingStateSet { .. }
        | EventBody::CursorRecorded { .. }
        | EventBody::CursorAcknowledged { .. }
        | EventBody::EffectRequested { .. }
        | EventBody::EffectOffered { .. }
        | EventBody::EffectSettled { .. }
        | EventBody::IntegrationRecorded { .. }
        | EventBody::RuntimeOwnerEstablished { .. }
        | EventBody::RuntimeHandoverRecorded { .. }
        | EventBody::BackupRecorded { .. }
        | EventBody::ImportStarted { .. }
        | EventBody::ImportProgress { .. }
        | EventBody::ImportFinished { .. }
        | EventBody::ImportUnreadable { .. }
        | EventBody::LegacyRetained { .. }
        | EventBody::TurnErased { .. }
        | EventBody::MessageErased { .. }
        | EventBody::ErasureRequested { .. }
        | EventBody::ErasureCompleted { .. }
        | EventBody::RecoveryRecorded { .. } => StopEventFact::Other,
    }
}

/// Extract a live session ID from a control snapshot, if one is recorded.
pub fn live_session_id(control: &ControlTarget) -> Option<SessionId> {
    control
        .sessions
        .iter()
        .find_map(|head| match classify_stop_event(&head.current.body) {
            StopEventFact::LiveSession { session, .. } => Some(session.clone()),
            StopEventFact::EndedSession(_)
            | StopEventFact::Process { .. }
            | StopEventFact::Other => None,
        })
        .or_else(|| {
            control.processes.iter().find_map(|head| {
                match classify_stop_event(&head.current.body) {
                    StopEventFact::Process { identity, .. } => identity.session.clone(),
                    StopEventFact::LiveSession { .. }
                    | StopEventFact::EndedSession(_)
                    | StopEventFact::Other => None,
                }
            })
        })
}

/// Verify `expected` matches the target agent's live work, or its latest ended
/// session when nothing is live. Refuses with `StateConflict` on any mismatch.
pub fn check_expected_session(expected: &SessionId, control: &ControlTarget) -> Result<()> {
    if !control.sessions.is_empty() || !control.processes.is_empty() {
        let mut mismatch = false;
        let mut foreign_id = None;
        for head in &control.sessions {
            match classify_stop_event(&head.current.body) {
                StopEventFact::LiveSession { session, .. } => {
                    if session != expected {
                        mismatch = true;
                        foreign_id.get_or_insert_with(|| session.clone());
                    }
                }
                StopEventFact::EndedSession(_)
                | StopEventFact::Process { .. }
                | StopEventFact::Other => mismatch = true,
            }
        }
        for head in &control.processes {
            match classify_stop_event(&head.current.body) {
                StopEventFact::Process { identity, .. } => {
                    if identity.session.as_ref() != Some(expected) {
                        mismatch = true;
                        if foreign_id.is_none() {
                            foreign_id = identity.session.clone();
                        }
                    }
                }
                StopEventFact::LiveSession { .. }
                | StopEventFact::EndedSession(_)
                | StopEventFact::Other => mismatch = true,
            }
        }
        if mismatch {
            return Err(expected_session_conflict(
                "the agent is running a different session than expected_session_id",
                foreign_id,
            ));
        }
        return Ok(());
    }
    match &control.latest_session {
        se_types::Read::Present { value } => {
            let actual = match classify_stop_event(&value.current.body) {
                StopEventFact::LiveSession { session, .. }
                | StopEventFact::EndedSession(session) => Some(session.clone()),
                StopEventFact::Process { .. } | StopEventFact::Other => None,
            };
            if actual.as_ref() != Some(expected) {
                return Err(expected_session_conflict(
                    "the agent's latest session differs from expected_session_id",
                    actual,
                ));
            }
            Ok(())
        }
        se_types::Read::Absent { .. } => Err(expected_session_conflict(
            "the agent has no recorded session matching expected_session_id",
            None,
        )),
        se_types::Read::Unknown { what } => {
            Err(scope::unreadable("stop session precondition", what))
        }
        se_types::Read::Unreadable { reason, .. } => {
            Err(scope::unreadable("stop session precondition", reason))
        }
    }
}
