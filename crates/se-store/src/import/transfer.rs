//! One agent imported whole from another data home. Its identity, settings,
//! note and history commit as a single operation, so a reader sees all of it
//! or none. That needs more room than an ordinary batch and two event kinds
//! ordinary history import never writes; everything else stays as strict.
use super::*;
use se_types::{AgentId, SessionId};

/// The operation whose request marks a batch as an agent transfer.
pub const AGENT_IMPORT_OPERATION: &str = "agent.import";
/// Most events one agent import may commit.
pub const AGENT_IMPORT_MAX_EVENTS: usize = 4096;
/// Most bytes one agent import may hold, in the writer queue and in SQLite.
pub const AGENT_IMPORT_MAX_BYTES: usize = 6 * 1024 * 1024;

/// Whether the batch asks to be treated as an agent transfer. It only selects
/// limits; `validate` proves the batch is one before anything is written.
pub(crate) fn is_transfer(batch: &AtomicBatch) -> bool {
    batch
        .request
        .as_ref()
        .is_some_and(|request| request.intent.operation == AGENT_IMPORT_OPERATION)
}

/// The batch registers one new saved agent and otherwise writes only that
/// agent's settings, grant, note and conversations. Each conversation ends
/// within it and names no provider conversation a launch could reopen.
pub(crate) fn validate(batch: &AtomicBatch) -> StoreResult<()> {
    let refuse = || {
        invalid(
            "an agent import registers one new saved agent and carries only that agent's own settings, note and ended conversations",
        )
    };
    let mut events = batch.events.iter().map(|event| &event.body);
    let Some(EventBody::PrincipalRegistered {
        principal: principal @ Actor::Agent(agent),
        kind: PrincipalKind::Agent,
        role,
        ephemeral: None,
        expected: Expected::Absent,
        ..
    }) = events.next()
    else {
        return Err(refuse());
    };
    crate::apply::validate_role(role)?;
    if batch.import_checkpoint.is_some() || batch.delegated.is_some() {
        return Err(refuse());
    }
    let mut sessions = std::collections::HashSet::new();
    let mut open = std::collections::HashSet::new();
    let mut sources = std::collections::HashSet::new();
    let mut profiles = 0;
    for body in events {
        let own = match part(body) {
            Part::Profile(of) => {
                profiles += 1;
                of == agent
            }
            Part::CanCreate(of, granted) => of == principal && granted == agent,
            Part::Note(of) => of == agent,
            Part::Prepared(of, session, native_ref) => {
                open.insert(session);
                of == agent && native_ref.is_empty() && sessions.insert(session)
            }
            Part::Ended(session) => open.remove(session),
            Part::Source(source, session) => sessions.contains(session) && sources.insert(source),
            Part::Turn(of, session) => of == agent && sessions.contains(session),
            Part::Progress(source) => sources.contains(source),
            Part::Foreign => false,
        };
        if !own {
            return Err(refuse());
        }
    }
    if profiles != 1 || !open.is_empty() {
        return Err(refuse());
    }
    Ok(())
}

/// What an event contributes to one imported agent, and whom it names.
enum Part<'a> {
    Profile(&'a AgentId),
    CanCreate(&'a Actor, &'a AgentId),
    Note(&'a AgentId),
    Prepared(&'a AgentId, &'a SessionId, &'a str),
    Ended(&'a SessionId),
    Source(&'a [u8; 16], &'a SessionId),
    Turn(&'a AgentId, &'a SessionId),
    Progress(&'a [u8; 16]),
    /// Nothing an agent import may write.
    Foreign,
}

fn part(body: &EventBody<InputText>) -> Part<'_> {
    use EventBody::*;
    match body {
        ProfileSaved { agent, .. } => Part::Profile(agent),
        GrantRecorded {
            principal,
            key: GrantKey::AgentCanCreate(granted),
            ..
        } => Part::CanCreate(principal, granted),
        WorkingStateSet { agent, .. } => Part::Note(agent),
        SessionPrepared {
            session,
            agent,
            native_ref,
            ..
        } => Part::Prepared(agent, session, native_ref),
        SessionEnded { session, .. } => Part::Ended(session),
        CaptureSource {
            source, session, ..
        } => Part::Source(source.as_bytes(), session),
        SessionTurn { agent, session, .. } => Part::Turn(agent, session),
        SessionTurnPublished { turn, .. } => Part::Turn(&turn.agent, &turn.session),
        CaptureProgress { source, .. } => Part::Progress(source.as_bytes()),
        SessionActivated { .. }
        | SessionRevoked { .. }
        | RemoteSecurity { .. }
        | RemoteMessageAttributed { .. }
        | RemoteLaunchAttributed { .. }
        | RemoteDelegateAttributed { .. }
        | RemoteMailboxRecorded { .. }
        | ProjectCaptainChanged { .. }
        | CoordinationHomeCreated { .. }
        | ChiefDesignated { .. }
        | ProjectAttached { .. }
        | ProjectAttachmentRevoked { .. }
        | ChiefDirectiveRouted { .. }
        | AssignmentOpened { .. }
        | AssignmentTransitioned { .. }
        | CaptainMessageRouted { .. }
        | ProjectRegistered { .. }
        | ProjectUpdated { .. }
        | ProjectMoved { .. }
        | ProjectRemoved { .. }
        | PrincipalRegistered { .. }
        | PrincipalRenamed { .. }
        | PrincipalRoleUpdated { .. }
        | AgentRetired { .. }
        | AgentMoved { .. }
        | AliasImported { .. }
        | CredentialIssued { .. }
        | CredentialActivated { .. }
        | CredentialRevoked { .. }
        | CredentialRotated { .. }
        | MessageSent { .. }
        | WorkMessageSent { .. }
        | MessageDelivered { .. }
        | MessageRead { .. }
        | MessageDismissed { .. }
        | MessageSuperseded { .. }
        | DecisionProposed { .. }
        | DecisionRatified { .. }
        | DecisionRejected { .. }
        | DecisionRetracted { .. }
        | DecisionSuperseded { .. }
        | CaptureFailed { .. }
        | CaptureVerified { .. }
        | CaptureSuppressed { .. }
        | ProcessRegistered { .. }
        | ProcessTransition { .. }
        | CursorRecorded { .. }
        | CursorAcknowledged { .. }
        | EffectRequested { .. }
        | EffectOffered { .. }
        | EffectSettled { .. }
        | IntegrationRecorded { .. }
        | ChannelRecorded { .. }
        | RuntimeOwnerEstablished { .. }
        | RuntimeHandoverRecorded { .. }
        | BackupRecorded { .. }
        | ImportStarted { .. }
        | ImportProgress { .. }
        | ImportFinished { .. }
        | ImportUnreadable { .. }
        | LegacyRetained { .. }
        | TurnErased { .. }
        | MessageErased { .. }
        | ErasureRequested { .. }
        | ErasureCompleted { .. }
        | RecoveryRecorded { .. } => Part::Foreign,
    }
}
