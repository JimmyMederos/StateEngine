//! One agent imported whole from another data home. Its identity, settings,
//! note and history commit as a single operation, so a reader sees all of it
//! or none. That needs more room than an ordinary batch and two event kinds
//! ordinary history import never writes; everything else stays as strict.
use super::*;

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
/// agent's settings, grant, note and already ended conversations.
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
    let mut sources = std::collections::HashSet::new();
    let mut profiles = 0;
    for body in events {
        use EventBody::*;
        let own = match body {
            ProfileSaved { agent: of, .. } => {
                profiles += 1;
                of == agent
            }
            GrantRecorded {
                principal: of,
                key: GrantKey::AgentCanCreate(granted),
                ..
            } => of == principal && granted == agent,
            WorkingStateSet { agent: of, .. } => of == agent,
            SessionPrepared {
                session, agent: of, ..
            } => of == agent && sessions.insert(session),
            SessionEnded { session, .. } => sessions.contains(session),
            CaptureSource {
                source, session, ..
            } => sessions.contains(session) && sources.insert(source.as_bytes()),
            SessionTurn {
                agent: of, session, ..
            } => of == agent && sessions.contains(session),
            SessionTurnPublished { turn, .. } => {
                turn.agent == *agent && sessions.contains(&turn.session)
            }
            CaptureProgress { source, .. } => sources.contains(source.as_bytes()),
            _ => false,
        };
        if !own {
            return Err(refuse());
        }
    }
    if profiles != 1 {
        return Err(refuse());
    }
    Ok(())
}
