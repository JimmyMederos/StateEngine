//! What the coordination rules let a write do, checked inside its own
//! transaction: the Chief of Staff directs only an attached project's active
//! agent captain and marks only its own mail; mail to the Chief of Staff
//! comes only from that project's Owner or captain; nothing changes the
//! coordination home like a repository project. A revoke or captain change
//! that commits first makes the next write fail with nothing written.
use super::{refuse_home, refused, require_attached};
use crate::{error::*, identity::key, *};
use rusqlite::Connection;

/// Coordination rules every write passes before it applies.
pub(crate) fn require_write<T>(
    c: &Connection,
    header: &EventHeader,
    project: Option<&[u8]>,
    body: &EventBody<T>,
) -> StoreResult<()> {
    if let Actor::Chief(chief) = &header.actor {
        let project = one_project(project)?;
        require_attached(c, chief, project)?;
        require_chief_event(c, chief, project, body)?;
    }
    if let EventBody::MessageSent {
        recipient: Actor::Chief(chief),
        ..
    } = body
    {
        require_recipient(c, header, one_project(project)?, chief)?;
    }
    if let EventBody::ChiefDirectiveRouted { chief, captain, .. } = body {
        require_directive(c, header, one_project(project)?, chief, captain)?;
    }
    if let EventBody::EffectRequested {
        intent: EffectIntent::MailNotice(notice),
        ..
    } = body
        && let Some(chief) = &notice.directed_by
    {
        require_direction(c, one_project(project)?, chief, &notice.target_agent)?;
    }
    if let EventBody::ProjectUpdated { project, .. }
    | EventBody::ProjectMoved { project, .. }
    | EventBody::ProjectRemoved { project, .. } = body
    {
        let project = key(c, "project", project.as_str(), &[0], false)?;
        refuse_home(c, &project, "updated, moved or removed")?;
    }
    Ok(())
}

fn one_project(project: Option<&[u8]>) -> StoreResult<&[u8]> {
    project.ok_or_else(|| {
        fail(
            StoreErrorCode::ScopeMismatch,
            "the Chief of Staff acts only on one attached project",
        )
    })
}

/// Whether `actor` is `project`'s active agent captain right now.
fn is_captain(c: &Connection, project: &[u8], actor: &Actor) -> StoreResult<bool> {
    if !matches!(actor, Actor::Agent(_)) {
        return Ok(false);
    }
    let mut scope = vec![1];
    scope.extend_from_slice(project);
    Ok(crate::captain::active(c, project, &scope)?.as_ref() == Some(actor))
}

/// The Chief of Staff may send mail and open assignments only for the
/// project's active agent captain, and mark only mail addressed to itself;
/// every other kind refuses before it applies.
fn require_chief_event<T>(
    c: &Connection,
    chief: &ChiefRef,
    project: &[u8],
    body: &EventBody<T>,
) -> StoreResult<()> {
    use EventBody::*;
    let allowed = match body {
        MessageSent { recipient, .. } => is_captain(c, project, recipient)?,
        WorkMessageSent { work, .. } => match work.addressees.as_slice() {
            [agent] => is_captain(c, project, &Actor::Agent(agent.clone()))?,
            _ => false,
        },
        AssignmentOpened { assignee, .. } => {
            is_captain(c, project, &Actor::Agent(assignee.clone()))?
        }
        MessageRead { recipient, .. } | MessageDismissed { recipient, .. } => {
            matches!(recipient, Actor::Chief(own) if **own == *chief)
        }
        _ => {
            return Err(refused(
                "the Chief of Staff may only direct the captain and mark its own mail in an attached project",
                "Ask the project Owner to make this change from their own terminal.",
            ));
        }
    };
    if !allowed {
        return Err(refused(
            "the Chief of Staff directs only this project's active agent captain and marks only its own mail",
            "Check the captain with se chief status (stateengine_chief_status) and retry; if there is none, ask the Owner to run se captain set.",
        ));
    }
    Ok(())
}

/// Mail to the Chief of Staff: the project is attached to that Chief of
/// Staff right now, and the sender is its Owner or active agent captain.
fn require_recipient(
    c: &Connection,
    header: &EventHeader,
    project: &[u8],
    chief: &ChiefRef,
) -> StoreResult<()> {
    require_attached(c, chief, project)?;
    let sender = match &header.actor {
        Actor::Human(_) => crate::apply::project::is_owner(c, header, project)?,
        actor => is_captain(c, project, actor)?,
    };
    if !sender {
        let mut scope = vec![1];
        scope.extend_from_slice(project);
        // Mail with no recipient reaches the captain only when there is one.
        let next_step = if crate::captain::active(c, project, &scope)?.is_some() {
            "Tell your captain instead: se msg send --kind blocker with no recipient (stateengine_msg_send with kind \"blocker\" and no to)."
        } else {
            "This project has no active captain, so tell the Owner instead: se msg send owner --kind blocker (stateengine_msg_send with to \"owner\" and kind \"blocker\"), or ask the Owner to choose a captain with se captain set <agent>."
        };
        return Err(refused(
            "only the project Owner or its active captain writes to the Chief of Staff",
            next_step,
        ));
    }
    Ok(())
}

/// The Owner's directive through the Chief of Staff: the project is still
/// attached to that Chief of Staff and `captain` still leads it.
fn require_directive(
    c: &Connection,
    header: &EventHeader,
    project: &[u8],
    chief: &ChiefRef,
    captain: &se_types::AgentId,
) -> StoreResult<()> {
    if !matches!(header.actor, Actor::Human(_))
        || !crate::apply::project::is_owner(c, header, project)?
    {
        return Err(refused(
            "only the project Owner sends a directive as itself",
            "Run se chief send or se chief assign from the Owner's own terminal.",
        ));
    }
    require_attached(c, chief, project)?;
    if !is_captain(c, project, &Actor::Agent(captain.clone()))? {
        return Err(refused(
            "the project's active agent captain changed before the directive was written",
            "Check the captain with se chief status, then rerun se chief send or se chief assign.",
        ));
    }
    Ok(())
}

/// A Chief of Staff wake's re-offer reserves only while the project is still
/// attached to that Chief of Staff and `agent` still leads it. The refusal
/// carries its own detail, so the host tells it apart from any other failure
/// and drops only the re-offer.
fn require_direction(
    c: &Connection,
    project: &[u8],
    chief: &ChiefRef,
    agent: &se_types::AgentId,
) -> StoreResult<()> {
    // Every attachment refusal is a scope mismatch; any other failure, such
    // as an unreadable row, propagates as itself.
    let attached = match require_attached(c, chief, project) {
        Ok(()) => true,
        Err(error) if error.code == StoreErrorCode::ScopeMismatch => false,
        Err(error) => return Err(error),
    };
    let directed = attached && is_captain(c, project, &Actor::Agent(agent.clone()))?;
    if directed {
        return Ok(());
    }
    let mut error = refused(
        "the Chief of Staff no longer directs this agent: the project was detached or its captain changed",
        "Check se chief status; the Chief of Staff can wake the current captain with se chief wake.",
    );
    error.detail = StoreDetail::ChiefDirectionLost;
    Err(error)
}
