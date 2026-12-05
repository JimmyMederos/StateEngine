//! Store-layer authority policy: whether an event's actor may act on one
//! project agent's sessions and credentials. Every decision is read inside the
//! write transaction, so no caller above the store can widen it.
pub(crate) use crate::creator::Control;
use crate::{error::*, identity::key, *};
use rusqlite::{Connection, OptionalExtension};

/// What the actor asks to do to the target agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Subject {
    /// Only the agent itself or the Owner of its principal: replacing a live
    /// credential's secret, which no other controller may do.
    SelfOrOwner,
    /// The agent itself, its Owner, a validated remote launch, or another
    /// agent holding `Control` over it: preparing, ending and revoking sessions
    /// and issuing, activating and revoking their credentials.
    SessionControl(Control),
}

/// Who may issue or activate a credential on `session` for the event at
/// `seq`. A launching controller may do so only while the session is being
/// started: still prepared, or activated earlier in this same operation. Once
/// a session is live, adding a credential would authenticate as the agent, so
/// only the agent itself or its Owner may, exactly as for rotation.
pub(crate) fn credential_subject(
    c: &Connection,
    project: &[u8],
    session: &[u8],
    seq: i64,
) -> StoreResult<Subject> {
    let (state, starting): (String, bool) = c
        .query_row(
            "SELECT s.state, e.kind='session.activated' AND e.operation_id=(SELECT operation_id FROM events WHERE seq=?) FROM sessions s JOIN events e ON e.seq=s.last_seq WHERE s.project_id=? AND s.session_id=?",
            rusqlite::params![seq, project, session],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql)?
        .ok_or_else(|| fail(StoreErrorCode::ReferenceMissing, "credential session absent"))?;
    Ok(match (state.as_str(), starting) {
        ("prepared", _) | ("active", true) => Subject::SessionControl(Control::Lifecycle),
        _ => Subject::SelfOrOwner,
    })
}

/// Refuse unless `h.actor` may perform `subject` on `agent`, a stored
/// principal key in `project`. A target with no principal row refuses: an
/// unknown agent never resolves to an owner or to the actor itself.
pub(crate) fn require(
    c: &Connection,
    h: &EventHeader,
    remote_launch: Option<&crate::remote::LaunchAuthority>,
    (project, scope): (&[u8], &[u8]),
    agent: &[u8],
    subject: Subject,
) -> StoreResult<()> {
    let owner: Vec<u8> = c
        .query_row(
            "SELECT owner_id FROM principals WHERE project_id=? AND principal_id=? AND principal_kind='agent'",
            rusqlite::params![project, agent],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?
        .ok_or_else(|| fail(StoreErrorCode::ReferenceMissing, "session agent absent"))?;
    let permitted = match (&h.actor, subject) {
        (Actor::Human(human), _) => key(c, "human", human.as_str(), &[0], false)? == owner,
        (Actor::Agent(actor), _) if key(c, "agent", actor.as_str(), scope, false)? == agent => true,
        (Actor::Agent(actor), Subject::SessionControl(control)) => {
            crate::creator::require(c, project, scope, actor, agent, control)?;
            true
        }
        (Actor::Remote(_), Subject::SessionControl(_)) => {
            remote_launch.is_some_and(crate::remote::LaunchAuthority::launches)
        }
        (Actor::Agent(_) | Actor::Remote(_), Subject::SelfOrOwner)
        | (Actor::Guest | Actor::Chief(_), _) => false,
    };
    if !permitted {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            match subject {
                Subject::SelfOrOwner => {
                    "only the agent itself or its owner may add or replace a credential on its live session"
                }
                Subject::SessionControl(_) => {
                    "session or credential actor differs from agent/owner"
                }
            },
        ));
    }
    Ok(())
}
