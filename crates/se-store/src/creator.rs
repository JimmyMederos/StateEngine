//! Agent control over another project agent, read inside one transaction or
//! snapshot: the active project captain (lifecycle and resume of saved
//! agents), a creator's current can-create grant plus the immutable direct
//! created_by relation (lifecycle only), or a temporary creator over its own
//! temporary helpers while its tree's root still authorizes delegation.
use crate::{codec, error::*, identity::*, *};
use rusqlite::{Connection, OptionalExtension};
use se_types::AgentId;

/// What one agent asks to do to another agent in its project.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Control {
    /// Launch fresh, stop, wake and their control reads: the active captain
    /// for a saved agent, or the direct creator holding its grant.
    Lifecycle,
    /// Retire: the direct creator holding its grant only.
    Retire,
    /// Reopen a saved conversation, including reading its capture source:
    /// the active captain for a saved, unretired agent only. A create grant
    /// never authorizes it.
    Resume,
}

/// Refuse unless `creator` may perform `control` on `target` (a stored
/// principal key in `project`). The active captain controls saved agents
/// (lifecycle and resume); a creator holding its current can-create grant
/// controls the agents it directly created (lifecycle and retire). Temporary
/// agents of other creators, imported agents with no recorded creator,
/// grandchildren and other agents' helpers refuse; the grant is checked first
/// so a revoked creator learns that cause. Owner settings, profiles and grants
/// keep their own owner checks.
pub(crate) fn require(
    c: &Connection,
    project: &[u8],
    scope: &[u8],
    creator: &AgentId,
    target: &[u8],
    control: Control,
) -> StoreResult<()> {
    let creator_key = key(c, "agent", creator.as_str(), scope, false)?;
    // An identity this project has no record of holds no authority here; it
    // is never read as an unretired agent.
    let Some((creator_retired, temporary)) = crate::captain::agent_flags(c, project, &creator_key)?
    else {
        return Err(refused(
            "the acting agent is not registered in this project",
            "Ask the project Owner to run this from their own terminal.".into(),
        ));
    };
    // A retired captain is not the captain: it keeps only what a direct
    // creator holding its grant may do.
    let captain = control != Control::Retire
        && crate::captain::active(c, project, scope)? == Some(Actor::Agent(creator.clone()));
    let target_flags = crate::captain::agent_flags(c, project, target)?;
    if control == Control::Resume {
        return resume(
            c,
            project,
            creator,
            target,
            captain,
            creator_retired,
            target_flags,
        );
    }
    if temporary {
        return temporary_creator(
            c,
            (project, scope),
            &creator_key,
            creator_retired,
            target,
            target_flags,
        );
    }
    if captain {
        // Temporary agents stay with their creator or the Owner: a captain
        // stop or cancel would otherwise end or retire another creator's work.
        match target_flags {
            Some((_, false)) | None => return created_by(c, project, target).map(|_| ()),
            Some((_, true)) if created_by(c, project, target)?.as_ref() != Some(&creator_key) => {
                return Err(refused(
                    "the project captain controls saved agents; this temporary agent belongs to its creator",
                    "Ask the project Owner or the temporary agent's creator to run this.".into(),
                ));
            }
            Some((_, true)) => {}
        }
    }
    // Suggest captaincy only where it would authorize this: an unretired
    // agent controlling a saved, unretired agent.
    let captain_would_control = !creator_retired && matches!(target_flags, Some((false, false)));
    let hint = match control == Control::Lifecycle && !captain && captain_would_control {
        true => format!(
            ", or ask the Owner to run `se captain set {creator}` so this agent controls every saved agent in this project"
        ),
        false => String::new(),
    };
    let grant = codec::encode(&GrantKey::AgentCanCreate(creator.clone()))?;
    let granted: Option<bool> = c
        .query_row(
            "SELECT active FROM grants WHERE scope_key=? AND principal_id=? AND grant_key=?",
            rusqlite::params![scope, creator_key, grant],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?;
    if granted != Some(true) {
        return Err(refused(
            "creator lacks its current can-create grant",
            format!(
                "Ask the project Owner to run `se config set agent.{creator}.can-create true` so this agent controls the agents it creates{hint}; otherwise the Owner runs this from their own terminal."
            ),
        ));
    }
    match created_by(c, project, target)? {
        Some(by) if by == creator_key => Ok(()),
        _ => Err(refused(
            "target is not this creator's direct helper",
            format!("Ask the project Owner or the target's actual creator to run this{hint}."),
        )),
    }
}

/// A temporary agent launches, stops, wakes, cancels and retires only the
/// temporary helpers it created itself, never a saved seat or another
/// creator's helper, and only while every agent above it is unretired and the
/// tree's root (the Owner, or a saved agent holding its current create grant)
/// still authorizes delegation.
fn temporary_creator(
    c: &Connection,
    (project, scope): (&[u8], &[u8]),
    creator: &[u8],
    retired: bool,
    target: &[u8],
    target_flags: Option<(bool, bool)>,
) -> StoreResult<()> {
    if retired {
        return Err(refused(
            "a retired temporary agent controls no other agent",
            "Ask the project Owner to run this from their own terminal.".into(),
        ));
    }
    if !matches!(target_flags, Some((_, true)))
        || created_by(c, project, target)?.as_deref() != Some(creator)
    {
        return Err(refused(
            "a temporary agent controls only the temporary helpers it created",
            "Ask the project Owner or the target's actual creator to run this.".into(),
        ));
    }
    crate::delegation::walk(
        c,
        (project, scope),
        creator,
        None,
        crate::MAX_DELEGATION_DEPTH,
    )
    .map(|_| ())
}

/// Only the active captain reopens another agent's saved conversation, and
/// only a saved, unretired agent's: a temporary agent's conversation stays
/// with its creator and the Owner, and a create grant never reopens one.
/// The target is classified first, so a refusal never suggests captaincy for
/// a conversation the captain could not reopen either.
fn resume(
    c: &Connection,
    project: &[u8],
    creator: &AgentId,
    target: &[u8],
    captain: bool,
    creator_retired: bool,
    target_flags: Option<(bool, bool)>,
) -> StoreResult<()> {
    match target_flags {
        None => created_by(c, project, target).map(|_| ()),
        Some((true, _)) => Err(refused(
            "this agent is retired, so its saved conversation cannot be resumed",
            "Ask the project Owner to create a new agent for this work.".into(),
        )),
        Some((_, true)) => Err(refused(
            "the project captain resumes saved agents only; only the project Owner or the temporary agent itself resumes its conversation",
            "Omit resume to launch a fresh conversation, or ask the project Owner to resume it."
                .into(),
        )),
        Some((false, false)) if captain => Ok(()),
        Some((false, false)) => Err(refused(
            "only the project Owner, the agent itself or the active project captain may resume its saved conversation; a create grant does not",
            match creator_retired {
                true => "Omit resume to launch a fresh conversation, or ask the project Owner to resume it from their own terminal.".into(),
                false => format!(
                    "Omit resume to launch a fresh conversation, ask the project Owner to resume it from their own terminal, or ask the Owner to run `se captain set {creator}`."
                ),
            },
        )),
    }
}

/// The target's recorded creator key; an agent absent from `project` refuses.
fn created_by(c: &Connection, project: &[u8], target: &[u8]) -> StoreResult<Option<Vec<u8>>> {
    c.query_row(
        "SELECT created_by FROM principals WHERE project_id=? AND principal_id=? AND principal_kind='agent'",
        rusqlite::params![project, target],
        |r| r.get(0),
    )
    .optional()
    .map_err(sql)?
    .ok_or_else(|| {
        fail(
            StoreErrorCode::ReferenceMissing,
            "creator-control target agent is not registered in this project",
        )
    })
}

fn refused(cause: &str, remedy: String) -> Box<StoreError> {
    let mut error = fail(StoreErrorCode::CreatorControlRefused, cause);
    error.remedy.text = remedy;
    error
}
