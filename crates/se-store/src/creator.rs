//! Agent control over another project agent, read inside one transaction or
//! snapshot: the active project captain (lifecycle only), or a creator's
//! current can-create grant plus the immutable direct created_by relation.
use crate::{codec, error::*, identity::*, *};
use rusqlite::{Connection, OptionalExtension};
use se_types::AgentId;

/// Refuse unless `creator` is the active captain of `project` and `target`
/// is a saved agent there (only when `captain_allowed`: launch, stop, wake and
/// their control reads), or `creator` holds its current can-create grant and
/// directly created `target` (a stored principal key in `project`). Temporary
/// agents, imported agents with no recorded creator, grandchildren and other
/// agents' helpers refuse; the grant is checked first so a revoked creator
/// learns that cause. Owner settings, profiles and grants keep their own
/// owner checks.
pub(crate) fn require(
    c: &Connection,
    project: &[u8],
    scope: &[u8],
    creator: &AgentId,
    target: &[u8],
    captain_allowed: bool,
) -> StoreResult<()> {
    let creator_key = key(c, "agent", creator.as_str(), scope, false)?;
    let captain = captain_allowed
        && crate::captain::current(c, project)? == Some(Actor::Agent(creator.clone()));
    if captain {
        if crate::captain::agent_flags(c, project, &creator_key)?
            .is_some_and(|(retired, _)| retired)
        {
            return Err(refused(
                "this agent is the recorded project captain but is retired",
                "Ask the project Owner to choose an active captain with `se captain set`.".into(),
            ));
        }
        // Temporary agents stay with their creator or the Owner: a captain
        // stop or cancel would otherwise end or retire another creator's work.
        match crate::captain::agent_flags(c, project, target)? {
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
    let hint = match captain_allowed && !captain {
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
