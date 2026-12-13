//! The coordination home and the Chief of Staff's Owner-granted attachments.
//! Every decision is read inside the caller's transaction or snapshot, so a
//! revoke or removal takes effect on the very next write or read.
pub(crate) mod apply;
mod read;
mod rollup;
mod write;
use crate::{error::*, identity::key, *};
pub(crate) use read::{
    coordination, coordination_home_owner, matches_attached_chief, require_reader,
};
pub use rollup::ChiefSnapshot;
use rusqlite::{Connection, OptionalExtension};
pub(crate) use write::require_write;

/// The first store schema with coordination tables.
pub(crate) const SCHEMA: u32 = 20;

/// SQL predicate on a `projects` row (by its `project_id` column) that keeps
/// the coordination home out of project catalogs. Older schemas have no home.
pub(crate) fn not_home(schema: u32, column: &str) -> String {
    if schema >= SCHEMA {
        format!(" AND {column} NOT IN (SELECT project_id FROM coordination_home)")
    } else {
        String::new()
    }
}

/// [`not_home`] for the schema of the store behind `c`.
pub(crate) fn not_home_at(c: &Connection, column: &str) -> StoreResult<String> {
    Ok(not_home(crate::connection::info(c)?.schema_version, column))
}

/// A `projects` row filter that also keeps the coordination home out: it is
/// never listed, and selecting it by exact ID finds nothing, like its name.
pub(crate) fn project_filter(schema: u32, filter: &str) -> String {
    format!("{filter}{}", not_home(schema, "project_id"))
}

/// The coordination home's project key and its designated Chief of Staff key.
type HomeKeys = (Vec<u8>, Option<Vec<u8>>);

/// The coordination home's project key and designated Chief of Staff key.
pub(crate) fn home(c: &Connection) -> StoreResult<Option<HomeKeys>> {
    // A store not yet upgraded has no coordination tables and so no home;
    // direct writers run on such stores without migrating them.
    if crate::connection::info(c)?.schema_version < SCHEMA {
        return Ok(None);
    }
    c.query_row(
        "SELECT project_id, chief_id FROM coordination_home WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(sql)
}

/// Whether `project` is the coordination home.
pub(crate) fn is_home(c: &Connection, project: &[u8]) -> StoreResult<bool> {
    Ok(home(c)?.is_some_and(|(home, _)| home == project))
}

/// Whether `project` is the coordination home and `actor` is its Owner.
pub(crate) fn is_home_owner(c: &Connection, project: &[u8], actor: &Actor) -> StoreResult<bool> {
    let Actor::Human(human) = actor else {
        return Ok(false);
    };
    if !is_home(c, project)? {
        return Ok(false);
    }
    Ok(crate::apply::project::owner(c, project)?.as_deref() == Some(human.as_str()))
}

/// Refuse a repository change to the coordination home: it has no roots and
/// is not removed or moved like a repository project.
pub(crate) fn refuse_home(c: &Connection, project: &[u8], change: &str) -> StoreResult<()> {
    if is_home(c, project)? {
        return Err(refused(
            &format!("the coordination home is not a repository project; it cannot be {change}"),
            "Choose a repository project; see se chief show for the coordination home.",
        ));
    }
    Ok(())
}

fn refused(cause: &str, remedy: &str) -> Box<StoreError> {
    let mut error = fail(StoreErrorCode::ScopeMismatch, cause);
    error.remedy.text = remedy.into();
    error
}

/// Refuse unless `chief` may act on `project` (a stored project key) right
/// now: the coordination home exists and designates this agent, the agent is
/// an unretired principal of the home, the project is active and not the
/// home, and its Owner's attachment row is `attached`. Absent and revoked
/// facts fail closed and name the Owner's step.
pub(crate) fn require_attached(
    c: &Connection,
    chief: &ChiefRef,
    project: &[u8],
) -> StoreResult<()> {
    let attach = "Ask the Owner to run se chief attach <project> from their own terminal.";
    let Some((home, designated)) = home(c)? else {
        return Err(refused(
            "this data home has no coordination home",
            "Ask the Owner to run se chief init from their own terminal.",
        ));
    };
    if key(c, "project", chief.home.as_str(), &[0], false)? != home || project == home {
        return Err(refused(
            "the Chief of Staff acts only from its coordination home on another project",
            attach,
        ));
    }
    let mut home_scope = vec![1];
    home_scope.extend_from_slice(&home);
    let agent = key(c, "agent", chief.agent.as_str(), &home_scope, false)?;
    if designated.as_deref() != Some(agent.as_slice()) {
        return Err(refused(
            "this agent is not the designated Chief of Staff",
            "Ask the Owner to check se chief show.",
        ));
    }
    if !matches!(
        crate::captain::agent_flags(c, &home, &agent)?,
        Some((false, _))
    ) {
        return Err(refused(
            "the Chief of Staff is retired or not registered in its coordination home",
            "Ask the Owner to check se chief show.",
        ));
    }
    let active: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM projects WHERE project_id=? AND state='active')",
            [project],
            |r| r.get(0),
        )
        .map_err(sql)?;
    let attached: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM coordination_attachments WHERE project_id=? AND home_id=? AND state='attached')",
            rusqlite::params![project, home],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if !active || !attached {
        return Err(refused(
            "this project is not attached to the Chief of Staff",
            attach,
        ));
    }
    Ok(())
}

/// The Chief of Staff `project` is attached to right now, or none: no home,
/// no designated Chief of Staff, or no current attachment. Store failures
/// stay errors.
pub(crate) fn attached_chief(c: &Connection, project: &[u8]) -> StoreResult<Option<ChiefRef>> {
    let Some((home, Some(agent))) = home(c)? else {
        return Ok(None);
    };
    let chief = chief_ref(c, &home, &agent)?;
    match require_attached(c, &chief, project) {
        Ok(()) => Ok(Some(chief)),
        Err(error) if error.code == StoreErrorCode::ScopeMismatch => Ok(None),
        Err(error) => Err(error),
    }
}

/// The Chief of Staff with stored agent key `agent` in coordination home `home`.
pub(crate) fn chief_ref(c: &Connection, home: &[u8], agent: &[u8]) -> StoreResult<ChiefRef> {
    let mut home_scope = vec![1];
    home_scope.extend_from_slice(home);
    let wire = crate::identity::wire(c, "agent", agent, &home_scope)?;
    Ok(ChiefRef {
        home: crate::identity::project_from_key(c, home)?,
        agent: crate::identity::decode_agent(c, wire, &home_scope)?,
    })
}
