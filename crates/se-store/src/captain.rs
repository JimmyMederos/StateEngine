//! The project's current captain, read inside the caller's own transaction or
//! snapshot so a captain change takes effect for the very next check.
use crate::{codec, error::*, *};
use rusqlite::{Connection, OptionalExtension};

/// The recorded captain of `project`, or None when no captain was ever set or
/// the Owner cleared it.
pub(crate) fn current(c: &Connection, project: &[u8]) -> StoreResult<Option<Actor>> {
    let seq: Option<i64> = c
        .query_row(
            "SELECT last_seq FROM project_captain WHERE project_id=?",
            [project],
            |row| crate::sql_value::value(row, 0),
        )
        .optional()
        .map_err(sql)?;
    match seq {
        None => Ok(None),
        Some(seq) => codec::field(&codec::facts(c, seq)?, "captain"),
    }
}

/// The captain whose authority applies now: the recorded captain while it is
/// a registered, unretired agent of `project`, and None otherwise. Every
/// authority and routing check uses this, so a retired captain is simply not
/// the captain, and one missing from the project never counts.
pub(crate) fn active(c: &Connection, project: &[u8], scope: &[u8]) -> StoreResult<Option<Actor>> {
    match current(c, project)? {
        Some(Actor::Agent(agent)) => {
            let principal = crate::identity::key(c, "agent", agent.as_str(), scope, false)?;
            Ok(match agent_flags(c, project, &principal)? {
                Some((false, _)) => Some(Actor::Agent(agent)),
                Some((true, _)) | None => None,
            })
        }
        other => Ok(other),
    }
}

/// How long an agent is meant to exist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Tenure {
    Saved,
    /// A temporary external agent. It controls other agents, as their creator
    /// or as captain, like a saved agent, but no captain controls it.
    IdleExternal,
    /// A temporary helper below its creator.
    Helper,
}

/// Whether a registered agent is retired, and its tenure; None when it is
/// absent from `project`. Stores before schema 17 hold neither fact.
pub(crate) fn agent_flags(
    c: &Connection,
    project: &[u8],
    principal: &[u8],
) -> StoreResult<Option<(bool, Tenure)>> {
    let current = crate::connection::info(c)?.schema_version >= 17;
    let columns = match current {
        true => format!(
            "p.retired_seq IS NOT NULL, {}, {}",
            crate::delegation::is_helper("p"),
            crate::delegation::counts_idle("p")
        ),
        false => "0, 0, 0".into(),
    };
    c.query_row(
        &format!("SELECT {columns} FROM principals p WHERE p.project_id=? AND p.principal_id=? AND p.principal_kind='agent'"),
        rusqlite::params![project, principal],
        |row| {
            let tenure = match (row.get(1)?, row.get(2)?) {
                (true, _) => Tenure::Helper,
                (false, true) => Tenure::IdleExternal,
                (false, false) => Tenure::Saved,
            };
            Ok((row.get(0)?, tenure))
        },
    )
    .optional()
    .map_err(sql)
}
