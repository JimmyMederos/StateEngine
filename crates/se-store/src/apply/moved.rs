//! Marking a saved agent moved to another data home, and the refusals a moved
//! agent gives. The mark closes the principal exactly as retirement does, so
//! every guard and roster that honours one honours the other.
use super::{Ctx, invalid_transition, reference_missing};
use crate::{error::*, identity, *};
use rusqlite::{Connection, OptionalExtension};

/// What a write for a moved agent refuses with.
fn refusal(to: &str) -> String {
    format!(
        "This agent was moved to {to}; its history stays readable here, but it no longer runs or changes in this home. Continue with it there, or create another agent with se agent add."
    )
}

/// Older versions of StateEngine cannot read what an agent transfer writes, so
/// it needs the schema that keeps them out of the store.
pub(crate) fn require_schema(info: &StoreInfo) -> StoreResult<()> {
    if info.schema_version >= AGENT_TRANSFER_SCHEMA {
        return Ok(());
    }
    Err(fail(
        StoreErrorCode::MigrationFailed,
        format!(
            "carrying an agent between homes requires schema {AGENT_TRANSFER_SCHEMA}; start se up for the verified migration"
        ),
    ))
}

/// Closes `agent` here, recording where it went. Refuses while anything of it
/// is live, while it holds work that would stay behind unclosable, and when it
/// changed after the export the move is based on: the exported copy would
/// silently miss that change.
pub(super) fn apply(
    x: &Ctx<'_>,
    agent: &se_types::AgentId,
    to: &str,
    through: u64,
) -> StoreResult<()> {
    require_schema(x.info)?;
    if !x.owner()? {
        return Err(fail(
            StoreErrorCode::CreatorControlRefused,
            "only the project owner may move an agent to another home",
        ));
    }
    if !valid_move_target(to) {
        return Err(invalid(
            "move target must be one line of 1 to 256 bytes without control or BiDi characters",
        ));
    }
    let project = x.project()?;
    let target = identity::key(x.c, "agent", agent.as_str(), x.s, false)?;
    let temporary: Option<bool> = x
        .c
        .query_row(
            "SELECT ephemeral_one_shot!=0 OR ephemeral_ttl_seconds IS NOT NULL FROM principals WHERE project_id=? AND principal_id=? AND principal_kind='agent'",
            rusqlite::params![project, target],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    match temporary {
        None => {
            return Err(reference_missing(
                "the agent to move is not registered in this project",
            ));
        }
        Some(true) => {
            return Err(invalid_transition(
                "a temporary agent cannot be moved; only saved agents outlive their work",
            ));
        }
        Some(false) => {}
    }
    super::principal::refuse_retired(x.c, x.info, project, &target)?;
    if super::principal::has_live_work(x.c, project, &target)? {
        return Err(invalid_transition(
            "cannot move an agent while it still has live sessions or unreleased processes; stop it, then move it",
        ));
    }
    if holds_work(x.c, project, &target)? {
        return Err(invalid_transition(
            "cannot move an agent while it holds open assignments; record their outcome or hand them back, then move it",
        ));
    }
    let changed =
        crate::read::moved::last_change(x.c, x.info, project, &target, x.s).map_err(sql)?;
    if u64::try_from(changed).map_err(invalid)? > through {
        return Err(invalid_transition(
            "the agent changed after it was exported; export it again so nothing is left behind",
        ));
    }
    // As for retirement, only retired_seq changes: the principal's own head
    // keeps naming its registration, name or role.
    let changed = x
        .c
        .execute(
            "UPDATE principals SET retired_seq=? WHERE project_id=? AND principal_id=? AND retired_seq IS NULL",
            rusqlite::params![x.seq, project, target],
        )
        .map_err(sql)?;
    if changed != 1 {
        return Err(invalid_transition("agent is already closed"));
    }
    Ok(())
}

/// Where the agent closed at `closed` was moved; `None` when it was retired.
pub(super) fn target(c: &Connection, info: &StoreInfo, closed: i64) -> StoreResult<Option<String>> {
    let event = crate::read::load_event(c, closed, info)?;
    Ok(event.body.agent_moved().map(|(_, to, _)| to.to_owned()))
}

/// Whether an assignment the agent holds is still to be settled.
pub(super) fn holds_work(c: &Connection, project: &[u8], agent: &[u8]) -> StoreResult<bool> {
    c.query_row(
        "SELECT EXISTS(SELECT 1 FROM assignments WHERE project_id=? AND assignee_id=? AND state IN ('open','working','blocked'))",
        rusqlite::params![project, agent],
        |row| row.get(0),
    )
    .map_err(sql)
}

/// The refusal for a principal closed at `closed`: moved agents name where
/// they went, retired ones how to keep their history.
pub(super) fn closed_refusal(c: &Connection, info: &StoreInfo, closed: i64) -> Box<StoreError> {
    match target(c, info, closed) {
        Ok(Some(to)) => invalid_transition(refusal(&to)),
        Ok(None) => invalid_transition(super::principal::RETIRED_REFUSAL),
        Err(error) => error,
    }
}

/// Refuse a change to an agent that was moved away. Retired temporary agents
/// keep whatever the caller already allows them.
pub(super) fn refuse(x: &Ctx<'_>, agent: &se_types::AgentId) -> StoreResult<()> {
    if x.info.schema_version < AGENT_TRANSFER_SCHEMA {
        return Ok(());
    }
    let key = identity::key(x.c, "agent", agent.as_str(), x.s, false)?;
    let closed: Option<i64> =
        x.c.query_row(
            "SELECT retired_seq FROM principals WHERE project_id=? AND principal_id=?",
            rusqlite::params![x.project()?, key],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?
        .flatten();
    let Some(closed) = closed else {
        return Ok(());
    };
    match target(x.c, x.info, closed)? {
        Some(to) => Err(invalid_transition(refusal(&to))),
        None => Ok(()),
    }
}
