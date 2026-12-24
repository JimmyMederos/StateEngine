//! Coordination projections: the home, its Chief of Staff and attachments.
//! Only the Owner writes these; each is checked inside the write transaction.
use super::refused;
use crate::{error::*, identity::key, *};
use rusqlite::Connection;

const OWNER_STEP: &str = "Run this from the project Owner's own terminal.";

pub(crate) fn revision(c: &Connection, e: &NewEvent) -> StoreResult<u64> {
    use EventBody::*;
    match &e.body {
        CoordinationHomeCreated { expected, .. } | ChiefDesignated { expected, .. } => {
            crate::apply::expected(c, "coordination_home", "singleton=1", &[], *expected)
        }
        ProjectAttached {
            project, expected, ..
        }
        | ProjectAttachmentRevoked {
            project, expected, ..
        } => {
            let p = key(c, "project", project.as_str(), &[0], false)?;
            crate::apply::expected(
                c,
                "coordination_attachments",
                "project_id=?",
                &[&p],
                *expected,
            )
        }
        _ => Err(fail(
            StoreErrorCode::EventInvalid,
            "coordination revision dispatch",
        )),
    }
}

/// Apply one coordination event in `scope` (the event's project key).
pub(crate) fn apply(
    c: &Connection,
    h: &EventHeader,
    scope: &[u8],
    body: EventBody<InputText>,
    seq: i64,
    rev: u64,
) -> StoreResult<()> {
    use EventBody::*;
    match body {
        CoordinationHomeCreated {
            home, name, owner, ..
        } => create_home(c, h, (scope, &home), &name, &owner, (seq, rev)),
        ChiefDesignated { home, chief, .. } => {
            require_owner(c, h, scope, &home)?;
            designate(c, scope, &chief, (seq, rev))
        }
        ProjectAttached { project, home, .. } => {
            require_owner(c, h, scope, &project)?;
            let home = require_target(c, scope, &home)?;
            let changed = c.execute(
                "INSERT INTO coordination_attachments(project_id,home_id,state,revision,last_seq) VALUES(?,?,'attached',?,?)
                 ON CONFLICT(project_id) DO UPDATE SET home_id=excluded.home_id,state='attached',revision=excluded.revision,last_seq=excluded.last_seq
                 WHERE coordination_attachments.state='revoked' AND coordination_attachments.revision=excluded.revision-1",
                crate::sql_value::sql_params![scope, home, rev, seq],
            ).map_err(sql)?;
            settle(
                changed,
                "the project is already attached to the Chief of Staff",
            )
        }
        ProjectAttachmentRevoked { project, home, .. } => {
            require_owner(c, h, scope, &project)?;
            let home = require_target(c, scope, &home)?;
            let changed = c.execute(
                "UPDATE coordination_attachments SET state='revoked',revision=?,last_seq=? WHERE project_id=? AND home_id=? AND state='attached' AND revision=?",
                crate::sql_value::sql_params![rev, seq, scope, home, rev - 1],
            ).map_err(sql)?;
            settle(changed, "the project is not attached to the Chief of Staff")
        }
        _ => Err(fail(
            StoreErrorCode::EventInvalid,
            "coordination apply dispatch",
        )),
    }
}

fn settle(changed: usize, cause: &str) -> StoreResult<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(fail(StoreErrorCode::InvalidTransition, cause))
    }
}

/// The home is created by its admitted Owner in its own new scope.
fn create_home(
    c: &Connection,
    h: &EventHeader,
    (scope, home): (&[u8], &se_types::ProjectId),
    name: &str,
    owner: &se_types::HumanId,
    (seq, rev): (i64, u64),
) -> StoreResult<()> {
    if h.actor != Actor::Human(owner.clone()) {
        return Err(refused(
            "only the Owner creates the coordination home",
            OWNER_STEP,
        ));
    }
    if key(c, "project", home.as_str(), &[0], false)? != scope {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "coordination home differs from event scope",
        ));
    }
    if name.trim().is_empty() || name.len() > 128 {
        return Err(fail(
            StoreErrorCode::EventInvalid,
            "coordination home name bounds",
        ));
    }
    let own = key(c, "human", owner.as_str(), &[0], false)?;
    let registered: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM owners WHERE human_id=?)",
            [own],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if !registered {
        return Err(fail(
            StoreErrorCode::ReferenceMissing,
            "register the owner before the coordination home",
        ));
    }
    c.execute(
        "INSERT INTO projects(project_id,first_seq,revision,last_seq,state) VALUES(?,?,1,?,'active')",
        crate::sql_value::sql_params![scope, seq, seq],
    )
    .map_err(sql)?;
    c.execute(
        "INSERT INTO coordination_home(singleton,project_id,chief_id,revision,last_seq) VALUES(1,?,NULL,?,?)",
        crate::sql_value::sql_params![scope, rev, seq],
    )
    .map_err(sql)?;
    Ok(())
}

/// The designated agent is a saved, unretired agent of the home itself.
fn designate(
    c: &Connection,
    home: &[u8],
    chief: &se_types::AgentId,
    (seq, rev): (i64, u64),
) -> StoreResult<()> {
    let mut home_scope = vec![1];
    home_scope.extend_from_slice(home);
    let agent = key(c, "agent", chief.as_str(), &home_scope, false)?;
    if !matches!(
        crate::captain::agent_flags(c, home, &agent)?,
        Some((false, crate::captain::Tenure::Saved))
    ) {
        return Err(fail(
            StoreErrorCode::ReferenceMissing,
            "the Chief of Staff must be a saved, unretired agent of the coordination home",
        ));
    }
    let changed = c
        .execute(
            "UPDATE coordination_home SET chief_id=?,revision=?,last_seq=? WHERE singleton=1 AND project_id=? AND revision=?",
            crate::sql_value::sql_params![agent, rev, seq, home, rev - 1],
        )
        .map_err(sql)?;
    settle(
        changed,
        "the coordination home changed before this designation",
    )?;
    // Authorship of stored events is decoded against every agent ever
    // designated, so a later designation never relabels earlier writes.
    c.execute(
        "INSERT INTO coordination_chiefs(chief_id,home_id,last_seq) VALUES(?,?,?) ON CONFLICT(chief_id) DO NOTHING",
        crate::sql_value::sql_params![agent, home, seq],
    )
    .map_err(sql)?;
    Ok(())
}

/// The event's own project is `named`, and the actor is its registered Owner.
fn require_owner(
    c: &Connection,
    h: &EventHeader,
    scope: &[u8],
    named: &se_types::ProjectId,
) -> StoreResult<()> {
    if key(c, "project", named.as_str(), &[0], false)? != scope {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "coordination project differs from event scope",
        ));
    }
    if !crate::apply::project::is_owner(c, h, scope)? {
        return Err(refused(
            "only the project's Owner attaches it to or revokes it from the Chief of Staff",
            OWNER_STEP,
        ));
    }
    Ok(())
}

/// The attachment names the existing home, and the target is another project.
fn require_target(
    c: &Connection,
    project: &[u8],
    home: &se_types::ProjectId,
) -> StoreResult<Vec<u8>> {
    let Some((current, _)) = super::home(c)? else {
        return Err(refused(
            "this data home has no coordination home",
            "Run se chief init from the Owner's own terminal first.",
        ));
    };
    if key(c, "project", home.as_str(), &[0], false)? != current {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "attachment names another coordination home",
        ));
    }
    if project == current {
        return Err(refused(
            "the coordination home cannot be attached to itself",
            "Choose a repository project to attach.",
        ));
    }
    Ok(current)
}
