//! The Chief of Staff's cross-project rollup: which projects it may read,
//! the coordination facts of one attached project, and which Chief of Staff
//! a project's own readers escalate to. Each project is read
//! through its own Chief of Staff snapshot, which re-checks the attachment.
use crate::{error::*, identity, *};
use rusqlite::{Connection, OptionalExtension};
use se_store_contract::assignment::AssignmentState;
use se_store_contract::chief::{ChiefTargets, ProjectRollup, RollupAssignment, RollupCaptain};
use se_types::Read;

/// Attached projects read in one pass; more is reported, never truncated.
const TARGET_LIMIT: usize = 1024;
/// Assignment summaries per project; the counts stay exact.
const SUMMARY_LIMIT: usize = 20;

/// Rollup reads; the core rollup adds this bound to Snapshot, so other
/// readers and Snapshot implementations need no new capability.
pub trait ChiefSnapshot: Snapshot {
    /// The designated Chief of Staff and its attached projects, for the
    /// Owner without a session or for that Chief of Staff in its home.
    fn chief_targets(&mut self) -> StoreResult<Read<ChiefTargets>>;
    /// This attached project's coordination facts, for a Chief of Staff
    /// snapshot only.
    fn chief_rollup(&mut self) -> StoreResult<ProjectRollup>;
    /// The Chief of Staff this snapshot's project is attached to right now,
    /// for any reader of the project; absent when it is not attached.
    fn project_chief(&mut self) -> StoreResult<Option<ChiefRef>>;
}

impl ChiefSnapshot for SqliteSnapshot {
    fn chief_targets(&mut self) -> StoreResult<Read<ChiefTargets>> {
        let schema = self.info().schema_version;
        targets(&self.db, schema, self.read_scope())
    }
    fn chief_rollup(&mut self) -> StoreResult<ProjectRollup> {
        let (chief, project) = rollup_project(&self.db, self.read_scope())?;
        let recipient = chief_recipient(&self.db, &chief)?;
        let query = MessageQuery {
            recipient: None,
            sender: None,
            kind: None,
            unread_only: true,
            full_body: false,
            direction: MailDirection::OldestFirst,
        };
        let unread = self.count_mail(&project, &query, Some(&recipient), None)?;
        rollup(&self.db, &project, unread)
    }
    fn project_chief(&mut self) -> StoreResult<Option<ChiefRef>> {
        if self.info().schema_version < super::SCHEMA {
            return Ok(None);
        }
        let project = identity::project(&self.read_scope().admission.scope)?;
        let project = identity::key(&self.db, "project", project.as_str(), &[0], false)?;
        super::attached_chief(&self.db, &project)
    }
}

fn refused(cause: &str) -> Box<StoreError> {
    let mut error = fail(StoreErrorCode::ScopeMismatch, cause);
    error.remedy.text = "Ask the Owner or the Chief of Staff for this report.".into();
    error
}

fn project_scope(project: &[u8]) -> Vec<u8> {
    let mut scope = vec![1];
    scope.extend_from_slice(project);
    scope
}

/// Who may read the rollup: the Owner without a session, or the designated,
/// unretired Chief of Staff in a live session of its own home.
fn may_read(c: &Connection, scope: &ReadScope, home: &[u8], chief: &[u8]) -> StoreResult<()> {
    let admission = &scope.admission;
    match (&admission.actor, &admission.session) {
        (Actor::Human(_), None) if matches!(scope.visibility, Visibility::Owner) => Ok(()),
        (Actor::Agent(agent), Some(_)) => {
            let Scope::Project(project) = &admission.scope else {
                return Err(refused("the Chief of Staff reads this from its home"));
            };
            if identity::key(c, "project", project.as_str(), &[0], false)? != home {
                return Err(refused("this agent is not the Chief of Staff"));
            }
            let own = identity::key(c, "agent", agent.as_str(), &project_scope(home), false)?;
            if own != chief
                || !matches!(
                    crate::captain::agent_flags(c, home, &own)?,
                    Some((false, _))
                )
            {
                return Err(refused("this agent is not the Chief of Staff"));
            }
            Ok(())
        }
        _ => Err(refused("only the Owner and the Chief of Staff read this")),
    }
}

fn targets(c: &Connection, schema: u32, scope: &ReadScope) -> StoreResult<Read<ChiefTargets>> {
    if schema < super::SCHEMA {
        return Ok(Read::Unknown {
            what: "The Chief of Staff needs a store upgrade; run se up for this data home, then retry.".into(),
        });
    }
    let Some((home, Some(chief))) = super::home(c)? else {
        if matches!(scope.admission.actor, Actor::Human(_)) {
            return Ok(Read::Absent {
                checked: "no Chief of Staff in this data home; run se chief init".into(),
            });
        }
        return Err(refused("this data home has no Chief of Staff"));
    };
    may_read(c, scope, &home, &chief)?;
    let name: String = c
        .query_row(
            "SELECT display_name FROM principals WHERE project_id=? AND principal_id=?",
            rusqlite::params![home, chief],
            |r| r.get(0),
        )
        .map_err(sql)?;
    let chief = super::chief_ref(c, &home, &chief)?;
    let mut query = c
        .prepare("SELECT a.project_id FROM coordination_attachments a JOIN projects p ON p.project_id=a.project_id WHERE a.home_id=? AND a.state='attached' AND p.state='active' ORDER BY a.project_id LIMIT ?")
        .map_err(sql)?;
    let rows = query
        .query_map(rusqlite::params![home, TARGET_LIMIT as i64 + 1], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .map_err(sql)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql)?;
    if rows.len() > TARGET_LIMIT {
        return Ok(Read::Unknown {
            what: format!("more than {TARGET_LIMIT} attached projects; the rollup is incomplete"),
        });
    }
    let attached = rows
        .iter()
        .map(|project| identity::project_from_key(c, project))
        .collect::<StoreResult<Vec<_>>>()?;
    Ok(Read::Present {
        value: ChiefTargets {
            chief,
            name,
            attached,
        },
    })
}

/// The Chief of Staff's own snapshot project, re-checked as attached now.
fn rollup_project(c: &Connection, scope: &ReadScope) -> StoreResult<(ChiefRef, Vec<u8>)> {
    let Visibility::Chief(chief) = &scope.visibility else {
        return Err(refused(
            "the rollup reads through a Chief of Staff snapshot",
        ));
    };
    let project = identity::project(&scope.admission.scope)?;
    let project = identity::key(c, "project", project.as_str(), &[0], false)?;
    super::require_attached(c, chief, &project)?;
    Ok(((**chief).clone(), project))
}

/// The key the Chief of Staff's mail is addressed to: its home agent key.
fn chief_recipient(c: &Connection, chief: &ChiefRef) -> StoreResult<Vec<u8>> {
    let home = identity::key(c, "project", chief.home.as_str(), &[0], false)?;
    identity::key(
        c,
        "agent",
        chief.agent.as_str(),
        &project_scope(&home),
        false,
    )
}

/// Captain and assignment facts for `project`; `unread` is the caller's
/// count of unread mail to the Chief of Staff.
fn rollup(c: &Connection, project: &[u8], unread: u64) -> StoreResult<ProjectRollup> {
    let scope = project_scope(project);
    let captain = match crate::captain::active(c, project, &scope)? {
        Some(Actor::Agent(agent)) => Some(captain(c, project, &scope, agent)?),
        _ => None,
    };
    let (mut open, mut working, mut blocked) = (0, 0, 0);
    let mut counts = c
        .prepare("SELECT state, COUNT(*) FROM assignments WHERE project_id=? AND state IN ('open','working','blocked') GROUP BY state")
        .map_err(sql)?;
    for row in counts
        .query_map([project], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(sql)?
    {
        let (state, count) = row.map_err(sql)?;
        let count = u64::try_from(count).map_err(invalid)?;
        match state.as_str() {
            "open" => open = count,
            "working" => working = count,
            _ => blocked = count,
        }
    }
    let mut summaries = c
        .prepare("SELECT a.assignment_id, a.state, a.assignee_id, p.display_name FROM assignments a JOIN principals p ON p.project_id=a.project_id AND p.principal_id=a.assignee_id WHERE a.project_id=? AND a.state IN ('open','working','blocked') ORDER BY CASE a.state WHEN 'blocked' THEN 0 WHEN 'working' THEN 1 ELSE 2 END, a.opened_seq LIMIT ?")
        .map_err(sql)?;
    let rows = summaries
        .query_map(rusqlite::params![project, SUMMARY_LIMIT as i64], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .map_err(sql)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql)?;
    let assignments = rows
        .into_iter()
        .map(|(id, state, assignee, assignee_name)| {
            let wire = identity::wire(c, "agent", &assignee, &scope)?;
            Ok(RollupAssignment {
                id: identity::wire(c, "event", &id, &scope)?
                    .try_into()
                    .map_err(invalid)?,
                state: match state.as_str() {
                    "open" => AssignmentState::Open,
                    "working" => AssignmentState::Working,
                    _ => AssignmentState::Blocked,
                },
                assignee: identity::decode_agent(c, wire, &scope)?,
                assignee_name,
            })
        })
        .collect::<StoreResult<Vec<_>>>()?;
    Ok(ProjectRollup {
        captain,
        open,
        working,
        blocked,
        assignments,
        unread_for_chief: unread,
    })
}

fn captain(
    c: &Connection,
    project: &[u8],
    scope: &[u8],
    agent: se_types::AgentId,
) -> StoreResult<RollupCaptain> {
    let principal = identity::key(c, "agent", agent.as_str(), scope, false)?;
    let name: String = c
        .query_row(
            "SELECT display_name FROM principals WHERE project_id=? AND principal_id=?",
            rusqlite::params![project, principal],
            |r| r.get(0),
        )
        .map_err(sql)?;
    let session: Option<Vec<u8>> = c
        .query_row(
            "SELECT session_id FROM sessions WHERE project_id=? AND agent_id=? AND state='active'",
            rusqlite::params![project, principal],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?;
    let session = session
        .map(|bytes| {
            identity::wire(c, "session", &bytes, scope)?
                .try_into()
                .map_err(invalid)
        })
        .transpose()?;
    Ok(RollupCaptain {
        agent,
        name,
        session,
    })
}
