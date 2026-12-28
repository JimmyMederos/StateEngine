//! Owner-scoped project summaries, for the CLI and the running host alike.
//! Counts come from each project's own finite snapshot; native observations
//! run only after that snapshot closes.
use crate::{AgentObservationPlan, observe_agent, prepare_agent_observation};
use se_core::{
    admission::read_scope,
    ops::{
        AgentRow, ChiefStatusSummary, ProjectStatus, ProjectSummary, StatusOutput, agent_status,
        inputs::MAX_STATUS_PROJECTS as MAX_PROJECTS,
    },
    project_row::{self, ProjectRow},
    scope,
    store_error::store_error,
};
use se_store::{
    Actor, Admission, MailDirection, MessageQuery, ReadBudget, ReadScope, Scope, Snapshot,
    StoreResult, read_budget,
};
use se_types::{Cursor, Read, Result};
use std::{path::Path, time::Duration};

const MAX_BYTES: u32 = 1024 * 1024;

/// One Owner read across projects. Each project is read in its own snapshot
/// from `open`: the CLI's own connection, or one the host lends.
pub struct Summaries<'a, F> {
    pub open: F,
    pub admission: &'a Admission,
    pub home: &'a Path,
    /// When native observation must stop.
    pub deadline: std::time::Instant,
}

fn budget(after: Option<Cursor>, limit: u32) -> ReadBudget {
    read_budget(after, limit, MAX_BYTES, Duration::from_secs(1))
}

/// The snapshot's result, or its close failure when the read itself succeeded.
fn finish<T, S: Snapshot>(result: Result<T>, snap: S) -> Result<T> {
    match (result, snap.close().map_err(|e| store_error(&e))) {
        (Ok(value), Ok(())) => Ok(value),
        (Ok(_), Err(close)) => Err(close),
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(close)) => Err(error.with_cause(close)),
    }
}

fn owner_unread(admission: &Admission) -> MessageQuery {
    MessageQuery {
        sender: None,
        recipient: Some(admission.actor.clone()),
        kind: None,
        unread_only: true,
        full_body: false,
        direction: MailDirection::OldestFirst,
    }
}

impl<S: Snapshot, F: Fn(ReadScope) -> StoreResult<S>> Summaries<'_, F> {
    /// Answer an all-project status `request` on `output`.
    pub fn complete(&self, request: ProjectStatus, output: &mut StatusOutput) -> Result<()> {
        output.scope = "all".into();
        output.atlas = se_core::ops::status::atlas_view(Ok(Read::Absent {
            checked: "Select one project with --project to observe its Atlas index.".into(),
        }));
        output.projects = Some(self.page(request.cursor, request.limit)?);
        Ok(())
    }

    /// One page of registered projects. `after` is a previous page's `next`:
    /// a cursor of another read or home is refused, never read as the start.
    pub fn page(
        &self,
        after: Option<Cursor>,
        limit: Option<u32>,
    ) -> Result<se_types::Page<ProjectSummary>> {
        let limit = limit.unwrap_or(MAX_PROJECTS).clamp(1, MAX_PROJECTS);
        let mut snap = self.snapshot(Scope::Registry)?;
        let page = snap
            .projects(budget(after, limit))
            .map_err(|e| store_error(&e));
        let page = finish(page, snap)?;
        let mut fields = page.window().fields().cloned().ok_or_else(|| {
            scope::unreadable("registered projects", "window accounting is absent")
        })?;
        let next = page.next().cloned();
        let mut rows = Vec::new();
        for record in page.into_items() {
            rows.push(self.project(record)?);
        }
        fields.returned = rows.len() as u64;
        fields.bytes = serde_json::to_vec(&rows)
            .map_err(|e| scope::unreadable("project summaries", &e.to_string()))?
            .len() as u64;
        if fields.bytes > u64::from(fields.max_bytes.get()) {
            return Err(scope::unreadable(
                "project summaries",
                "expanded rows exceed the response byte budget; ask for a smaller limit",
            ));
        }
        se_types::Page::new(rows, se_types::Window::new(fields)?, next)
    }

    fn snapshot(&self, scope: Scope) -> Result<S> {
        (self.open)(read_scope(&self.within(scope))).map_err(|e| store_error(&e))
    }

    /// The Owner's admission, bound to one project or to the whole home.
    fn within(&self, scope: Scope) -> Admission {
        Admission {
            scope,
            ..self.admission.clone()
        }
    }

    fn project(&self, record: se_store::ProjectionRecord) -> Result<ProjectSummary> {
        let (id, name, roots) = match project_row::read(&record) {
            Ok(ProjectRow::Repository {
                project,
                name,
                roots,
                ..
            }) => (project, name, roots),
            Ok(ProjectRow::CoordinationHome { .. } | ProjectRow::Removed { .. }) | Err(_) => {
                return Err(scope::unreadable(
                    "registered project",
                    "active metadata has an unexpected event kind",
                ));
            }
        };
        let mut errors = Vec::new();
        let root = match roots
            .first()
            .ok_or_else(|| scope::unreadable("registered project", "repository root is absent"))
            .and_then(|root| root.path.to_local())
        {
            Ok(path) => Some(path.display().to_string()),
            Err(error) => {
                errors.push(error.body);
                None
            }
        };
        let admission = self.within(Scope::Project(id.clone()));
        let (rows, unread) = self.counts(&admission, &mut errors);
        let agents_total = rows.as_ref().map(count_lasting);
        let agents_running = rows.and_then(|rows| {
            count_running(rows, self.deadline, self.home)
                .map_err(|error| errors.push(error.body))
                .ok()
        });
        Ok(ProjectSummary {
            id,
            name,
            root,
            agents_running,
            agents_total,
            owner_unread: unread,
            errors,
        })
    }

    /// One project's saved agents with their observation plans, and the
    /// Owner's unread mail in it, from one snapshot. What could not be read is
    /// named in `errors`, never counted as zero.
    fn counts(
        &self,
        admission: &Admission,
        errors: &mut Vec<se_types::ErrorBody>,
    ) -> (Option<Observed>, Option<u64>) {
        let mut snap = match (self.open)(read_scope(admission)) {
            Ok(snap) => snap,
            Err(error) => {
                errors.push(store_error(&error).body);
                return (None, None);
            }
        };
        let rows = prepare_running(&mut snap, admission, budget(None, MAX_PROJECTS));
        let unread = snap.message_count(owner_unread(self.admission));
        let closed = snap.close();
        let rows = rows.map_err(|error| errors.push(error.body)).ok();
        let unread = unread
            .map_err(|error| errors.push(store_error(&error).body))
            .ok();
        if let Err(error) = closed {
            errors.push(store_error(&error).body);
            return (None, None);
        }
        (rows, unread)
    }

    /// Read the Chief of Staff's summary from its rootless coordination home when
    /// initialized. Never treats the coordination home as a repository project.
    pub fn chief(&self) -> Result<Option<ChiefStatusSummary>> {
        if !matches!(
            (&self.admission.actor, &self.admission.session),
            (Actor::Human(_), None)
        ) {
            return Ok(None);
        }
        let mut snap = self.snapshot(Scope::Registry)?;
        let read = snap.coordination().map_err(|e| store_error(&e));
        let coordination = match finish(read, snap)? {
            Read::Present { value } => value,
            Read::Absent { .. } | Read::Unknown { .. } => return Ok(None),
            Read::Unreadable { source, reason, .. } => {
                return Err(scope::unreadable(&source, &reason));
            }
        };
        let Some(coord_home) = coordination.home else {
            return Ok(None);
        };
        let Some(chief) = coord_home.chief else {
            return Ok(None);
        };
        let attached_projects = coordination
            .attachments
            .iter()
            .filter(|attachment| attachment.state == se_store::AttachmentState::Attached)
            .count() as u64;
        Ok(Some(self.observe_chief(
            coord_home.project,
            chief,
            attached_projects,
        )))
    }

    fn observe_chief(
        &self,
        home_id: se_types::ProjectId,
        chief: se_store::ChiefAgent,
        attached_projects: u64,
    ) -> ChiefStatusSummary {
        let admission = self.within(Scope::Project(home_id.clone()));
        let mut summary = ChiefStatusSummary {
            recovery: None,
            home_id,
            agent_id: chief.agent.clone(),
            name: chief.name,
            provider: None,
            harness: None,
            state: "unknown".to_owned(),
            session_id: None,
            owner_unread: None,
            attached_projects,
            errors: Vec::new(),
        };
        let (rows, unread) = self.counts(&admission, &mut summary.errors);
        summary.owner_unread = unread;
        if let Some(rows) = rows {
            apply_chief_observation(rows, &chief.agent, self.home, self.deadline, &mut summary);
        }
        summary
    }
}

/// Saved agents, each with the plan that observes its native process.
type Observed = Vec<(AgentRow, AgentObservationPlan)>;

/// Copy the same saved-agent rows and native plans as project status. A finite
/// partial page cannot supply an exact project-wide count.
fn prepare_running<S: Snapshot>(
    snap: &mut S,
    admission: &Admission,
    budget: ReadBudget,
) -> Result<Observed> {
    let page = agent_status::page(
        budget,
        &mut se_core::commit::Cx {
            read: snap,
            admission,
        },
    )?;
    if !page.window().complete() {
        return Err(scope::unreadable(
            "project agent counts",
            "The saved-agent page is incomplete; inspect this project's paginated agent list before trusting a total.",
        ));
    }
    let project = scope::project(admission)?;
    page.into_items()
        .into_iter()
        .map(|row| {
            let plan = prepare_agent_observation(&project, &row, snap)?;
            Ok((row, plan))
        })
        .collect()
}
/// Lasting agents that still live here: a moved agent only left its history.
fn count_lasting(rows: &Observed) -> u64 {
    rows.iter()
        .filter(|(row, _)| !row.ephemeral && !row.retired && row.moved.is_none())
        .count() as u64
}

fn count_running(rows: Observed, deadline: std::time::Instant, home: &Path) -> Result<u64> {
    let mut running = 0;
    for (mut row, plan) in rows {
        // A moved agent's last process is history, so its liveness is never probed.
        if row.moved.is_some() {
            continue;
        }
        observe_agent(
            plan.with_command_home(home, crate::state_files::machine_identity_in),
            deadline,
        )?
        .apply(&mut row)?;
        match &row.session.liveness {
            Read::Unknown { what } => {
                return Err(scope::unreadable(
                    &format!("running-agent count for agent {}", row.id),
                    what,
                ));
            }
            Read::Unreadable { source, reason, .. } => {
                return Err(scope::unreadable(
                    &format!("running-agent count for agent {}", row.id),
                    &format!("{source}: {reason}"),
                ));
            }
            _ => (),
        }
        if row.session.state == "unknown" {
            return Err(scope::unreadable(
                &format!("running-agent count for agent {}", row.id),
                "The same native observation used by project status could not determine this session's state.",
            ));
        }
        running += u64::from(row.session.state == "running");
    }
    Ok(running)
}

fn apply_chief_observation(
    rows: Observed,
    chief_id: &se_types::AgentId,
    home: &Path,
    deadline: std::time::Instant,
    summary: &mut ChiefStatusSummary,
) {
    let Some((mut row, plan)) = rows.into_iter().find(|(row, _)| &row.id == chief_id) else {
        summary.errors.push(
            scope::unreadable(
                "Chief of Staff",
                "designated Chief of Staff agent row is absent from coordination home",
            )
            .body,
        );
        return;
    };
    summary.provider = Some(row.provider);
    summary.harness = row.harness.clone();
    match observe_agent(
        plan.with_command_home(home, crate::state_files::machine_identity_in),
        deadline,
    )
    .and_then(|obs| obs.apply(&mut row))
    {
        Ok(()) => {
            summary.recovery = row.session.recovery;
            summary.state = row.session.state;
            summary.session_id = row.session.session_id;
        }
        Err(error) => summary.errors.push(error.body),
    }
}

#[cfg(all(test, feature = "listener"))]
mod tests;
