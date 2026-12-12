//! Owner-scoped project summaries. Counts come from each project's own finite
//! snapshot; native observations run only after that snapshot closes.
use super::*;
pub(super) fn page<R: ReadStore>(
    reader: &R,
    admission: &Admission,
    home: &std::path::Path,
) -> Result<se_types::Page<ProjectSummary>> {
    let deadline = super::super::session_observation::deadline()?;
    let page = registered_projects_page(reader, admission)?;
    let mut fields =
        page.window().fields().cloned().ok_or_else(|| {
            scope::unreadable("registered projects", "window accounting is absent")
        })?;
    let next = page.next().cloned();
    let mut rows = Vec::new();
    for record in page.into_items() {
        rows.push(project_summary_row(
            reader, admission, deadline, home, record,
        )?);
    }
    fields.returned = rows.len() as u64;
    fields.bytes = serde_json::to_vec(&rows)
        .map_err(|e| scope::unreadable("project summaries", &e.to_string()))?
        .len() as u64;
    if fields.bytes > u64::from(fields.max_bytes.get()) {
        return Err(scope::unreadable(
            "project summaries",
            "expanded rows exceed the response byte budget",
        ));
    }
    se_types::Page::new(rows, se_types::Window::new(fields)?, next)
}
fn registered_projects_page<R: ReadStore>(
    reader: &R,
    admission: &Admission,
) -> Result<se_types::Page<se_store::ProjectionRecord>> {
    let mut snap = super::super::select::open_snapshot(reader, admission)?;
    let result = snap
        .projects(super::super::select::budget(None)?)
        .map_err(|e| store_error(&e));
    super::super::execute::finish_read(result, snap.close().map_err(|e| store_error(&e)))
}
fn project_summary_row<R: ReadStore>(
    reader: &R,
    admission: &Admission,
    deadline: std::time::Instant,
    home: &std::path::Path,
    record: se_store::ProjectionRecord,
) -> Result<ProjectSummary> {
    let Some((id, name, roots)) = super::super::select::active_project(&record.current.body) else {
        return Err(scope::unreadable(
            "registered project",
            "active metadata has an unexpected event kind",
        ));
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
    let mut project_admission = admission.clone();
    project_admission.scope = Scope::Project(id.clone());
    let mut agents_running = None;
    let mut owner_unread = None;
    match reader.snapshot(read_scope(&project_admission)) {
        Err(error) => errors.push(store_error(&error).body),
        Ok(mut snap) => {
            let observed = super::super::select::budget(None)
                .and_then(|budget| prepare_running(&mut snap, &project_admission, budget));
            match snap.message_count(MessageQuery {
                sender: None,
                recipient: Some(admission.actor.clone()),
                kind: None,
                unread_only: true,
                full_body: false,
                direction: MailDirection::OldestFirst,
            }) {
                Ok(count) => owner_unread = Some(count),
                Err(error) => errors.push(store_error(&error).body),
            }
            match snap.close() {
                Err(error) => {
                    if let Err(read_error) = observed {
                        errors.push(read_error.body);
                    }
                    errors.push(store_error(&error).body);
                    owner_unread = None;
                }
                Ok(()) => match observed.and_then(|rows| count_running(rows, deadline, home)) {
                    Ok(count) => agents_running = Some(count),
                    Err(error) => errors.push(error.body),
                },
            }
        }
    }
    Ok(ProjectSummary {
        id: id.clone(),
        name: name.to_owned(),
        root,
        agents_running,
        owner_unread,
        errors,
    })
}

/// Copy the same saved-agent rows and native plans as project status. A finite
/// partial page cannot supply an exact project-wide count.
fn prepare_running<S: Snapshot>(
    snap: &mut S,
    admission: &Admission,
    budget: se_store::ReadBudget,
) -> Result<Vec<(AgentRow, se_host::AgentObservationPlan)>> {
    let page = agent_status::page(
        budget,
        &mut se_core::commit::Cx {
            read: snap,
            admission,
        },
    )?;
    if !page.window().complete() {
        return Err(scope::unreadable(
            "project running-agent count",
            "The saved-agent page is incomplete; inspect this project's paginated agent list before trusting a total.",
        ));
    }
    let project = scope::project(admission)?;
    page.into_items()
        .into_iter()
        .map(|row| {
            let plan = se_host::prepare_agent_observation(&project, &row, snap)?;
            Ok((row, plan))
        })
        .collect()
}
fn count_running(
    rows: Vec<(AgentRow, se_host::AgentObservationPlan)>,
    deadline: std::time::Instant,
    home: &std::path::Path,
) -> Result<u64> {
    let mut running = 0;
    for (mut row, plan) in rows {
        se_host::observe_agent(
            plan.with_command_home(home, se_host::state_files::machine_identity_in),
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

/// Read the Chief of Staff's summary from its rootless coordination home when
/// initialized. Never treats the coordination home as a repository project.
pub(super) fn chief_summary<R: ReadStore>(
    reader: &R,
    admission: &Admission,
    home: &std::path::Path,
) -> Result<Option<ChiefStatusSummary>> {
    if !matches!(
        (&admission.actor, &admission.session),
        (Actor::Human(_), None)
    ) {
        return Ok(None);
    }
    let mut registry_admission = admission.clone();
    registry_admission.scope = Scope::Registry;
    let mut snap = super::super::select::open_snapshot(reader, &registry_admission)?;
    let read = snap.coordination().map_err(|e| store_error(&e));
    let coordination =
        super::super::execute::finish_read(read, snap.close().map_err(|e| store_error(&e)))?;
    let coordination = match coordination {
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
    Ok(Some(observe_chief_home(
        reader,
        admission,
        home,
        coord_home.project,
        chief,
        attached_projects,
    )?))
}

fn observe_chief_home<R: ReadStore>(
    reader: &R,
    admission: &Admission,
    home: &std::path::Path,
    home_id: se_types::ProjectId,
    chief: se_store::ChiefAgent,
    attached_projects: u64,
) -> Result<ChiefStatusSummary> {
    let deadline = super::super::session_observation::deadline()?;
    let mut coord_admission = admission.clone();
    coord_admission.scope = Scope::Project(home_id.clone());
    let mut summary = ChiefStatusSummary {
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
    let mut snap = match reader.snapshot(read_scope(&coord_admission)) {
        Ok(snap) => snap,
        Err(error) => {
            summary.errors.push(store_error(&error).body);
            return Ok(summary);
        }
    };
    let observed = super::super::select::budget(None)
        .and_then(|budget| prepare_running(&mut snap, &coord_admission, budget));
    match snap.message_count(MessageQuery {
        sender: None,
        recipient: Some(admission.actor.clone()),
        kind: None,
        unread_only: true,
        full_body: false,
        direction: MailDirection::OldestFirst,
    }) {
        Ok(count) => summary.owner_unread = Some(count),
        Err(error) => summary.errors.push(store_error(&error).body),
    }
    if let Err(error) = snap.close() {
        if let Err(read_error) = observed {
            summary.errors.push(read_error.body);
        }
        summary.errors.push(store_error(&error).body);
        summary.owner_unread = None;
        return Ok(summary);
    }
    match observed {
        Err(error) => summary.errors.push(error.body),
        Ok(rows) => apply_chief_observation(rows, &chief.agent, home, deadline, &mut summary),
    }
    Ok(summary)
}

fn apply_chief_observation(
    rows: Vec<(AgentRow, se_host::AgentObservationPlan)>,
    chief_id: &se_types::AgentId,
    home: &std::path::Path,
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
    match se_host::observe_agent(
        plan.with_command_home(home, se_host::state_files::machine_identity_in),
        deadline,
    )
    .and_then(|obs| obs.apply(&mut row))
    {
        Ok(()) => {
            summary.state = row.session.state;
            summary.session_id = row.session.session_id;
        }
        Err(error) => summary.errors.push(error.body),
    }
}

#[cfg(test)]
#[path = "projects/tests.rs"]
mod tests;
