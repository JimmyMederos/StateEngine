//! Optional code context borrows the same admitted snapshot as core continuity.
//! Consumers without an acknowledgement discard the offer and may see it again.
use crate::atlas_runtime::{
    read_port::{AtlasOwnerPort, AtlasReadPort},
    read_slot::Bounded,
    record_fence::RecordFeedTicket,
};
use crate::delegate_worktree::{agent, own_root};
use crate::service::wire::records::exceeded;
use se_atlas::contained::contained;
use se_store::{Actor, Admission, Scope, SqliteSnapshot};
use se_types::{Read, Result, SeError, code::*};
use std::time::{Duration, Instant};

pub(crate) fn source(
    owner: &AtlasOwnerPort,
    ticket: Option<RecordFeedTicket>,
    read: &mut SqliteSnapshot,
    admission: &Admission,
    root: Viewed,
) -> Result<ResumeCode> {
    let answer = || read_source(owner, ticket, read, admission, root);
    contained("the code context of a session", answer, |_| ())
}

fn read_source(
    owner: &AtlasOwnerPort,
    ticket: Option<RecordFeedTicket>,
    read: &mut SqliteSnapshot,
    admission: &Admission,
    root: Viewed,
) -> Result<ResumeCode> {
    let started = Instant::now();
    let (Scope::Project(project), Actor::Agent(viewer)) = (&admission.scope, &admission.actor)
    else {
        return Err(SeError::invalid(
            "Atlas continuity viewer",
            "the verified project agent and active session",
        ));
    };
    let root = root.map_err(SeError::from)?;
    crate::atlas_queries::request_project(owner, read, project, root.as_ref())?;
    let index = owner.summary(project, root.as_ref())?;
    if &index.project != project {
        return Err(SeError::invalid(
            "Atlas continuity project",
            "the admitted registered project",
        ));
    }
    let state = short_circuit_state(&index.state);
    if let Some(state) = state {
        return Ok(ResumeCode {
            index,
            state,
            items: Vec::new(),
            omitted: None,
            unattributed_omitted: None,
            complete: false,
            omitted_since: None,
            advance: None,
            diagnostic: None,
        });
    }
    let epoch = index
        .epoch
        .as_ref()
        .ok_or_else(|| SeError::invalid("Atlas continuity epoch", "a published scoped epoch"))?;
    let head = read
        .atlas_resume_cursor(viewer, &index.root, epoch)
        .map_err(|e| se_core::store_error::store_error(&e))?;
    let (saved_cursor, cursor_revision) = match head {
        Read::Present { value } => (value.cursor, value.revision),
        Read::Unknown { .. } | Read::Absent { .. } => (None, 0),
        Read::Unreadable { source, reason, .. } => {
            return Err(se_core::scope::unreadable(&source, &reason));
        }
    };
    let engine = owner.engine(project, Some(&index.root))?;
    let request = ResumeRequest {
        viewer: viewer.clone(),
        saved_cursor,
        cursor_revision,
        recently_edited_symbols: Vec::new(),
    };
    let mut output =
        engine.contained("the code context of a session", || engine.resume(&request))?;
    if output.index.epoch.as_ref() != Some(epoch) {
        return Err(SeError::invalid(
            "Atlas continuity epoch",
            "one unchanged store epoch",
        ));
    }
    let scope = crate::atlas_runtime::record_fence::RecordFeedScope {
        project: project.clone(),
        root: index.root.clone(),
        epoch: epoch.clone(),
    };
    if !owner.records.is_current(&scope, ticket)? {
        output.index.note(CoverageReason::RecordFeedLag);
    }
    fit(&mut output, viewer)?;
    if started.elapsed() > Duration::from_millis(20) {
        return Err(exceeded("Atlas resume wall deadline", 1, 0));
    }
    Ok(output)
}
/// Drop items until the rendered context fits; past that, no offer at all.
/// An offer that loses items carries a retrieval cursor for what it left
/// out, so acknowledging it never skips them.
fn fit(output: &mut ResumeCode, viewer: &se_types::AgentId) -> Result<()> {
    loop {
        if se_atlas::render::resume(output).is_ok() {
            return Ok(());
        }
        if output.items.pop().is_none() {
            output.state = ResumeCodeState::BudgetExceeded;
            output.omitted_since = None;
            output.advance = None;
            let refused = exceeded("Atlas resume context including retrieval", 601, 600);
            output.diagnostic = Some(refused.body);
            return Ok(());
        }
        output.omitted = output.omitted.map(|n| n + 1);
        output.complete = false;
        if output.omitted_since.is_none() {
            output.omitted_since = crate::service::resume_retrieval(output, viewer)?;
        }
    }
}
fn short_circuit_state(state: &IndexState) -> Option<ResumeCodeState> {
    match state {
        IndexState::Disabled | IndexState::NotBuilt => Some(ResumeCodeState::Disabled),
        IndexState::Dormant | IndexState::Absent => Some(ResumeCodeState::NeverIndexed),
        IndexState::Opening
        | IndexState::ColdIndexing { .. }
        | IndexState::Draining
        | IndexState::Closed => Some(ResumeCodeState::Updating),
        IndexState::Unreadable { .. } | IndexState::Suspended { .. } => {
            Some(ResumeCodeState::Unreadable)
        }
        _ => None,
    }
}
/// The map may take this long on top of the code context. The resume stops
/// waiting there and says so; the late read is interrupted and ends alone.
const MAP_DEADLINE: Duration = Duration::from_millis(50);
/// How long the open work of an agent that comes back may take after that:
/// once per resume, and worth more than any other part of it.
const WORK_DEADLINE: Duration = Duration::from_millis(400);
/// The end of that time, kept for handing over what was found until then.
const WORK_MARGIN: Duration = Duration::from_millis(60);
/// Attach the map to the seat's assignment context within the read deadline.
fn orientation(
    owner: &AtlasOwnerPort,
    admission: &Admission,
    root: Viewed,
    assignments: Vec<AssignmentLink>,
    more_assignments: bool,
) -> Orientation {
    let Scope::Project(project) = &admission.scope else {
        return Orientation {
            map: None,
            map_note: Some("no bound project agent".into()),
            work: None,
            work_note: None,
            assignments: Vec::new(),
            more_assignments: false,
        };
    };
    let deadline = Instant::now() + MAP_DEADLINE;
    let bound = project.clone();
    let read = move |port: &dyn AtlasReadPort| match root {
        Ok(root) => read_map(port, &bound, root.as_ref(), deadline),
        Err(error) => (None, Some(format!("unreadable: {}", error.message()))),
    };
    let (map, map_note) = match owner.within(deadline, read) {
        Bounded::Done(found) => found,
        Bounded::Late => (None, Some("over its map time budget".into())),
        Bounded::Busy => (
            None,
            Some("skipped while an earlier map read finishes".into()),
        ),
        Bounded::Failed(reason) => (None, Some(format!("unreadable: {reason}"))),
    };
    Orientation {
        map,
        map_note,
        work: None,
        work_note: None,
        assignments,
        more_assignments,
    }
}
/// Add what `viewer` left unfinished in its checkout, or a note saying why
/// that is not known; a resume never waits longer for it, nor fails without.
fn add_work(
    into: &mut Orientation,
    owner: &AtlasOwnerPort,
    admission: &Admission,
    root: Viewed,
    viewer: Option<&se_types::AgentId>,
) {
    let Scope::Project(project) = &admission.scope else {
        return;
    };
    let (project, viewer) = (project.clone(), viewer.cloned());
    let deadline = Instant::now() + WORK_DEADLINE;
    let read = move |port: &dyn AtlasReadPort| {
        let root = root.map_err(se_types::SeError::from)?;
        let index = port.summary(&project, root.as_ref())?;
        if matches!(index.state, IndexState::Disabled | IndexState::NotBuilt) {
            return Ok(None);
        }
        if !crate::atlas_queries::readable(&index) {
            let progress = "it is not ready; se status shows its progress";
            return Err(se_core::scope::unreadable("code index", progress));
        }
        let engine = port.engine(&project, Some(&index.root))?;
        let until = deadline - WORK_MARGIN;
        let read = || crate::atlas_queries::open_work(&engine, viewer.as_ref(), until);
        match engine.contained("the open work of a session", read) {
            // Without Git there is no such thing as uncommitted.
            Err(_) if !se_repository::has_git(&engine.spec().source) => Ok(None),
            found => found.map(Some),
        }
    };
    let why = match owner.queued(deadline, read) {
        // Nothing to say where Atlas is off, as the map's note does.
        Bounded::Done(Ok(found)) => {
            into.work = found;
            return;
        }
        Bounded::Done(Err(error)) => error.body.message(),
        Bounded::Late => "not in time; ask: impact --diff".into(),
        Bounded::Busy => "others were read first; ask: impact --diff".into(),
        Bounded::Failed(reason) => reason,
    };
    into.work_note = Some(format!("not read: {why}"));
}
/// The project's map, or a note saying why there is none.
fn read_map(
    port: &dyn AtlasReadPort,
    project: &se_types::ProjectId,
    root: Option<&RootId>,
    deadline: Instant,
) -> (Option<RepoMap>, Option<String>) {
    match port.summary(project, root) {
        Ok(summary) if crate::atlas_queries::readable(&summary) => {
            match port
                .engine(project, Some(&summary.root))
                .and_then(|engine| engine.contained("map", || engine.repo_map(deadline)))
            {
                Ok(Some(map)) => (Some(map), None),
                Ok(None) => (None, Some("over its map time budget".into())),
                Err(error) => (None, Some(format!("unreadable: {}", error.body.message()))),
            }
        }
        Ok(summary) => (
            None,
            Some(match summary.state {
                IndexState::Disabled | IndexState::NotBuilt => "Atlas is disabled".into(),
                _ => "the Atlas index is not ready; se status shows its progress".into(),
            }),
        ),
        Err(error) => (None, Some(format!("unreadable: {}", error.body.message()))),
    }
}
/// The root an agent's code context is about, or why its own cannot be read.
/// The code context and the map, read apart, both use it.
type Viewed = std::result::Result<Option<RootId>, se_types::ErrorBody>;
fn viewed(owner: &AtlasOwnerPort, read: &mut SqliteSnapshot, admission: &Admission) -> Viewed {
    let Scope::Project(project) = &admission.scope else {
        return Ok(None);
    };
    own_root(owner, read, project, agent(admission)).map_err(|error| error.body)
}
fn held_assignments(
    read: &mut SqliteSnapshot,
    admission: &Admission,
    viewer: &se_types::AgentId,
) -> (Vec<AssignmentLink>, bool) {
    se_core::ops::assignment::held(viewer, &mut se_core::commit::Cx { read, admission })
        .unwrap_or_else(|_| (Vec::new(), true))
}

fn failed(error: &SeError) -> ResumeCodeState {
    if matches!(
        error.body.detail(),
        se_types::Detail::AtlasResourceBudget(_)
    ) {
        ResumeCodeState::BudgetExceeded
    } else {
        ResumeCodeState::Unreadable
    }
}
pub fn attach(
    owner: &AtlasOwnerPort,
    ticket: Option<RecordFeedTicket>,
    read: &mut SqliteSnapshot,
    admission: &Admission,
    output: &mut se_core::ops::AnyOutput,
    context_bytes: Option<u32>,
) -> Result<()> {
    if let (Actor::Human(_), se_core::ops::AnyOutput::Resume(value)) =
        (&admission.actor, &mut *output)
    {
        return attach_preview(owner, read, admission, &mut value.value);
    }
    let (Actor::Agent(viewer), Some(_)) = (&admission.actor, &admission.session) else {
        return Ok(());
    };
    if !matches!(
        output,
        se_core::ops::AnyOutput::Resume(_) | se_core::ops::AnyOutput::SessionContext(_)
    ) {
        return Ok(());
    }
    let root = viewed(owner, read, admission);
    let source = source(owner, ticket, read, admission, root.clone());
    match output {
        se_core::ops::AnyOutput::Resume(value) => {
            match source {
                Ok(source) => {
                    drop(se_core::atlas_resume::attach_resume(
                        &mut value.value,
                        source,
                        600,
                    )?);
                }
                Err(error) => se_core::atlas_resume::attach_resume_status(
                    &mut value.value,
                    failed(&error),
                    600,
                )?,
            }
            let mut found = orientation(owner, admission, root.clone(), Vec::new(), false);
            add_work(&mut found, owner, admission, root, Some(viewer));
            se_core::orientation::attach_resume(&mut value.value, found)?;
        }
        se_core::ops::AnyOutput::SessionContext(value) => {
            let bytes = context_bytes.ok_or_else(|| {
                SeError::invalid(
                    "Atlas context budget",
                    "the caller's original context allocation",
                )
            })?;
            match source {
                Ok(source) => {
                    drop(se_core::atlas_resume::attach_context(
                        &mut value.value,
                        source,
                        bytes,
                        600,
                    )?);
                }
                Err(error) => se_core::atlas_resume::attach_context_status(
                    &mut value.value,
                    failed(&error),
                    bytes,
                    600,
                )?,
            }
            let (assignments, more) = held_assignments(read, admission, viewer);
            let mut found = orientation(owner, admission, root.clone(), assignments, more);
            add_work(&mut found, owner, admission, root, Some(viewer));
            se_core::orientation::attach_context(&mut value.value, found, bytes)?;
        }
        _ => (),
    }
    Ok(())
}

/// The Owner's look at a saved agent: the same map and open work, without the
/// code changes, whose cursor belongs to the agent.
fn attach_preview(
    owner: &AtlasOwnerPort,
    read: &mut SqliteSnapshot,
    admission: &Admission,
    output: &mut se_core::ops::continuity::ResumeOutput,
) -> Result<()> {
    let who = output.principal.clone();
    let (project, agent) = (&who.project.id, &who.agent.id);
    let admission = &Admission {
        scope: Scope::Project(project.clone()),
        ..admission.clone()
    };
    let root = own_root(owner, read, project, Some(agent)).map_err(|error| error.body);
    let mut found = orientation(owner, admission, root.clone(), Vec::new(), false);
    // The Owner reads this, so nobody's edits are "you".
    add_work(&mut found, owner, admission, root, None);
    se_core::orientation::attach_resume(output, found)
}

pub fn attach_model(
    owner: &AtlasOwnerPort,
    ticket: Option<RecordFeedTicket>,
    read: &mut SqliteSnapshot,
    admission: &Admission,
    text: &mut String,
    maximum: u32,
) -> Result<()> {
    let (Scope::Project(project), Actor::Agent(viewer)) = (&admission.scope, &admission.actor)
    else {
        return Err(SeError::invalid(
            "native code context",
            "one bound project and agent",
        ));
    };
    let root = viewed(owner, read, admission);
    let source =
        source(owner, ticket, read, admission, root.clone()).map_err(|error| failed(&error));
    // The current linked consumer has no acknowledgement for this section.
    // Preserve its cursor instead of equating returning a future with delivery.
    drop(se_core::atlas_resume::attach_model_input(
        text, source, project, viewer, maximum, 600,
    )?);
    let (assignments, more) = held_assignments(read, admission, viewer);
    se_core::orientation::attach_model_input(
        text,
        orientation(owner, admission, root, assignments, more),
        maximum,
    )
}
