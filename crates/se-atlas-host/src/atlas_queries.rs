//! Admitted Atlas reads on the owner's v5 engine. Queries register the
//! project's worktrees and signal interest; they never start a build
//! themselves, and records reach an answer only through core's check.
#[cfg(feature = "listener")]
use crate::{
    atlas_records::AtlasRecordReader,
    delegate_worktree::{agent, own_root},
};
#[cfg(feature = "listener")]
use se_atlas::contained::contained;
use se_atlas::errors::AtlasResult;
#[cfg(feature = "listener")]
use se_store::Scope;
use se_store::{Actor, Admission, Snapshot};
#[cfg(feature = "listener")]
use se_types::{NativePath, ProjectId, Read};
use se_types::{SeError, code::*};

#[cfg(feature = "listener")]
mod ask;
#[cfg(feature = "listener")]
mod asked;
#[cfg(feature = "listener")]
mod beside;
#[cfg(feature = "listener")]
mod blocks;
#[cfg(feature = "listener")]
mod coverage;
#[cfg(feature = "listener")]
mod diff;
#[cfg(feature = "listener")]
mod inspect;
#[cfg(feature = "listener")]
mod members;
#[cfg(feature = "listener")]
mod names;
#[cfg(feature = "listener")]
mod target;
#[cfg(feature = "listener")]
mod touched;

#[cfg(feature = "listener")]
pub use ask::{settle, starting};
/// One presentation path for CLI and MCP. JSON remains the typed wire family.
pub use se_atlas::render::Surface;
pub use se_mcp::compact;

/// The admitted local viewer; remote queries enter via `remote_owner_read`
/// with project records and edit authorship excluded.
pub(crate) fn principal(admission: &Admission) -> AtlasResult<AtlasPrincipal> {
    match &admission.actor {
        Actor::Agent(agent) => Ok(AtlasPrincipal::Agent(agent.clone())),
        Actor::Human(human) => Ok(AtlasPrincipal::Human(human.clone())),
        Actor::Guest => Ok(AtlasPrincipal::Guest),
        Actor::Remote(_) => Err(SeError::invalid(
            "Atlas query principal",
            "an admitted local Owner or agent; remote Atlas reads must use the read-only remote path",
        )),
        Actor::Chief(_) => Err(SeError::invalid(
            "Atlas query principal",
            "an admitted local Owner or agent; the Chief of Staff reads project status, not Atlas",
        )),
    }
}

/// Core's record check for one admitted viewer, lent to the engine.
#[cfg(feature = "listener")]
pub(crate) struct CheckedRecords<'a, R: Snapshot> {
    reader: AtlasRecordReader<'a, R>,
    project: ProjectId,
    viewer: AtlasPrincipal,
}

#[cfg(feature = "listener")]
impl<'a, R: Snapshot> CheckedRecords<'a, R> {
    pub(crate) fn new(
        read: &'a mut R,
        admission: &'a Admission,
        project: ProjectId,
    ) -> AtlasResult<Self> {
        Ok(Self {
            viewer: principal(admission)?,
            reader: AtlasRecordReader::new(read, admission),
            project,
        })
    }
}

#[cfg(feature = "listener")]
impl<R: Snapshot> crate::service::RecordCheck for CheckedRecords<'_, R> {
    fn hit(
        &self,
        pointer: &RecordPointer,
        query: Option<&QueryText>,
    ) -> se_types::Result<Read<RecordHit>> {
        self.reader
            .read(&self.project, &self.viewer, pointer, query)
    }
}

/// States whose store an engine can read, even while it is still building.
pub(crate) fn readable(summary: &IndexSummary) -> bool {
    summary.epoch.is_some()
        && matches!(
            summary.state,
            IndexState::Current
                | IndexState::Updating { .. }
                | IndexState::VerificationNeeded { .. }
                | IndexState::ColdIndexing { .. }
                | IndexState::Partial { .. }
        )
}

/// Execute inside the existing admitted core read phase. No read lease or
/// borrowed handle survives the call, and a panic in it is only its error.
#[cfg(feature = "listener")]
pub fn owner_read<R: Snapshot>(
    owner: &crate::atlas_runtime::read_port::AtlasOwnerPort,
    ticket: Option<crate::atlas_runtime::record_fence::RecordFeedTicket>,
    request: &se_core::ops::AtlasRead,
    read: &mut R,
    admission: &Admission,
    folder: Option<&NativePath>,
) -> AtlasResult<se_core::ops::AnyOutput> {
    let mut about = None;
    let answer = || answer_admitted(owner, ticket, request, read, admission, folder, &mut about);
    let answered = contained(&asked::asked(request), answer, |_| ());
    let Some(about) = about else {
        return answered;
    };
    let mut output = answered.map_err(|error| error.advise(&about))?;
    note(&mut output, CoverageReason::OtherFolder);
    within_budget(request.options(), output.with_elsewhere(about))
}

#[cfg(feature = "listener")]
fn answer_admitted<R: Snapshot>(
    owner: &crate::atlas_runtime::read_port::AtlasOwnerPort,
    ticket: Option<crate::atlas_runtime::record_fence::RecordFeedTicket>,
    request: &se_core::ops::AtlasRead,
    read: &mut R,
    admission: &Admission,
    folder: Option<&NativePath>,
    about: &mut Option<String>,
) -> AtlasResult<se_core::ops::AnyOutput> {
    let Scope::Project(project) = &admission.scope else {
        return Err(SeError::invalid(
            "Atlas query scope",
            "one admitted registered project",
        ));
    };
    request_project(owner, read, project, None)?;
    // An agent working in its own worktree means that one, not the project's
    // checkout, unless it names a root; any other question means its folder.
    let root = match &request.options().root {
        Some(root) => Some(root.clone()),
        None => own_root(owner, read, project, agent(admission))?,
    };
    let (root, elsewhere) = owner.place(project, root.as_ref(), folder)?;
    *about = elsewhere;
    let root = root.as_ref();
    let summary = owner.summary(project, root)?;
    if &summary.project != project || root.is_some_and(|root| root != &summary.root) {
        return Err(SeError::invalid(
            "Atlas summary scope",
            "the admitted project's selected registered root",
        ));
    }
    if !readable(&summary) {
        if let se_core::ops::AtlasRead::Ask(input) = request
            && let Ok(engine) = owner.engine(project, root)
        {
            let scanned = engine.contained(&asked::asked(request), || {
                Ok(ask::scan(&engine, input, &summary).into())
            })?;
            return within_budget(request.options(), scanned);
        }
        return within_budget(request.options(), unavailable(request, summary));
    }
    let engine = owner.engine(project, root)?;
    let feed_current = owner.records.is_root_current(project, &summary, ticket)?;
    let viewer = principal(admission)?;
    let records = CheckedRecords::new(read, admission, project.clone())?;
    let mut output = execute(&engine, request, &records, &viewer)?;
    if !feed_current {
        note(&mut output, CoverageReason::RecordFeedLag);
    }
    within_budget(request.options(), output)
}

/// Record gate for read-only remote Atlas queries: never reads local project
/// messages, working notes, captured edits, or published turns.
#[cfg(feature = "listener")]
struct RemoteRecords;

#[cfg(feature = "listener")]
impl crate::service::RecordCheck for RemoteRecords {
    fn hit(
        &self,
        _pointer: &RecordPointer,
        _query: Option<&QueryText>,
    ) -> se_types::Result<Read<RecordHit>> {
        Ok(Read::Absent {
            checked: "project records are excluded from remote Atlas queries".into(),
        })
    }
}

/// Execute one strictly read-only remote Atlas query against a destination
/// project whose active repository roots were already verified in SQLite.
/// Never triggers hooks, writes, or local project record reads.
#[cfg(feature = "listener")]
pub fn remote_owner_read(
    owner: &crate::atlas_runtime::read_port::AtlasOwnerPort,
    request: &se_core::ops::AtlasRead,
    roots: &[se_store::Root],
    admission: &Admission,
) -> AtlasResult<se_core::ops::AnyOutput> {
    let answer = || answer_remote(owner, request, roots, admission);
    contained(&asked::asked(request), answer, |_| ())
}

#[cfg(feature = "listener")]
fn answer_remote(
    owner: &crate::atlas_runtime::read_port::AtlasOwnerPort,
    request: &se_core::ops::AtlasRead,
    roots: &[se_store::Root],
    admission: &Admission,
) -> AtlasResult<se_core::ops::AnyOutput> {
    let viewer = match (
        &admission.actor,
        &admission.scope,
        admission.session.as_ref(),
    ) {
        (Actor::Remote(principal), Scope::Project(_), None) => {
            AtlasPrincipal::Remote(principal.clone())
        }
        (
            Actor::Agent(_) | Actor::Human(_) | Actor::Guest | Actor::Chief(_) | Actor::Remote(_),
            _,
            _,
        ) => {
            return Err(SeError::invalid(
                "remote Atlas query admission",
                "a sessionless remote principal scoped to one verified destination project",
            ));
        }
    };
    let Scope::Project(project) = &admission.scope else {
        return Err(SeError::invalid(
            "remote Atlas query scope",
            "one admitted registered project",
        ));
    };
    let root = request.options().root.as_ref();
    owner.observe_project(project, roots)?;
    if let Some(root) = root {
        // A temporary agent's worktree is never a remote caller's to read.
        owner.require_saved_root(project, root)?;
    }
    owner.request_interest(project, root)?;
    let summary = owner.summary(project, root)?;
    if &summary.project != project || root.is_some_and(|root| root != &summary.root) {
        return Err(SeError::invalid(
            "Atlas summary scope",
            "the admitted project's selected registered root",
        ));
    }
    if !readable(&summary) {
        return within_budget(request.options(), unavailable(request, summary));
    }
    let engine = owner.engine(project, root)?;
    let output = execute(&engine, request, &RemoteRecords, &viewer)?;
    within_budget(request.options(), output)
}

/// A JSON answer, envelope included, never exceeds the caller's byte budget;
/// each family fits itself, and the whole answer is checked once more here,
/// in the presented, terminal-escaped form the CLI prints. Compact text is
/// checked where it is rendered.
#[cfg(feature = "listener")]
fn within_budget(
    options: &se_core::ops::AtlasOptions,
    output: se_core::ops::AnyOutput,
) -> AtlasResult<se_core::ops::AnyOutput> {
    if options.format != AtlasFormat::Json {
        return Ok(output);
    }
    let bytes = crate::service::wire::size(&se_mcp::presented(&output));
    if bytes > options.byte_budget as usize {
        return Err(crate::service::wire::records::over_budget(
            bytes,
            options.byte_budget,
        ));
    }
    Ok(output)
}

/// Answer one admitted Atlas read from `engine` for `viewer`.
#[cfg(feature = "listener")]
pub fn execute(
    engine: &crate::service::Root,
    request: &se_core::ops::AtlasRead,
    records: &dyn crate::service::RecordCheck,
    viewer: &AtlasPrincipal,
) -> AtlasResult<se_core::ops::AnyOutput> {
    engine.contained(&asked::asked(request), || {
        answer(engine, request, records, viewer)
    })
}

#[cfg(feature = "listener")]
fn answer(
    engine: &crate::service::Root,
    request: &se_core::ops::AtlasRead,
    records: &dyn crate::service::RecordCheck,
    viewer: &AtlasPrincipal,
) -> AtlasResult<se_core::ops::AnyOutput> {
    use se_core::ops::{
        AtlasChangesOutput, AtlasCoverageOutput, AtlasFindOutput, AtlasImpactOutput,
        AtlasMapOutput, AtlasOutlineOutput, AtlasRead, AtlasRefsOutput, AtlasTraceOutput,
        ImpactPlan,
    };
    let request = target::settled(engine, request)?;
    Ok(match &*request {
        AtlasRead::Ask(input) => ask::ask(engine, input, records, viewer).into(),
        AtlasRead::Find(input) => {
            let query = input.query()?;
            let answer = engine.find(&query, records).map_err(|error| {
                if input.regex && input.options.cursor.is_none() {
                    advised(error, "Put a backslash before ( ) [ ] { } . * + ? | to mean the character itself, or leave the pattern out and quote the text.")
                } else {
                    error
                }
            })?;
            AtlasFindOutput { answer }.into()
        }
        AtlasRead::Inspect(input) => inspect::inspect(engine, input, records, viewer)?.into(),
        AtlasRead::Refs(input) => AtlasRefsOutput {
            answer: engine.refs(&input.query()?)?,
        }
        .into(),
        AtlasRead::Impact(input) => {
            let compact = input.options.format == AtlasFormat::Compact;
            let compact_max =
                compact.then(|| input.options.byte_budget.saturating_sub(256) as usize);
            let (mut found, max_bytes) = match input.plan()? {
                ImpactPlan::Target(mut query) => {
                    let max_bytes = query.budget.max_bytes;
                    // Walked whole, then trimmed once with what stands beside it.
                    query.budget = se_core::ops::walk(query.budget);
                    let found = AtlasImpactOutput {
                        answer: engine.impact(&query, records)?,
                        diff: None,
                        co_changed: beside::target(engine, &query.target)?,
                    };
                    (found, max_bytes)
                }
                ImpactPlan::Diff(diff) => (
                    diff::impact(engine, &diff, records, viewer)?,
                    diff.budget.max_bytes,
                ),
            };
            beside::fit(&mut found, compact_max, max_bytes as usize);
            found.into()
        }
        AtlasRead::Changes(input) => AtlasChangesOutput {
            answer: engine.changes(&input.query()?, viewer)?,
        }
        .into(),
        AtlasRead::Outline(input) => AtlasOutlineOutput {
            answer: engine.outline(&input.query()?, records)?,
        }
        .into(),
        AtlasRead::Map(input) => AtlasMapOutput {
            answer: repo_map(engine, input.options.byte_budget)?,
        }
        .into(),
        AtlasRead::Trace(input) => {
            // Its ends are known by now: one it refuses is nothing that calls.
            let next = "`se atlas refs NAME` lists the uses of any name; `se atlas NAME` shows what it is.";
            let answer = engine.trace(&input.query()?);
            AtlasTraceOutput {
                answer: answer.map_err(|error| advised(error, next))?,
            }
            .into()
        }
        AtlasRead::Coverage(input) => AtlasCoverageOutput {
            answer: coverage::coverage(engine, input.options.byte_budget, viewer)?,
        }
        .into(),
    })
}

/// A refused question with what to do next, instead of how to spell a command.
#[cfg(feature = "listener")]
fn advised(error: SeError, next: &str) -> SeError {
    match error.class() {
        se_types::Class::Usage => error.advise(next),
        _ => error,
    }
}

/// How long a map read may take before it answers that it ran out of time.
#[cfg(feature = "listener")]
const MAP_READ: std::time::Duration = std::time::Duration::from_secs(2);

/// The repository digest, its last hubs then areas left out until it fits
/// `budget` bytes with its envelope.
#[cfg(feature = "listener")]
fn repo_map(engine: &crate::service::Root, budget: u32) -> AtlasResult<Answer<Read<RepoMap>>> {
    use crate::service::wire::{answer, size};
    let index = engine.summary()?;
    let Some(map) = engine.repo_map(std::time::Instant::now() + MAP_READ)? else {
        let what = "the map read passed its 2-second deadline; retry shortly";
        return Ok(answer(&index, Read::Unknown { what: what.into() }));
    };
    let mut found = answer(&index, Read::Present { value: map });
    let max = budget.saturating_sub(192) as usize;
    while size(&found) > max {
        let Read::Present { value } = &mut found.data else {
            break;
        };
        if value.hubs.pop().is_none() && value.areas.pop().is_none() {
            break;
        }
        value.complete = false;
    }
    Ok(found)
}

/// Record a coverage gap that leaves the code index's own state alone.
#[cfg(feature = "listener")]
fn note(output: &mut se_core::ops::AnyOutput, reason: CoverageReason) {
    use se_core::ops::AnyOutput;
    match output {
        AnyOutput::AtlasAsk(v) => v
            .value
            .answers
            .iter_mut()
            .flat_map(|answer| answer.reply.indexes_mut())
            .for_each(|index| index.note(reason)),
        AnyOutput::AtlasFind(v) => v.value.answer.index.note(reason),
        AnyOutput::AtlasInspect(v) => v.value.indexes_mut().for_each(|index| index.note(reason)),
        AnyOutput::AtlasRefs(v) => v.value.answer.index.note(reason),
        AnyOutput::AtlasImpact(v) => v.value.answer.index.note(reason),
        AnyOutput::AtlasChanges(v) => v.value.answer.index.note(reason),
        AnyOutput::AtlasOutline(v) => v.value.answer.index.note(reason),
        AnyOutput::AtlasMap(v) => v.value.answer.index.note(reason),
        AnyOutput::AtlasTrace(v) => v.value.answer.index.note(reason),
        AnyOutput::AtlasCoverage(v) => v.value.answer.index.note(reason),
        _ => (),
    }
}

/// Read, hook and continuity callers use the same current authoritative
/// registration as explicit queries. Status never calls this.
pub(crate) fn request_project<R: Snapshot>(
    owner: &crate::atlas_runtime::read_port::AtlasOwnerPort,
    read: &mut R,
    project: &se_types::ProjectId,
    root: Option<&RootId>,
) -> AtlasResult<()> {
    let registered = se_core::scope::require_present(
        read.project(project.clone())
            .map_err(|e| se_core::store_error::store_error(&e))?,
        "Atlas project",
        "Select an existing registered project before querying Atlas.",
    )?;
    let roots = match registered.current.body {
        se_store::EventBody::ProjectRegistered { roots, .. }
        | se_store::EventBody::ProjectUpdated { roots, .. } => roots,
        se_store::EventBody::ProjectMoved { to, .. } => vec![to],
        _ => {
            return Err(SeError::invalid(
                "Atlas project",
                "an active registered project",
            ));
        }
    };
    owner.observe_project(project, &roots)?;
    owner.request_interest(project, root)?;
    Ok(())
}

#[cfg(feature = "listener")]
fn unavailable(request: &se_core::ops::AtlasRead, index: IndexSummary) -> se_core::ops::AnyOutput {
    use se_core::ops::*;
    fn answer<T>(index: IndexSummary) -> Answer<se_types::Read<T>> {
        let data = match &index.state {
            IndexState::Unreadable { error } => se_types::Read::Unreadable {
                source: "registered Atlas index".into(),
                reason: error.message(),
                error: Some(Box::new(error.clone())),
            },
            IndexState::Suspended { reason } => se_types::Read::Unknown {
                what: reason.message(),
            },
            state => se_types::Read::Unknown {
                what: match state {
                    IndexState::Disabled => {
                        "Atlas is explicitly disabled; edit [atlas] enabled = true in the selected config.toml, then run se down and se up with the same --home"
                    }
                    IndexState::NotBuilt => "Atlas is not compiled into this build",
                    IndexState::Dormant | IndexState::Absent => {
                        "The code index of this project is not ready yet; it is built while StateEngine runs, so ask again shortly"
                    }
                    IndexState::Draining | IndexState::Closed => {
                        "The code index is closing down; ask again once StateEngine is running"
                    }
                    _ => crate::service::STARTING,
                }
                .into(),
            },
        };
        crate::service::wire::answer(&index, data)
    }
    match request {
        AtlasRead::Ask(input) => ask::unread(input, || {
            AskReply::Find(Box::new(AtlasFindOutput {
                answer: answer(index.clone()),
            }))
        })
        .into(),
        AtlasRead::Find(_) => AtlasFindOutput {
            answer: answer(index),
        }
        .into(),
        AtlasRead::Inspect(input) => {
            let wanted = |section| input.section.is_none_or(|only| only == section);
            se_core::ops::AtlasInspectOutput {
                focus: None,
                outline: wanted(InspectSection::Outline).then(|| answer(index.clone())),
                refs: wanted(InspectSection::Refs).then(|| answer(index.clone())),
                impact: wanted(InspectSection::Impact).then(|| answer(index.clone())),
                changes: wanted(InspectSection::Changes).then(|| answer(index)),
            }
            .into()
        }
        AtlasRead::Refs(_) => AtlasRefsOutput {
            answer: answer(index),
        }
        .into(),
        AtlasRead::Impact(_) => AtlasImpactOutput {
            answer: answer(index),
            diff: None,
            co_changed: None,
        }
        .into(),
        AtlasRead::Changes(_) => AtlasChangesOutput {
            answer: answer(index),
        }
        .into(),
        AtlasRead::Outline(_) => AtlasOutlineOutput {
            answer: answer(index),
        }
        .into(),
        AtlasRead::Map(_) => AtlasMapOutput {
            answer: answer(index),
        }
        .into(),
        AtlasRead::Trace(_) => AtlasTraceOutput {
            answer: answer(index),
        }
        .into(),
        AtlasRead::Coverage(_) => AtlasCoverageOutput {
            answer: answer(index),
        }
        .into(),
    }
}
#[cfg(all(test, feature = "listener"))]
mod refusal_tests {
    use super::*;
    /// Bug: PR 186 — the disabled refusal named a setting but no working step.
    #[test]
    fn disabled_refusal_names_the_config_edit_and_the_restart() -> se_types::Result<()> {
        let index = IndexSummary {
            project: "prj_01890000-0000-7000-8000-000000000001".parse()?,
            root: "aroot_01890000-0000-7000-8000-000000000002".parse()?,
            memory: None,
            worktree: None,
            epoch: None,
            generation: None,
            state: IndexState::Disabled,
            coverage: Coverage::default(),
        };
        let request = se_core::ops::AtlasRead::Find(
            serde_json::from_value(serde_json::json!({"query": "main"}))
                .map_err(|e| SeError::invalid("test request", &e.to_string()))?,
        );
        let se_core::ops::AnyOutput::AtlasFind(out) = unavailable(&request, index) else {
            return Err(SeError::invalid("test output", "a find reply"));
        };
        let se_types::Read::Unknown { what } = out.value.answer.data else {
            return Err(SeError::invalid("test output", "an Unknown refusal"));
        };
        for step in [
            "[atlas]",
            "enabled = true",
            "config.toml",
            "se down",
            "se up",
        ] {
            assert!(what.contains(step), "refusal lacks `{step}`: {what}");
        }
        Ok(())
    }

    #[cfg(feature = "listener")]
    #[test]
    fn unavailable_json_answer_respects_byte_budget() -> se_types::Result<()> {
        let index = IndexSummary {
            project: "prj_01890000-0000-7000-8000-000000000001".parse()?,
            root: "aroot_01890000-0000-7000-8000-000000000002".parse()?,
            memory: None,
            worktree: None,
            epoch: None,
            generation: None,
            state: IndexState::Unreadable {
                error: SeError::invalid("index", &"corrupt index metadata".repeat(20)).into_body(),
            },
            coverage: Coverage::default(),
        };
        let mut opts = se_core::ops::AtlasOptions {
            root: None,
            cursor: None,
            limit: None,
            byte_budget: 1024,
            format: AtlasFormat::Json,
            explain: false,
            require_complete: false,
        };
        let request = se_core::ops::AtlasRead::Map(se_core::ops::AtlasMap {
            options: opts.clone(),
        });
        let reply = unavailable(&request, index);
        assert!(within_budget(&opts, reply.clone()).is_err());
        opts.byte_budget = 8192;
        assert!(within_budget(&opts, reply).is_ok());
        Ok(())
    }
}
