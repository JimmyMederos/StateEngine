//! A captured provider tool edit must reach v5 Atlas edit activity as one
//! queryable record attributed to the capturing agent, and nothing else.
//! This test commits a real transcript session — preparation, activation,
//! a capture source, one tool-bearing turn plus its progress marker —
//! through the public store writer, feeds the committed history through
//! the host record-chunk contract, and queries the result through the v5
//! Atlas find path as both the author and an unrelated agent. The exact
//! committed SQLite row shape is asserted directly.

#![cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]

#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "../../se-store/tests/support/capture_fixture.rs"]
#[allow(dead_code, reason = "only the typed session helpers are used")]
mod capture_fixture;
#[path = "../../se-store/tests/support/host_fixture.rs"]
#[allow(dead_code, reason = "only the host writer helper is used")]
mod host_fixture;
mod support;

use se_atlas_host::service::{HookRead, RecordCheck, Root, RootSpec};
use se_atlas_host::{
    atlas_owner::{
        Service,
        records::{Fed, chunk},
    },
    atlas_records::AtlasRecordReader,
    atlas_runtime::{
        read_port::AtlasReadPort,
        record_fence::{RecordFeedFence, RecordFeedScope},
    },
    host::{AtlasHost, BoxedWork, HostFuture},
};
use se_core::{
    admission::read_scope,
    ops::transcript::{
        Position, Record,
        tool::{
            NativeIdentity, Observation, ObservedPath, Outcome, Phase, SCHEMA, Target, ToolName,
        },
    },
    scope,
    store_error::store_error,
};
use se_store::*;
use se_types::{
    AgentId, EventId, Generation, NativePath, ProjectId, Read, SeError, SessionId,
    code::{
        AtlasActor, AtlasPrincipal, HitTarget, QueryText, RecordHit, RecordKey, RecordKind,
        RecordPointer, SearchHit, SearchKind,
    },
};
use sha2::{Digest, Sha256};
use std::{
    any::Any,
    error::Error,
    fs,
    num::NonZeroU32,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const SERVICE_FILE: &str = "src/service.rs";
const SERVICE_SOURCE: &str = "pub fn serve() -> &'static str { \"public\" }\n";
const DESCRIPTION: &str = "Captured native file edit succeeded; current-content author unknown";
const TURN_BASE: u64 = 1_800_000_000_000;

struct TurnFact {
    event: EventId,
    before: i64,
    after: i64,
    key: RecordKey,
}

/// Run the real Atlas owner and record store without a host listener.
struct FeedHost {
    reader: Arc<SqliteReader>,
    generation: Generation,
    fence: Arc<RecordFeedFence>,
    background_passes: AtomicUsize,
}

impl AtlasHost for FeedHost {
    fn generation(&self) -> Generation {
        self.generation
    }
    fn records(&self) -> &Arc<RecordFeedFence> {
        &self.fence
    }
    fn checked_read_phase(&self) -> se_types::Result<ReadPhase> {
        let expected = self.generation;
        let phase = self.reader.read_phase().map_err(|e| store_error(&e))?;
        let result =
            phase
                .runtime_owner()
                .map_err(|e| store_error(&e))
                .and_then(|owner| match owner {
                    Read::Present { value } if value.generation == expected => Ok(()),
                    Read::Present { .. } => Err(SeError::invalid(
                        "execution generation",
                        "the same committed runtime owner generation",
                    )),
                    Read::Absent { checked } => Err(scope::unreadable(
                        "execution generation",
                        &format!("runtime owner absent: {checked}"),
                    )),
                    Read::Unreadable { source, reason, .. } => {
                        Err(scope::unreadable(&source, &reason))
                    }
                    Read::Unknown { what } => Err(scope::unreadable("execution generation", &what)),
                });
        match result {
            Ok(()) => Ok(phase),
            Err(error) => close_read(Err(error), phase.close()),
        }
    }
    fn run_background_owned(
        &self,
        _timeout: Duration,
        work: BoxedWork,
    ) -> HostFuture<'_, Box<dyn Any + Send>> {
        Box::pin(async move {
            let result = self.run_owned(Duration::from_secs(5), work).await;
            self.background_passes.fetch_add(1, Ordering::Release);
            result
        })
    }
    fn run_owned(
        &self,
        _remaining: Duration,
        work: BoxedWork,
    ) -> HostFuture<'_, Box<dyn Any + Send>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(work)
                .await
                .map_err(|error| scope::unreadable("Atlas owner test job", &error.to_string()))?
        })
    }
}

fn close_read<T>(
    result: se_types::Result<T>,
    closed: se_store::StoreResult<()>,
) -> se_types::Result<T> {
    match (result, closed) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(store_error(&error)),
        (Err(original), Err(error)) => Err(original.with_cause(error)),
    }
}

/// Record checks for one verified viewer, baked into the implementation.
struct ViewerRecords<'a> {
    reader: AtlasRecordReader<'a, SqliteSnapshot>,
    project: ProjectId,
    viewer: AtlasPrincipal,
}

impl RecordCheck for ViewerRecords<'_> {
    fn hit(
        &self,
        pointer: &RecordPointer,
        query: Option<&QueryText>,
    ) -> se_types::Result<Read<RecordHit>> {
        self.reader
            .read(&self.project, &self.viewer, pointer, query)
    }
}

fn transcript_text(
    agent: &AgentId,
    session: &SessionId,
    source: RecordId,
    cwd: &str,
    length: u64,
    padding: &str,
) -> Result<String, Box<dyn Error>> {
    let observation = Observation {
        schema: SCHEMA.to_owned(),
        session: session.clone(),
        agent: agent.clone(),
        provider: Provider::Claude,
        source,
        position: Position { offset: 0, length },
        native: NativeIdentity::ClaudeCall {
            tool_use_id: "toolu_public".into(),
        },
        phase: Phase::Completed,
        tool: ToolName::Known("Edit".into()),
        target: Target::Paths(vec![ObservedPath {
            spelling: SERVICE_FILE.to_owned(),
            cwd: Some(cwd.to_owned()),
            content_revision: None,
        }]),
        outcome: Outcome::Succeeded,
        completed_unix_ms: None,
    };
    let mut record = Record::new("captured-tool", None);
    record.position = observation.position.clone();
    record.captured_tool = Some(observation);
    Ok(serde_json::to_string(&record)? + padding)
}

fn expected_tool_key(
    session: &SessionId,
    source: RecordId,
    length: u64,
) -> Result<RecordKey, Box<dyn Error>> {
    let native = NativeIdentity::ClaudeCall {
        tool_use_id: "toolu_public".into(),
    };
    let position = Position { offset: 0, length };
    let identity = (
        session,
        source,
        Provider::Claude,
        &native,
        Phase::Completed,
        &position,
    );
    let digest = Sha256::digest(serde_json::to_vec(&identity)?);
    Ok(RecordKey::new(format!(
        "tool:{}",
        se_types::hex_lower(&digest)
    ))?)
}

fn now_ms() -> Result<i64, Box<dyn Error>> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH)?;
    i64::try_from(elapsed.as_millis()).map_err(|error| error.to_string().into())
}

fn stage_capture(
    f: &Fixture,
    session: &SessionId,
    source: RecordId,
    turn: RecordId,
    worktree: &Path,
    padding: &str,
) -> Result<TurnFact, Box<dyn Error>> {
    let (mut direct, lease) = f.direct()?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("session-lifecycle")?),
            vec![
                capture_fixture::prepared(f, session, &f.a),
                capture_fixture::activated(session)?,
                capture_fixture::source(source, session, b"first", Expected::Absent),
            ],
        )?,
        &*lease,
    )?;
    let cwd = worktree.to_string_lossy().into_owned();
    let mut text = transcript_text(&f.a, session, source, &cwd, 1, padding)?;
    for _ in 0..32 {
        let candidate = transcript_text(&f.a, session, source, &cwd, text.len() as u64, padding)?;
        if candidate == text {
            break;
        }
        text = candidate;
    }
    let length = text.len() as u64;
    if transcript_text(&f.a, session, source, &cwd, length, padding)? != text {
        return Err("the transcript length did not converge".into());
    }
    fs::write(f.home.join("transcript.jsonl"), text.as_bytes())?;
    let mut admission = f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone()));
    admission.session = Some(session.clone());
    let mut batch = f.batch(
        admission,
        None,
        vec![
            EventBody::SessionTurn {
                turn,
                agent: f.a.clone(),
                session: session.clone(),
                provider: Provider::Claude,
                vendor_ref: "se.notice.v1/captured-tool".into(),
                role: Role::System,
                text: InputText::Inline(text.clone()),
                evidence: SourceEvidence {
                    path: Some(NativePath::from_local(f.home.join("transcript.jsonl"))?),
                    incarnation: b"first".to_vec(),
                    offset: 0,
                    length,
                    sha256: Some(Sha256::digest(text.as_bytes()).into()),
                },
            },
            EventBody::CaptureProgress {
                source,
                expected: revision(1)?,
                incarnation: b"first".to_vec(),
                old_offset: 0,
                new_offset: length,
                last_turn: turn,
                replay_evidence: None,
            },
        ],
    )?;
    for event in &mut batch.events {
        event.header.session = Some(session.clone());
    }
    let event = batch.events[0].header.event.clone();
    let before = now_ms()?;
    direct.append(batch, &*lease)?;
    let after = now_ms()?;
    direct.close()?;
    drop(lease);
    Ok(TurnFact {
        event,
        before,
        after,
        key: expected_tool_key(session, source, length)?,
    })
}

fn edit_hits(
    f: &Fixture,
    host: &FeedHost,
    root: &Root,
    agent: &AgentId,
) -> Result<Vec<SearchHit>, Box<dyn Error>> {
    let admission = f.admission(
        Scope::Project(f.project.clone()),
        Actor::Agent(agent.clone()),
    );
    let phase = host.checked_read_phase()?;
    let mut snapshot = phase
        .into_snapshot(read_scope(&admission))
        .map_err(|e| store_error(&e))?;
    let reader = AtlasRecordReader::new(&mut snapshot, &admission);
    let check = ViewerRecords {
        reader,
        project: f.project.clone(),
        viewer: AtlasPrincipal::Agent(agent.clone()),
    };
    let query = support::find_query(
        SearchKind::Edit,
        "captured",
        support::budget(10, 65_536)?,
        None,
    )?;
    let answer = root.find(&query, &check)?;
    Ok(support::present(answer.data)?.page.items().to_vec())
}

fn assert_edit_visible(f: &Fixture, host: &FeedHost, root: &Root, fact: &TurnFact) -> Check {
    let hits = edit_hits(f, host, root, &f.a)?;
    if hits.len() != 1 {
        return Err(format!(
            "expected exactly one edit record for the author, found {}",
            hits.len()
        )
        .into());
    }
    let HitTarget::Record(hit) = &hits[0].target else {
        return Err("the author's edit search must return the record target".into());
    };
    if hit.pointer.key.as_str() != fact.key.as_str() {
        return Err("the edit record key must bind to the captured tool identity".into());
    }
    if hit.pointer.kind != RecordKind::Edit {
        return Err("the edit record kind must be Edit".into());
    }
    if hit.pointer.source_event != fact.event {
        return Err("the edit record must cite its committed turn event".into());
    }
    let author = AtlasActor {
        principal: AtlasPrincipal::Agent(f.a.clone()),
        name: f.a.to_string(),
    };
    if hit.actor != Some(author) {
        return Err("the edit record must attribute the capturing agent".into());
    }
    if !(fact.before..=fact.after).contains(&hit.occurred_unix_ms) {
        return Err("the edit record time must fall inside the observed append window".into());
    }
    if hit.line != DESCRIPTION {
        return Err("the edit record line must be the canonical capture description".into());
    }
    if hit.body_truncated {
        return Err("the edit record body must not be truncated".into());
    }
    Ok(())
}

fn assert_edit_hidden(f: &Fixture, host: &FeedHost, root: &Root) -> Check {
    let hits = edit_hits(f, host, root, &f.b)?;
    if !hits.is_empty() {
        return Err(format!(
            "the edit record must stay hidden from another agent, found {}",
            hits.len()
        )
        .into());
    }
    Ok(())
}

struct TestReadPort(Arc<Root>);

impl AtlasReadPort for TestReadPort {
    fn is_enabled(&self) -> bool {
        true
    }
    fn summary(
        &self,
        _project: &ProjectId,
        _root: Option<&se_types::code::RootId>,
    ) -> se_types::Result<se_types::code::IndexSummary> {
        self.0.summary()
    }
    fn engine(
        &self,
        _project: &ProjectId,
        _root: Option<&se_types::code::RootId>,
    ) -> se_types::Result<Arc<Root>> {
        Ok(self.0.clone())
    }
}

/// A real captured edit through the production feed must produce a recent-activity
/// heads-up for the Owner, stay silent for the editing agent (no fake linked message),
/// and stay hidden from an unauthorized sibling agent.
fn assert_edit_heads_up(
    f: &Fixture,
    host: &FeedHost,
    root: &Arc<Root>,
    worktree: &Path,
    fence_scope: &RecordFeedScope,
) -> Check {
    let owner = se_atlas_host::atlas_runtime::read_port::AtlasOwnerPort::default();
    owner.install(Arc::new(TestReadPort(root.clone())))?;
    let ticket = owner.records.ticket()?;
    if let Some(t) = ticket {
        owner.records.mark_current(fence_scope.clone(), t)?;
    }
    let augment = se_core::ops::AtlasAugment {
        target: se_core::ops::AtlasHookTarget::Edit(NativePath::from_local(
            worktree.join(SERVICE_FILE),
        )?),
        root: None,
        deadline: Some(Instant::now() + Duration::from_secs(30)),
    };
    let run = |scope: ReadScope| -> Result<String, Box<dyn Error>> {
        let mut snap = host.reader.snapshot(scope.clone())?;
        let out = se_atlas_host::atlas_hooks::owner_augment(
            &owner,
            ticket,
            &augment,
            &mut snap,
            &scope.admission,
        )?;
        snap.close()?;
        Ok(out.stdout)
    };
    let owner_out = run(read_scope(&f.owner_project()))?;
    let owner_json: serde_json::Value = serde_json::from_str(&owner_out)?;
    let owner_ctx = owner_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("owner edit heads-up must emit additionalContext")?;
    if !owner_ctx.contains("Atlas heads-up for src/service.rs: recent activity by ") {
        return Err(
            format!("owner must see recent captured-edit activity, got: {owner_ctx:?}").into(),
        );
    }
    if owner_ctx.contains("linked message") {
        return Err(
            format!("a captured edit must not count as a linked message: {owner_ctx:?}").into(),
        );
    }
    let self_out = run(f.self_scope(&f.a))?;
    if !self_out.is_empty() {
        return Err(format!(
            "editing agent must not get self-activity or fake message heads-up: {self_out:?}"
        )
        .into());
    }
    let other_out = run(f.self_scope(&f.b))?;
    if !other_out.is_empty() {
        return Err(format!(
            "unauthorized sibling agent must not see restricted edit: {other_out:?}"
        )
        .into());
    }
    Ok(())
}

/// An adopted session's hook reads as the owner, who may read every record;
/// another agent's hook must not learn that this one exists.
fn assert_hook_mentions(f: &Fixture, root: &Root) -> Check {
    for (viewer, mentions) in [
        (AtlasPrincipal::Human(f.owner.clone()), 1),
        (AtlasPrincipal::Agent(f.a.clone()), 1),
        (AtlasPrincipal::Agent(f.b.clone()), 0),
        (AtlasPrincipal::Guest, 0),
    ] {
        let read = HookRead::new(viewer.clone(), Instant::now() + Duration::from_secs(30));
        let found = root
            .hook_symbol("serve", &read)?
            .ok_or("the edited symbol must resolve")?;
        if found.mentions != mentions {
            let seen = found.mentions;
            return Err(format!("{viewer:?} counted {seen} mentions, not {mentions}").into());
        }
    }
    Ok(())
}

fn assert_sql(state_dir: &Path, fact: &TurnFact, agent: &AgentId) -> Check {
    let db = support::epoch_db_path(state_dir)?;
    let conn = rusqlite::Connection::open(&db)?;
    assert_sql_record(&conn, fact, agent)?;
    assert_sql_touch(&conn, fact, agent)
}

fn assert_sql_record(conn: &rusqlite::Connection, fact: &TurnFact, agent: &AgentId) -> Check {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM records WHERE record_id = ?1",
        rusqlite::params![fact.key.as_str()],
        |row| row.get(0),
    )?;
    if count != 1 {
        return Err(format!("expected exactly one committed records row, found {count}").into());
    }
    let (kind, visibility, source_event, actor, audience) = conn.query_row(
        "SELECT kind, visibility, source_event, actor, audience FROM records WHERE record_id = ?1",
        rusqlite::params![fact.key.as_str()],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<Vec<u8>>>(4)?,
            ))
        },
    )?;
    if kind != "edit" {
        return Err(format!("records row kind must be edit, got {kind:?}").into());
    }
    if visibility != "restricted" {
        return Err(
            format!("records row visibility must be restricted, got {visibility:?}").into(),
        );
    }
    if source_event != fact.event.as_str() {
        return Err("records row must cite the committed turn event".into());
    }
    let actor = actor.as_deref().unwrap_or_default();
    if !actor.contains(agent.as_str()) {
        return Err("records row actor must attribute the capturing agent".into());
    }
    let audience = audience
        .as_deref()
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or_default();
    if !audience.contains(agent.as_str()) {
        return Err("records row audience must include the capturing agent".into());
    }
    Ok(())
}

fn assert_sql_touch(conn: &rusqlite::Connection, fact: &TurnFact, agent: &AgentId) -> Check {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM touches t JOIN records r ON r.id = t.source_record WHERE r.record_id = ?1",
        rusqlite::params![fact.key.as_str()],
        |row| row.get(0),
    )?;
    if count != 1 {
        return Err(format!(
            "expected exactly one touches row for the edit file mention, found {count}"
        )
        .into());
    }
    let (target_kind, touch_kind, touch_actor, restricted) = conn.query_row(
        "SELECT t.target_kind, t.touch_kind, t.actor, t.restricted_record FROM touches t JOIN records r ON r.id = t.source_record WHERE r.record_id = ?1",
        rusqlite::params![fact.key.as_str()],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        },
    )?;
    if target_kind != "file" {
        return Err(format!(
            "the file mention must resolve to an indexed file, got {target_kind:?}"
        )
        .into());
    }
    if touch_kind != "tool_edit" {
        return Err(format!("the edit touch must be a tool touch, got {touch_kind:?}").into());
    }
    let touch_actor = touch_actor.as_deref().unwrap_or_default();
    if !touch_actor.contains(agent.as_str()) {
        return Err("the touch must attribute the capturing agent".into());
    }
    if restricted.is_none() {
        return Err("the restricted edit touch must point at its record".into());
    }
    let recent: i64 = conn.query_row(
        "SELECT count(*) FROM activity a JOIN touches t USING(target_kind, target_key)
         JOIN records r ON r.id = t.source_record
         WHERE r.record_id = ?1 AND a.last_touch_unix_ms = t.at_unix_ms",
        rusqlite::params![fact.key.as_str()],
        |row| row.get(0),
    )?;
    if recent != 1 {
        return Err(format!("expected one activity row for the edit, found {recent}").into());
    }
    Ok(())
}

#[test]
fn captured_provider_edit_reaches_v5_activity_and_only_its_author() -> Check {
    let f = Fixture::new()?;
    let worktree = f.home.join("worktree");
    fs::create_dir_all(worktree.join("src"))?;
    fs::write(worktree.join(SERVICE_FILE), SERVICE_SOURCE)?;
    let worktree = fs::canonicalize(worktree)?;
    let session = SessionId::from_parts(TURN_BASE + 1, [1; 10])?;
    let source = RecordId::from_parts(TURN_BASE + 2, [2; 10])?;
    let turn = RecordId::from_parts(TURN_BASE + 3, [3; 10])?;
    let fact = stage_capture(&f, &session, source, turn, &worktree, "")?;
    drop(host_fixture::host_from_existing(&f)?);
    let reader = Arc::new(support::present(SqliteFactory::open_reader_with_capacity(
        &f.options,
        NonZeroU32::new(4).ok_or("reader capacity")?,
    )?)?);
    let state_dir = f.home.join("atlas");
    let spec = RootSpec {
        worktree: None,
        project: f.project.clone(),
        root: support::root_id(9)?,
        source: worktree.clone(),
        directory: state_dir.clone(),
    };
    let root = Root::start(spec.clone())?;
    support::wait_current(&root, support::SETTLE_TIMEOUT)?;
    let feed_host = FeedHost {
        reader,
        generation: Generation::new(1)?,
        fence: Arc::new(RecordFeedFence::default()),
        background_passes: AtomicUsize::new(0),
    };
    support::wait_until(
        support::SETTLE_TIMEOUT,
        "record feed current",
        || match chunk(&feed_host, &f.owner, &root) {
            Ok(Fed::Current) => Ok(Some(())),
            Ok(Fed::More | Fed::Waiting | Fed::Opening | Fed::Indexing) => Ok(None),
            Ok(Fed::Degraded | Fed::Unavailable) => Err("unexpected incomplete feed".into()),
            Err(error) => Err(format!("record chunk: {error}").into()),
        },
    )?;
    let Some(epoch) = root.summary()?.epoch else {
        return Err("the settled root must report its cache epoch".into());
    };
    let fence_scope = RecordFeedScope {
        project: f.project.clone(),
        root: spec.root.clone(),
        epoch,
    };
    let ticket = feed_host.fence.ticket()?;
    if !feed_host.fence.is_current(&fence_scope, ticket)? {
        return Err("the fed worktree must be certified current for the captured fence".into());
    }
    assert_edit_visible(&f, &feed_host, &root, &fact)?;
    assert_edit_hidden(&f, &feed_host, &root)?;
    assert_sql(&state_dir, &fact, &f.a)?;
    assert_hook_mentions(&f, &root)?;
    assert_edit_heads_up(&f, &feed_host, &root, &worktree, &fence_scope)?;
    root.stop(support::STOP_TIMEOUT)?;
    Ok(())
}

#[test]
fn owner_parks_after_a_skipped_record_and_failed_root_then_feeds_new_activity() -> Check {
    let f = Fixture::new()?;
    let worktree = f.home.join("worktree");
    fs::create_dir(&worktree)?;
    let worktree = fs::canonicalize(worktree)?;
    let fact = stage_capture(
        &f,
        &SessionId::from_parts(TURN_BASE + 1, [1; 10])?,
        RecordId::from_parts(TURN_BASE + 2, [2; 10])?,
        RecordId::from_parts(TURN_BASE + 3, [3; 10])?,
        &worktree,
        &" ".repeat(8192),
    )?;
    let (writer_host, lease) = host_fixture::host_from_existing(&f)?;
    let writer = writer_host.start_writer(host_fixture::options(256)?, lease)?;
    let client = writer.client();
    let host = Arc::new(FeedHost {
        reader: Arc::new(support::present(SqliteFactory::open_reader(&f.options)?)?),
        generation: Generation::new(1)?,
        fence: Arc::new(RecordFeedFence::default()),
        background_passes: AtomicUsize::new(0),
    });
    let service = Service::new(&f.home, f.owner.clone(), true, host.fence.clone())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    runtime.block_on(async {
        let (stop, stopped) = tokio::sync::watch::channel(None::<()>);
        let runner = tokio::spawn(service.clone().run(host.clone(), stopped));
        let observed: Check = async {
            wait_for_owner(|| Ok(host.background_passes.load(Ordering::Acquire) > 0)).await?;
            let registered = |path| -> Result<se_store::Root, Box<dyn Error>> {
                let path = NativePath::from_local(path)?;
                Ok(se_store::Root {
                    canonical_key: serde_json::to_vec(&path)?,
                    path,
                })
            };
            let healthy = registered(worktree)?;
            service.observe_project(&f.project, std::slice::from_ref(&healthy))?;
            let root = service.engine(&f.project, None)?;
            service.observe_project(&f.project, &[healthy, registered(f.home.join("missing"))?])?;
            wait_for_owner(|| {
                Ok(root.summary()?.epoch.is_some()
                    && root.feed_cursor()?.as_ref() == Some(&fact.event))
            })
            .await?;
            assert!(root.feed_degraded()?);
            assert_owner_parks(&host).await;

            let fence = host
                .fence
                .before_scoped_write(&Scope::Project(f.project.clone()))?;
            let committed = client
                .submit(f.working("new record", Expected::Absent, "new-record")?)?
                .await?;
            drop(fence);
            let event = committed.primary_event;
            wait_for_owner(|| Ok(root.feed_cursor()?.as_ref() == Some(&event))).await?;
            assert!(root.feed_degraded()?);
            assert_owner_parks(&host).await;
            Ok(())
        }
        .await;
        stop.send(Some(()))?;
        runner.await??;
        service.close(host.as_ref(), support::STOP_TIMEOUT).await?;
        observed
    })?;
    host_fixture::wait_drained(writer.drain(host_fixture::DRAIN_DEADLINE))??;
    Ok(())
}

async fn wait_for_owner(mut ready: impl FnMut() -> Result<bool, Box<dyn Error>>) -> Check {
    tokio::time::timeout(support::SETTLE_TIMEOUT, async {
        while !ready()? {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    })
    .await?
}

async fn assert_owner_parks(host: &FeedHost) {
    let before = host.background_passes.load(Ordering::Acquire);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let additional = host.background_passes.load(Ordering::Acquire) - before;
    // A root finishing preparation may already have a notice queued.
    assert!(
        additional <= 2,
        "owner ran {additional} more passes with no new activity"
    );
}
