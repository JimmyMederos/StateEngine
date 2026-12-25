#![cfg(feature = "import")]

#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;

use fixture::{Check, Fixture, Lease, agent, event, message, present};
use se_core::{
    dispatch::{CallFacts, Kernel},
    ops::{AnyOutput, ImportNode, ImportReceipt},
    store_error::store_error,
};
use se_harness::Deadline;
use se_history_import::{BlockingWork, HistoryPort, PortFuture, ReadPin, execute};
use se_store::*;
use se_types::{AgentId, HumanId, IdempotencyKey, ProjectId, Read, Result, SeError, SessionId};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    future::Future,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::AtomicBool},
    task::{Context, Poll, Waker},
    time::Duration,
};

/// Exercise the importer with the production read and commit engine. The port
/// runs synchronously because these tests own the store and the calling thread.
struct Store {
    direct: Mutex<SqliteDirect>,
    lease: Arc<Lease>,
    options: StoreOptions,
}

impl HistoryPort for Store {
    fn run_blocking<'a>(
        &'a self,
        deadline: &'a Deadline,
        work: BlockingWork,
    ) -> PortFuture<'a, ()> {
        Box::pin(async move {
            deadline.remaining()?;
            work()
        })
    }

    fn snapshot(&self, admission: &Admission, read: ReadPin<'_>) -> Result<()> {
        let reader =
            present(SqliteFactory::open_reader(&self.options).map_err(|e| store_error(&e))?)
                .map_err(|e| SeError::invalid("fixture reader", &e.to_string()))?;
        let mut snapshot = reader
            .snapshot(se_core::admission::read_scope(admission))
            .map_err(|e| store_error(&e))?;
        let result = read(&mut snapshot);
        snapshot.close().map_err(|e| store_error(&e))?;
        result
    }

    fn append<'a>(
        &'a self,
        batch: AtomicBatch,
        deadline: &'a Deadline,
    ) -> PortFuture<'a, CommitReceipt> {
        Box::pin(async move {
            deadline.remaining()?;
            self.direct
                .lock()
                .map_err(|_| SeError::invalid("fixture", "store mutex poisoned"))?
                .append(batch, &*self.lease)
                .map_err(|e| store_error(&e))
        })
    }

    fn owner_profiles(&self) -> Read<Vec<Profile>> {
        Read::Present {
            value: vec![Profile {
                provider_settings: Default::default(),
                provider: Provider::Claude,
                harness: None,
                model: None,
                permission: PermissionProfile::WorkspaceWrite,
                named_profile: "default".into(),
                effort: None,
                external: false,
            }],
        }
    }
}

impl Store {
    fn new(fixture: &Fixture) -> ResultWithError<Arc<Self>> {
        let (direct, lease) = fixture.direct()?;
        Ok(Arc::new(Self {
            direct: Mutex::new(direct),
            lease,
            options: fixture.options.clone(),
        }))
    }

    fn finish(store: Arc<Self>) -> Check {
        let store = Arc::try_unwrap(store).map_err(|_| "unexpected retained store port")?;
        store
            .direct
            .into_inner()
            .map_err(|_| "poisoned store")?
            .close()?;
        Ok(())
    }

    fn import(self: &Arc<Self>, source: &Source, key: &str) -> ResultWithError<ImportReceipt> {
        let input = ImportNode {
            from_node: source
                .root
                .to_str()
                .ok_or("non-Unicode fixture path")?
                .into(),
            source_owner: Some(source.owner.clone()),
            human_mappings: Vec::new(),
            idempotency_key: IdempotencyKey::new(key)?,
        };
        let facts = CallFacts {
            event: event()?,
            message: message()?,
            agent: agent()?,
            profile_event: event()?,
            notification_event: event()?,
            notification_message: message()?,
            occurred_at_us: 1_740_000_000_000_000,
            door: Door::Cli,
        };
        let kernel = Kernel::new(facts)?;
        let admission = Admission {
            scope: Scope::Registry,
            actor: Actor::Human(source.owner.clone()),
            session: None,
            generation: 1,
        };
        let deadline = Deadline::new(Duration::from_secs(20), Arc::new(AtomicBool::new(false)))?;
        let mut future = std::pin::pin!(execute(self.clone(), input, admission, kernel, &deadline));
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(Ok(AnyOutput::ImportNode(receipt))) => Ok(receipt.value),
            Poll::Ready(Ok(_)) => Err("unexpected response from history import".into()),
            Poll::Ready(Err(error)) => Err(error.into()),
            Poll::Pending => Err("synchronous fixture unexpectedly suspended".into()),
        }
    }
}

type ResultWithError<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Source {
    root: PathBuf,
    turns: PathBuf,
    owner: HumanId,
    project: ProjectId,
    agent: AgentId,
}

impl Source {
    fn new(fixture: &Fixture) -> ResultWithError<Self> {
        let root = fixture.home.join("source");
        let state = root.join(".stateengine");
        let project = ProjectId::from_parts(1_700_000_000_001, [42; 10])?;
        let log_dir = state.join(project.as_str()).join("RawLogs");
        fs::create_dir_all(&log_dir)?;
        let repo = root.join("repo");
        fs::create_dir(&repo)?;
        let source = Self {
            root,
            turns: log_dir.join("conversations.jsonl"),
            owner: fixture.owner.clone(),
            project,
            agent: agent()?,
        };
        source.write_registration(&state, &repo)?;
        source.write_ledger(&state)?;
        Ok(source)
    }

    fn write_registration(&self, state: &Path, repo: &Path) -> Check {
        let project = json!({
            "project_id": self.project, "revision": 1, "record_type": "project-registration",
            "owner_human_id": self.owner, "repo_root": repo, "name": "Imported project",
            "schema_version": 1, "ts": "2024-01-10T09:00:00.000Z",
        });
        fs::write(state.join("projects.jsonl"), format!("{project}\n"))?;
        let owner = json!({
            "record_type": "human-minted", "schema_version": 1, "human_id": self.owner,
            "display_name": "Source owner", "created_at": "2024-01-09T09:00:00.000Z",
        });
        fs::write(state.join("humans.jsonl"), format!("{owner}\n"))?;
        Ok(())
    }

    fn write_ledger(&self, state: &Path) -> Check {
        let text = self.project.as_str();
        let slug = text.to_ascii_lowercase().replace('_', "-");
        let hash = se_types::hex_lower(&Sha256::digest(text));
        let floor = state.join(format!(
            "{}-{}",
            slug.chars().take(40).collect::<String>(),
            &hash[..16]
        ));
        fs::create_dir(&floor)?;
        let entry = json!({
            "schema_version": 1, "seq": 1, "txn_id": "fixture-first",
            "ts": "2024-01-11T10:00:00.000Z",
            "events": [{
                "type": "agent.created", "agent_id": self.agent, "agent_name": "Imported agent",
                "agent_role": "tester", "actor_type": "human", "actor_id": self.owner,
                "created_by": self.owner, "owner_human_id": self.owner,
                "origin_model": "fixture-model", "description": "fixture agent",
                "permissions": {"can_create": false},
            }],
        });
        fs::write(floor.join("events.jsonl"), format!("{entry}\n"))?;
        Ok(())
    }

    fn turn(&self, turn: &str, session: &SessionId, provider: &str, native_ref: &str) -> Value {
        json!({
            "schema_version": 3, "project_id": self.project, "agent_id": self.agent,
            "session_id": session, "source_cli": provider, "session": {"session_id": native_ref},
            "turn_id": turn, "ts": "2024-02-29T12:34:56.123456Z",
            "user": {"content": "What did we save?"},
            "assistant": {"content": "The original exchange."},
        })
    }
}

fn turns(
    receipt: &ImportReceipt,
) -> ResultWithError<&se_core::ops::store_import::ImportFamilyReceipt> {
    receipt
        .families
        .iter()
        .find(|family| family.family == "turns")
        .ok_or_else(|| format!("missing turns family: {:?}", receipt.families).into())
}

#[test]
fn imports_claude_and_codex_around_corrupt_rows_and_retains_resume_facts() -> Check {
    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let claude = SessionId::from_parts(1_700_000_000_001, [51; 10])?;
    let codex = SessionId::from_parts(1_700_000_000_002, [52; 10])?;
    let claude_turn = source.turn(
        "claude-first",
        &claude,
        "claude-code",
        "00000000-0000-4000-8000-000000000001",
    );
    let codex_turn = source.turn("codex-last", &codex, "codex", "noncanonical-native-id");
    let bytes = format!("{claude_turn}\n{{malformed\n{codex_turn}\n");
    fs::write(&source.turns, &bytes)?;

    let receipt = store.import(&source, "mixed-conversations")?;
    assert!(!receipt.complete);
    assert!(receipt.originals_retained);
    let family = turns(&receipt)?;
    assert_eq!((family.read, family.imported, family.unreadable), (3, 2, 1));
    let claude_resume = receipt
        .resume
        .iter()
        .find(|fact| fact.session == claude.as_str())
        .ok_or("missing Claude resume fact")?;
    assert_eq!(claude_resume.provider, "claude");
    assert_eq!(
        claude_resume.native_reference.as_deref(),
        Some("00000000-0000-4000-8000-000000000001")
    );
    let codex_resume = receipt
        .resume
        .iter()
        .find(|fact| fact.session == codex.as_str())
        .ok_or("missing Codex resume fact")?;
    assert_eq!(codex_resume.provider, "codex");
    assert_eq!(codex_resume.state, "unsupported");
    assert!(codex_resume.native_reference.is_none());
    store.snapshot(
        &fixture.admission(
            Scope::Project(source.project.clone()),
            Actor::Human(source.owner.clone()),
        ),
        Box::new(|snap: &mut SqliteSnapshot| {
            for (session_id, expected_provider) in [
                (claude.clone(), Provider::Claude),
                (codex.clone(), Provider::Codex),
            ] {
                let Read::Present { value } =
                    snap.session(session_id).map_err(|e| store_error(&e))?
                else {
                    return Err(SeError::invalid("session", "imported session present"));
                };
                let prepared = value.original.as_deref().unwrap_or(&value.current);
                let EventBody::SessionPrepared {
                    provider, harness, ..
                } = &prepared.body
                else {
                    return Err(SeError::invalid("session", "imported SessionPrepared"));
                };
                assert_eq!(*provider, expected_provider);
                assert_eq!(*harness, SessionHarness::Recorded(None));
            }
            Ok(())
        }),
    )?;
    assert_eq!(fs::read_to_string(&source.turns)?, bytes);
    Store::finish(store)
}

#[test]
fn conversation_import_rejects_negative_overflow_and_invalid_calendar_timestamps() -> Check {
    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let session = SessionId::from_parts(1_700_000_000_001, [53; 10])?;
    let mut lines = String::new();
    for (index, timestamp) in [
        "1969-12-31T23:59:59.999999Z",
        "1970-01-01T00:00:00.-001Z",
        "+999999-12-31T23:59:59Z",
        "2100-02-29T00:00:00Z",
        "1970-01-01T00:00:00.0000001Z",
        "1970-01-01T00:00:00Z",
    ]
    .into_iter()
    .enumerate()
    {
        let mut turn = source.turn(
            &format!("turn-{index}"),
            &session,
            "codex",
            "00000000-0000-4000-8000-000000000001",
        );
        turn["ts"] = json!(timestamp);
        lines.push_str(&turn.to_string());
        lines.push('\n');
    }
    fs::write(&source.turns, lines)?;
    let receipt = store.import(&source, "timestamp-boundaries")?;
    let family = turns(&receipt)?;
    assert_eq!((family.read, family.imported, family.unreadable), (6, 1, 5));
    assert_eq!(receipt.resume.len(), 1);
    Store::finish(store)
}

#[test]
fn same_exchange_and_repeated_source_keep_one_imported_exchange() -> Check {
    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let session = SessionId::from_parts(1_700_000_000_001, [54; 10])?;
    let turn = source.turn(
        "repeated",
        &session,
        "claude",
        "00000000-0000-4000-8000-000000000001",
    );
    let bytes = format!("{turn}\n{turn}\n");
    fs::write(&source.turns, &bytes)?;
    let first = store.import(&source, "first-copy")?;
    let family = turns(&first)?;
    assert_eq!((family.read, family.imported, family.duplicate), (2, 1, 1));
    assert_eq!(first.resume.len(), 1);

    let again = store.import(&source, "reopened-copy")?;
    assert_eq!(again.import_id, first.import_id);
    let family = turns(&again)?;
    assert_eq!((family.read, family.imported, family.duplicate), (2, 1, 1));
    assert_eq!(fs::read_to_string(&source.turns)?, bytes);
    Store::finish(store)
}

impl Store {
    fn history(&self, source: &Source) -> ResultWithError<Vec<StoredEvent>> {
        let reader = present(SqliteFactory::open_reader(&self.options)?)?;
        let admission = Admission {
            actor: Actor::Human(source.owner.clone()),
            scope: Scope::Project(source.project.clone()),
            session: None,
            generation: 1,
        };
        let mut snapshot = reader.snapshot(se_core::admission::read_scope(&admission))?;
        let query = HistoryQuery {
            agent: None,
            session: None,
            kinds: Vec::new(),
            families: Vec::new(),
            transcript: TranscriptFilter::All,
            since: None,
            direction: HistoryDirection::OldestFirst,
        };
        let page = snapshot.history(query, fixture::budget(100, 1024 * 1024, None)?)?;
        assert!(page.next().is_none());
        snapshot.close()?;
        Ok(page.items().to_vec())
    }
}

#[test]
fn stored_exchange_keeps_role_provider_text_and_exact_leap_day_time() -> Check {
    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let session = SessionId::from_parts(1_700_000_000_001, [55; 10])?;
    let mut turn = source.turn(
        "attributed",
        &session,
        "codex",
        "00000000-0000-4000-8000-000000000001",
    );
    turn["user"]["content"] = json!("Preserve spacing\n and Unicode 🐚");
    turn["assistant"]["content"] = json!("Exact transcript");
    turn["assistant"]["reasoning_content"] = json!("Retained historical metadata");
    fs::write(&source.turns, format!("{turn}\n"))?;
    let receipt = store.import(&source, "exact-exchange")?;
    assert_eq!(turns(&receipt)?.imported, 1);

    let history = store.history(&source)?;
    let retained: Vec<_> = history
        .iter()
        .filter_map(|entry| match &entry.body {
            EventBody::SessionTurn {
                session,
                provider,
                agent,
                role,
                text,
                evidence,
                ..
            } => Some((entry, session, provider, agent, role, text, evidence)),
            _ => None,
        })
        .collect();
    assert_eq!(retained.len(), 2);
    for ((entry, saved_session, provider, agent, role, text, evidence), (want_role, want_text)) in
        retained.into_iter().zip([
            (Role::User, "Preserve spacing\n and Unicode 🐚"),
            (Role::Assistant, "Exact transcript"),
        ])
    {
        assert_eq!(entry.header.occurred_at_us, 1_709_210_096_123_456);
        assert_eq!(entry.header.door, Door::Import);
        assert_eq!(*saved_session, session);
        assert_eq!(*provider, Provider::Codex);
        assert_eq!(*agent, source.agent);
        assert_eq!(*role, want_role);
        assert!(matches!(text, StoredText::Present(found) if found == want_text));
        assert_eq!(evidence.offset, 0);
        let original = fs::read(&source.turns)?;
        assert_eq!(evidence.length, original.len() as u64);
        assert_eq!(evidence.sha256, Some(Sha256::digest(original).into()));
        assert!(entry.header.cause.is_some());
    }

    let lifecycle: Vec<_> = history
        .iter()
        .filter(|entry| {
            matches!(&entry.body,
            EventBody::SessionPrepared { session: id, .. } |
            EventBody::SessionEnded { session: id, .. } if id == &session)
        })
        .collect();
    assert_eq!(lifecycle.len(), 2);
    assert!(matches!(&lifecycle[1].body, EventBody::SessionEnded { .. }));
    Store::finish(store)
}

#[test]
fn retrying_after_append_adds_only_the_new_exchange_to_the_existing_run() -> Check {
    use std::io::Write;

    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let session = SessionId::from_parts(1_700_000_000_001, [56; 10])?;
    let reference = "00000000-0000-4000-8000-000000000001";
    let first = source.turn("before", &session, "claude", reference);
    fs::write(&source.turns, format!("{first}\n"))?;
    let original = store.import(&source, "before-append")?;
    assert_eq!(turns(&original)?.imported, 1);
    let original_events = store.history(&source)?;

    let second = source.turn("after", &session, "claude", reference);
    let mut log = fs::OpenOptions::new().append(true).open(&source.turns)?;
    writeln!(log, "{second}")?;
    drop(log);
    let resumed = store.import(&source, "after-append")?;
    assert_eq!(original.import_id, resumed.import_id);
    assert_eq!(turns(&resumed)?.imported, 2);
    let history = store.history(&source)?;
    assert!(
        history
            .iter()
            .zip(&original_events)
            .all(|(now, old)| now.header.event == old.header.event)
    );
    let turns: Vec<_> = history
        .iter()
        .filter(|entry| matches!(&entry.body, EventBody::SessionTurn { .. }))
        .collect();
    assert_eq!(turns.len(), 4);
    let ids: Vec<_> = turns.iter().map(|entry| &entry.header.event).collect();
    assert_eq!(
        ids.iter().collect::<std::collections::BTreeSet<_>>().len(),
        4
    );
    Store::finish(store)
}

#[test]
fn checkpoint_refuses_a_changed_prefix_without_rewriting_previous_turns() -> Check {
    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let session = SessionId::from_parts(1_700_000_000_001, [57; 10])?;
    let mut turn = source.turn(
        "original",
        &session,
        "codex",
        "00000000-0000-4000-8000-000000000001",
    );
    fs::write(&source.turns, format!("{turn}\n"))?;
    let first = store.import(&source, "original-log")?;
    assert_eq!(turns(&first)?.imported, 1);
    let snapshot = store.history(&source)?;

    turn["user"]["content"] = json!("Different previously consumed bytes");
    let modified = format!("{turn}\n");
    fs::write(&source.turns, &modified)?;
    let changed = store.import(&source, "changed-log")?;
    assert!(!changed.complete);
    let refusal = turns(&changed)?;
    assert_eq!(refusal.state, "unreadable");
    assert!(
        refusal
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("prefix changed"))
    );
    assert_eq!(fs::read_to_string(&source.turns)?, modified);
    let history = store.history(&source)?;

    let saved = |entries: Vec<StoredEvent>| {
        entries
            .into_iter()
            .filter(|entry| matches!(&entry.body, EventBody::SessionTurn { .. }))
            .map(|entry| entry.header.event)
            .collect::<Vec<_>>()
    };
    assert_eq!(saved(history), saved(snapshot));
    Store::finish(store)
}

#[test]
fn oversized_and_torn_rows_preserve_later_complete_exchange_and_report_omissions() -> Check {
    use std::io::Write;

    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let session = SessionId::from_parts(1_700_000_000_001, [58; 10])?;
    let valid = source.turn(
        "kept",
        &session,
        "claude",
        "00000000-0000-4000-8000-000000000001",
    );
    let mut file = fs::File::create(&source.turns)?;
    file.write_all(&vec![b' '; 1024 * 1024])?;
    writeln!(file)?;
    file.write_all(b"\xff\n")?;
    writeln!(file, "{valid}")?;
    file.write_all(b"{\"schema_version\":")?;
    drop(file);

    let receipt = store.import(&source, "corrupt-turn-lines")?;
    let family = turns(&receipt)?;
    assert_eq!((family.read, family.imported, family.unreadable), (4, 1, 3));
    assert!(!receipt.complete);
    let history = store.history(&source)?;
    assert_eq!(
        history
            .iter()
            .filter(|entry| matches!(&entry.body, EventBody::SessionTurn { .. }))
            .count(),
        2
    );
    let unreadable = history
        .iter()
        .filter(|entry| matches!(&entry.body, EventBody::ImportUnreadable { .. }))
        .count();
    assert_eq!(unreadable, 3);
    Store::finish(store)
}

#[test]
fn empty_exchange_does_not_invent_chat_text_and_later_exchange_can_capture() -> Check {
    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let session = SessionId::from_parts(1_700_000_000_001, [59; 10])?;
    let mut empty = source.turn("empty", &session, "codex", "");
    empty["user"]["content"] = json!("");
    empty["assistant"]["content"] = json!("");
    let mut answer = source.turn("answer", &session, "codex", "");
    answer["user"]["content"] = json!("");
    answer["assistant"]["content"] = json!("One recorded answer");
    fs::write(&source.turns, format!("{empty}\n{answer}\n"))?;

    let receipt = store.import(&source, "empty-exchange")?;
    let family = turns(&receipt)?;
    assert_eq!((family.read, family.imported, family.unreadable), (2, 2, 0));
    assert_eq!(receipt.resume.len(), 1);
    assert_eq!(receipt.resume[0].state, "missing");
    let history = store.history(&source)?;
    let turns: Vec<_> = history
        .iter()
        .filter_map(|entry| match &entry.body {
            EventBody::SessionTurn { role, text, .. } => Some((role, text)),
            _ => None,
        })
        .collect();
    assert_eq!(turns.len(), 1);
    assert!(
        matches!(turns[0], (Role::Assistant, StoredText::Present(text)) if text == "One recorded answer")
    );
    Store::finish(store)
}

#[test]
fn rejected_provider_attribution_cannot_establish_a_session() -> Check {
    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let foreign = ProjectId::from_parts(1_700_000_000_003, [43; 10])?;
    let session = SessionId::from_parts(1_700_000_000_001, [60; 10])?;
    let mut wrong_project = source.turn("wrong-project", &session, "claude", "");
    wrong_project["project_id"] = json!(foreign);
    let mut unattributed = source.turn("unattributed", &session, "claude", "");
    unattributed["attribution"] = json!("unattributed");
    let unknown = source.turn("unknown-provider", &session, "unsupported", "");
    let mut malformed = source.turn("non-text", &session, "codex", "");
    malformed["assistant"]["content"] = json!(["structured", "provider", "object"]);
    let mut unsupported = source.turn("unknown-version", &session, "codex", "");
    unsupported["schema_version"] = json!(2);
    fs::write(
        &source.turns,
        format!("{wrong_project}\n{unattributed}\n{unknown}\n{malformed}\n{unsupported}\n"),
    )?;

    let receipt = store.import(&source, "rejected-attribution")?;
    let family = turns(&receipt)?;
    assert_eq!((family.read, family.imported, family.unreadable), (5, 0, 5));
    assert!(receipt.resume.is_empty());
    assert!(!store.history(&source)?.iter().any(|entry| matches!(
        &entry.body,
        EventBody::SessionPrepared { .. } | EventBody::SessionTurn { .. }
    )));
    Store::finish(store)
}

#[test]
fn duplicate_turn_with_conflicting_source_bytes_does_not_overwrite_the_original() -> Check {
    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let session = SessionId::from_parts(1_700_000_000_001, [61; 10])?;
    let original = source.turn("natural-key", &session, "claude", "");
    let mut conflict = original.clone();
    conflict["assistant"]["content"] = json!("Replacement text");
    let bytes = format!("{original}\n{conflict}\n");
    fs::write(&source.turns, &bytes)?;
    let output = store.import(&source, "duplicate-conflict")?;
    let family = turns(&output)?;
    assert_eq!(
        (
            family.read,
            family.imported,
            family.duplicate,
            family.unreadable
        ),
        (2, 1, 0, 1)
    );
    assert_eq!(fs::read_to_string(&source.turns)?, bytes);

    let history = store.history(&source)?;
    let answers = history
        .iter()
        .filter_map(|entry| match &entry.body {
            EventBody::SessionTurn {
                role: Role::Assistant,
                text: StoredText::Present(value),
                ..
            } => Some(value.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(answers, ["The original exchange."]);
    Store::finish(store)
}

#[test]
fn provider_session_identity_cannot_switch_from_claude_to_codex_mid_log() -> Check {
    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let session = SessionId::from_parts(1_700_000_000_001, [62; 10])?;
    let reference = "00000000-0000-4000-8000-000000000001";
    let original = source.turn("first", &session, "claude", reference);
    let conflicting = source.turn("second", &session, "codex", reference);
    let later = source.turn("third", &session, "claude", reference);
    fs::write(
        &source.turns,
        format!("{original}\n{conflicting}\n{later}\n"),
    )?;

    let receipt = store.import(&source, "immutable-provider")?;
    let family = turns(&receipt)?;
    assert_eq!((family.read, family.imported, family.unreadable), (3, 2, 1));
    assert_eq!(receipt.resume.len(), 1);
    assert_eq!(receipt.resume[0].provider, "claude");
    let history = store.history(&source)?;
    let provider_names: Vec<_> = history
        .iter()
        .filter_map(|entry| match &entry.body {
            EventBody::SessionTurn { provider, .. } => Some(*provider),
            _ => None,
        })
        .collect();
    assert_eq!(provider_names, vec![Provider::Claude; 4]);
    Store::finish(store)
}

#[test]
fn import_preserves_both_ends_of_its_supported_calendar() -> Check {
    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let session = SessionId::from_parts(1_700_000_000_001, [63; 10])?;
    let mut epoch = source.turn("epoch", &session, "claude", "");
    epoch["ts"] = json!("1970-01-01T00:00:00.000000Z");
    let mut last = source.turn("calendar-end", &session, "claude", "");
    last["ts"] = json!("9999-12-31T23:59:59.999999Z");
    fs::write(&source.turns, format!("{epoch}\n{last}\n"))?;

    let receipt = store.import(&source, "full-calendar")?;
    assert_eq!(turns(&receipt)?.imported, 2);
    let history = store.history(&source)?;
    let times = history
        .iter()
        .filter_map(|entry| {
            matches!(&entry.body, EventBody::SessionTurn { .. })
                .then_some(entry.header.occurred_at_us)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        times,
        [0, 0, 253_402_300_799_999_999, 253_402_300_799_999_999]
    );
    Store::finish(store)
}

#[test]
fn owner_admission_is_required_even_for_a_native_readable_source() -> Check {
    let fixture = Fixture::new()?;
    let source = Source::new(&fixture)?;
    let store = Store::new(&fixture)?;
    let input = ImportNode {
        from_node: source
            .root
            .to_str()
            .ok_or("non-Unicode fixture path")?
            .into(),
        source_owner: Some(source.owner.clone()),
        human_mappings: Vec::new(),
        idempotency_key: IdempotencyKey::new("denied-at-import-boundary")?,
    };
    let admission = Admission {
        scope: Scope::Project(fixture.project.clone()),
        actor: Actor::Agent(fixture.a.clone()),
        session: None,
        generation: 1,
    };
    let deadline = Deadline::new(Duration::from_secs(5), Arc::new(AtomicBool::new(false)))?;
    let mut future = std::pin::pin!(execute(
        store.clone(),
        input,
        admission,
        Kernel::read_only(),
        &deadline
    ));
    let Poll::Ready(Err(error)) = future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        return Err("non-owner import was not refused".into());
    };
    assert!(error.to_string().contains("owner admission"));
    Ok(())
}
