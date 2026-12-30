//! One command's snapshots on one kept connection: each reads the store anew.
use se_store::*;
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;

/// Every file this process holds open, as the kernel lists it.
#[cfg(target_os = "linux")]
fn open_files() -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir("/proc/self/fd")? {
        match std::fs::read_link(entry?.path()) {
            Ok(file) => files.push(file),
            // Closed since the folder was listed, as the listing's own handle is.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(files)
}
/// Other systems have no such list, so only the answers are compared there.
#[cfg(all(unix, not(target_os = "linux")))]
fn open_files() -> std::io::Result<Vec<std::path::PathBuf>> {
    Ok(Vec::new())
}

/// How often this process holds the fixture's database open, as the kernel
/// lists it. Each fixture has its own folder, so other tests add nothing; a
/// writer in this process would, by delaying SQLite's own closes.
#[cfg(target_os = "linux")]
fn assert_open_handles(f: &Fixture, expected: usize) -> Check {
    let database = f.options.state_directory.join("state.db");
    let open = open_files()?
        .iter()
        .filter(|file| **file == database)
        .count();
    assert_eq!(open, expected, "open handles on {}", database.display());
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn assert_open_handles(_: &Fixture, _: usize) -> Check {
    Ok(())
}

fn profile(agent: &se_types::AgentId, name: &str, expected: Expected) -> EventBody<InputText> {
    EventBody::ProfileSaved {
        agent: agent.clone(),
        profile: Profile {
            provider: Provider::Claude,
            named_profile: name.into(),
            permission: PermissionProfile::WorkspaceWrite,
            provider_settings: Default::default(),
            harness: None,
            model: None,
            effort: None,
            external: false,
        },
        expected,
    }
}

/// What a status row reads for one agent: its profile's name and original
/// name, its note, its unread count and its newest message.
type AgentFacts = (String, Option<String>, Option<String>, u64, Option<String>);

fn facts(
    snapshot: &mut SqliteSnapshot,
    agent: &se_types::AgentId,
) -> Result<AgentFacts, Box<dyn std::error::Error>> {
    let named = |event: &StoredEvent| match &event.body {
        EventBody::ProfileSaved { profile, .. } => Ok(profile.named_profile.clone()),
        _ => Err("a profile head names another event"),
    };
    let saved = present(snapshot.profile(agent.clone())?)?;
    let original = saved.original.as_deref().map(named).transpose()?;
    let note = match snapshot.working_state(agent.clone())? {
        se_types::Read::Present { value } => match value.current.body {
            EventBody::WorkingStateSet {
                text: StoredText::Present(text),
                ..
            } => Some(text),
            _ => return Err("a note head names another event".into()),
        },
        se_types::Read::Absent { .. } => None,
        _ => return Err("a note could not be read".into()),
    };
    let to = Some(Actor::Agent(agent.clone()));
    let unread = snapshot.message_count(query(to.clone(), true))?;
    let newest = MessageQuery {
        direction: MailDirection::NewestFirst,
        ..query(to, false)
    };
    let mail = snapshot.messages(newest, budget(1, 64 * 1024, None)?)?;
    let body = match mail.items().first().map(|message| &message.body) {
        Some(StoredText::Present(text)) => Some(text.clone()),
        Some(StoredText::Erased { .. }) => return Err("no message was erased".into()),
        None => None,
    };
    assert!(!snapshot.principal_retired(agent.clone())?);
    assert!(snapshot.agent_move(agent.clone())?.is_none());
    Ok((named(&saved.current)?, original, note, unread, body))
}

fn note(
    f: &Fixture,
    agent: &se_types::AgentId,
    text: &str,
    expected: Expected,
    key: &str,
) -> Result<AtomicBatch, Box<dyn std::error::Error>> {
    let project = Scope::Project(f.project.clone());
    f.batch(
        f.admission(project, Actor::Agent(agent.clone())),
        Some(request(key)?),
        vec![EventBody::WorkingStateSet {
            agent: agent.clone(),
            text: InputText::Inline(text.into()),
            expected,
        }],
    )
}

/// Give every agent a new profile revision, a new note and one more message.
fn write_round(f: &Fixture, store: &mut SqliteDirect, lease: &Lease, round: u64) -> Check {
    for (index, agent) in [&f.a, &f.b].into_iter().enumerate() {
        let text = format!("round {round} agent {index}");
        let key = |what: &str| request(&format!("{what}-{agent}-{round}"));
        let saved = profile(agent, &text, revision(round)?);
        store.append(
            f.batch(f.owner_project(), Some(key("profile")?), vec![saved])?,
            lease,
        )?;
        let expected = match round {
            1 => Expected::Absent,
            later => revision(later - 1)?,
        };
        store.append(
            note(f, agent, &text, expected, &format!("note-{agent}-{round}"))?,
            lease,
        )?;
        let (from, to) = (Actor::Human(f.owner.clone()), Actor::Agent(agent.clone()));
        let mail = f.send(
            from,
            to,
            message()?,
            &text,
            &format!("mail-{agent}-{round}"),
        )?;
        store.append(mail, lease)?;
    }
    Ok(())
}

/// Protects: statements compiled for one agent answer for every other agent,
/// and after a commit the same connection reads each agent's new facts.
#[test]
fn repeated_agent_reads_follow_every_commit_on_one_connection() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let agents = [&f.a, &f.b];
    for agent in agents {
        let saved = profile(agent, "first", Expected::Absent);
        let key = format!("profile-{agent}");
        store.append(
            f.batch(f.owner_project(), Some(request(&key)?), vec![saved])?,
            &*lease,
        )?;
    }
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
    let reads = reader.reuse_after(&mut snapshot);
    for agent in agents {
        let unwritten = ("first".into(), None, None, 0, None);
        assert_eq!(facts(&mut snapshot, agent)?, unwritten);
    }
    snapshot.close()?;

    for round in 1..=3u64 {
        write_round(&f, &mut store, &lease, round)?;
        let mut snapshot = reads.snapshot(f.scoped(Visibility::Owner))?;
        for (index, agent) in agents.into_iter().enumerate() {
            let text = format!("round {round} agent {index}");
            let written = (
                text.clone(),
                Some("first".into()),
                Some(text.clone()),
                round,
                Some(text),
            );
            assert_eq!(facts(&mut snapshot, agent)?, written);
        }
        snapshot.close()?;
    }

    let helper = agent()?;
    let registered = EventBody::PrincipalRegistered {
        principal: Actor::Agent(helper.clone()),
        kind: PrincipalKind::Agent,
        owner: f.owner.clone(),
        created_by: None,
        name: "Helper".into(),
        role: "helper".into(),
        ephemeral: Some(EphemeralSpec {
            one_shot: true,
            ttl_seconds: 600,
            idle_ttl: false,
            worktree: None,
        }),
        expected: Expected::Absent,
    };
    let retired = EventBody::AgentRetired {
        agent: helper.clone(),
        reason: RetirementReason::Cancelled,
        final_session: None,
    };
    for (body, closed) in [(registered, false), (retired, true)] {
        let key = format!("helper-{closed}");
        store.append(
            f.batch(f.owner_project(), Some(request(&key)?), vec![body])?,
            &*lease,
        )?;
        let mut snapshot = reads.snapshot(f.scoped(Visibility::Owner))?;
        assert_eq!(snapshot.principal_retired(helper.clone())?, closed);
        assert!(!snapshot.principal_retired(f.a.clone())?);
        snapshot.close()?;
    }
    Ok(reads.close()?)
}

/// Protects: successive snapshots share one physical connection, which holds
/// no reader slot between them and is gone once closed.
#[test]
fn successive_snapshots_share_one_connection() -> Check {
    let f = Fixture::new()?;
    let (store, _lease) = f.direct()?;
    store.close()?;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut first = reader.snapshot(f.scoped(Visibility::Owner))?;
    let reads = reader.reuse_after(&mut first);
    first.close()?;
    assert_open_handles(&f, 1)?;
    for _ in 0..3 {
        let next = reads.snapshot(f.scoped(Visibility::Owner))?;
        assert_open_handles(&f, 1)?;
        next.close()?;
    }
    // Both of the reader's slots are free; only the second needs a new open.
    let kept = reads.snapshot(f.scoped(Visibility::Owner))?;
    let cold = reads.snapshot(f.scoped(Visibility::Owner))?;
    assert_open_handles(&f, 2)?;
    let refused = reads.snapshot(f.scoped(Visibility::Owner)).err();
    let refused = refused.ok_or("a third slot was admitted")?;
    assert_eq!(refused.code, StoreErrorCode::Backpressure);
    kept.close()?;
    cold.close()?;
    reads.close()?;
    assert_open_handles(&f, 0)
}

/// Protects: a snapshot already begun never shows a later commit, and the next
/// one on the same connection does.
#[test]
fn a_kept_connection_holds_no_old_snapshot() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut first = reader.snapshot(f.scoped(Visibility::Owner))?;
    let reads = reader.reuse_after(&mut first);
    store.append(f.working("later", Expected::Absent, "later")?, &*lease)?;
    assert!(matches!(
        first.working_state(f.a.clone())?,
        se_types::Read::Absent { .. }
    ));
    first.close()?;

    let mut next = reads.snapshot(f.scoped(Visibility::Owner))?;
    assert_eq!(next.info().head, store.info()?.head);
    present(next.working_state(f.a.clone())?)?;
    next.close()?;
    Ok(reads.close()?)
}

/// What a new snapshot answers: the newest event, or the refusal.
#[cfg(unix)]
type Answer = Result<Option<StorePosition>, (StoreErrorCode, String)>;

/// Answer once from `opened`, which must hold no file that lost its name.
#[cfg(unix)]
fn answer(
    f: &Fixture,
    opened: StoreResult<SqliteSnapshot>,
) -> Result<Answer, Box<dyn std::error::Error>> {
    let snapshot = match opened {
        Ok(snapshot) => snapshot,
        Err(error) => return Ok(Err((error.code, error.cause.clone()))),
    };
    for file in open_files()? {
        let lost = file.starts_with(&f.home) && file.to_string_lossy().ends_with(" (deleted)");
        assert!(!lost, "still reading {}", file.display());
    }
    let head = snapshot.info().head;
    snapshot.close()?;
    Ok(Ok(head))
}

/// When a file changes, for a connection that would be kept.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq)]
enum Moment {
    /// Its first snapshot has opened the files; no one asked to keep it yet.
    BeforeKeeping,
    BeforeClosing,
    Idle,
}

/// Make `change` to each file of a store at each moment, every time with a
/// connection kept for that alone. The next snapshot must answer as an ordinary
/// open does, and not through the kept connection. Returns the answers in file
/// order, which must not depend on the moment.
#[cfg(unix)]
fn answers_after(
    change: fn(&std::path::Path) -> std::io::Result<()>,
) -> Result<[Answer; 3], Box<dyn std::error::Error>> {
    let answer_at = |name: &str, moment| -> Result<Answer, Box<dyn std::error::Error>> {
        let f = Fixture::new()?;
        // As in a command, no other connection of this process is open: SQLite
        // would lend an open the handles it retains beside another one's locks.
        f.direct()?.0.close()?;
        let reader = present(SqliteFactory::open_reader(&f.options)?)?;
        // The first read starts a log, and a connection that did is not kept.
        reader.snapshot(f.scoped(Visibility::Owner))?.close()?;
        let file = f.options.state_directory.join(name);
        assert!(std::fs::symlink_metadata(&file)?.is_file());
        let change_at = |now| if now == moment { change(&file) } else { Ok(()) };
        let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
        change_at(Moment::BeforeKeeping)?;
        let reads = reader.reuse_after(&mut snapshot);
        change_at(Moment::BeforeClosing)?;
        snapshot.close()?;
        if moment == Moment::Idle {
            assert_open_handles(&f, 1)?;
        }
        change_at(Moment::Idle)?;
        let kept = answer(&f, reads.snapshot(f.scoped(Visibility::Owner)))?;
        reads.close()?;
        let ordinary = answer(&f, reader.snapshot(f.scoped(Visibility::Owner)))?;
        assert_eq!(kept, ordinary, "{name} {moment:?}");
        Ok(kept)
    };
    let answer_for = |name: &str| -> Result<Answer, Box<dyn std::error::Error>> {
        let idle = answer_at(name, Moment::Idle)?;
        for moment in [Moment::BeforeKeeping, Moment::BeforeClosing] {
            let same = answer_at(name, moment)?.is_ok() == idle.is_ok();
            assert!(same, "{name} {moment:?}");
        }
        Ok(idle)
    };
    Ok([
        answer_for("state.db")?,
        answer_for("state.db-wal")?,
        answer_for("state.db-shm")?,
    ])
}

/// Protects: a deleted store, log or log index is never read any further.
#[cfg(unix)]
#[test]
fn a_deleted_file_ends_reuse() -> Check {
    let [database, _, _] = answers_after(|file| std::fs::remove_file(file))?;
    assert!(database.is_err(), "{database:?}");
    Ok(())
}

/// Protects: a readable file under the same name is still another file.
#[cfg(unix)]
#[test]
fn a_replaced_file_ends_reuse() -> Check {
    let [database, _, _] = answers_after(|file| {
        let copy = file.with_file_name("copy");
        std::fs::copy(file, &copy)?;
        std::fs::rename(copy, file)
    })?;
    assert!(database.is_err(), "{database:?}");
    Ok(())
}

/// Protects: a link to nothing is not an absent file.
#[cfg(unix)]
#[test]
fn a_dangling_link_ends_reuse() -> Check {
    let [database, _, _] = answers_after(|file| {
        std::fs::remove_file(file)?;
        std::os::unix::fs::symlink("nowhere", file)
    })?;
    assert!(database.is_err(), "{database:?}");
    Ok(())
}

/// Protects: an open handle outlives the permission to open the file again.
#[cfg(unix)]
#[test]
fn an_unreadable_file_ends_reuse() -> Check {
    fn forbid(file: &std::path::Path) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o000))
    }
    let f = Fixture::new()?;
    let probe = f.home.join("probe");
    std::fs::write(&probe, "")?;
    forbid(&probe)?;
    if std::fs::File::open(&probe).is_ok() {
        // A privileged user reads any mode, through either connection.
        return Ok(());
    }
    let answers = answers_after(forbid)?;
    assert!(answers.iter().all(Result::is_err), "{answers:?}");
    Ok(())
}

/// Leave the store without a log, as a completed stop does.
fn settle(f: &Fixture) -> Check {
    let settled = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
    settled.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    settled.close().map_err(|(_, error)| error)?;
    let state = &f.options.state_directory;
    assert!(
        SqliteFactory::sidecars_absent(state),
        "the log was not settled"
    );
    Ok(())
}

/// Protects: a connection is kept only if the files were the same before and
/// after it opened them. Here its own open starts the log; the next one finds
/// that log already there.
#[test]
fn a_file_that_changes_during_the_open_prevents_reuse() -> Check {
    let f = Fixture::new()?;
    f.direct()?.0.close()?;
    settle(&f)?;
    let (reader, phase) = present(SqliteFactory::open_reader_with_phase(&f.options)?)?;
    assert!(!SqliteFactory::sidecars_absent(&f.options.state_directory));
    let mut snapshot = phase.into_snapshot(f.scoped(Visibility::Owner))?;
    let reads = reader.reuse_after(&mut snapshot);
    snapshot.close()?;
    assert_open_handles(&f, 0)?;
    reads.snapshot(f.scoped(Visibility::Owner))?.close()?;
    assert_open_handles(&f, 1)?;
    reads.close()?;
    assert_open_handles(&f, 0)
}

/// Protects: a connection opened as immutable, which never looks for a log, is
/// not kept once a writer has started one.
#[test]
fn a_new_log_ends_reuse_of_an_immutable_connection() -> Check {
    let f = Fixture::new()?;
    let (store, lease) = f.direct()?;
    store.close()?;
    settle(&f)?;
    let state = &f.options.state_directory;

    let opened = SqliteFactory::open_immutable_reader_with_phase(&f.options)?;
    let (reader, phase) = present(opened)?;
    let mut snapshot = phase.into_snapshot(f.scoped(Visibility::Owner))?;
    let reads = reader.reuse_after(&mut snapshot);
    snapshot.close()?;
    assert!(
        SqliteFactory::sidecars_absent(state),
        "the read was not immutable"
    );

    let mut store = present(SqliteFactory::open_direct(&f.options, &*lease)?)?;
    store.append(f.working("later", Expected::Absent, "later")?, &*lease)?;
    let mut next = reads.snapshot(f.scoped(Visibility::Owner))?;
    assert_eq!(next.info().head, store.info()?.head);
    present(next.working_state(f.a.clone())?)?;
    next.close()?;
    Ok(reads.close()?)
}

/// Protects: a reader never serves another reader's store, even when handed
/// that reader's snapshot, and leaves its connection to close as usual.
#[test]
fn a_reader_keeps_only_its_own_connection() -> Check {
    let (a, b) = (Fixture::new()?, Fixture::new()?);
    for f in [&a, &b] {
        f.direct()?.0.close()?;
    }
    let reader_a = present(SqliteFactory::open_reader(&a.options)?)?;
    let reader_b = present(SqliteFactory::open_reader(&b.options)?)?;
    let mut snapshot = reader_a.snapshot(a.scoped(Visibility::Owner))?;
    let reads = reader_b.reuse_after(&mut snapshot);
    assert_eq!(snapshot.info().id, a.store);
    snapshot.close()?;
    assert_open_handles(&a, 0)?;
    for _ in 0..2 {
        let mut snapshot = reads.snapshot(b.scoped(Visibility::Owner))?;
        assert_eq!(snapshot.info().id, b.store);
        present(snapshot.project(b.project.clone())?)?;
        snapshot.close()?;
    }
    assert_open_handles(&b, 1)?;
    reads.close()?;

    // Two readers of one store are still two readers.
    let other = present(SqliteFactory::open_reader(&b.options)?)?;
    let mut snapshot = other.snapshot(b.scoped(Visibility::Owner))?;
    let foreign = reader_b.reuse_after(&mut snapshot);
    snapshot.close()?;
    assert_open_handles(&b, 0)?;
    Ok(foreign.close()?)
}
