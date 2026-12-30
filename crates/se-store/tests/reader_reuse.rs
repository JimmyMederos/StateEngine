//! One command's snapshots on one kept connection: each reads the store anew.
use se_store::*;
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;

/// How often this process holds the fixture's database open, as the kernel
/// lists it. Each fixture has its own folder, so other tests add nothing; a
/// writer in this process would, by delaying SQLite's own closes.
#[cfg(target_os = "linux")]
fn assert_open_handles(f: &Fixture, expected: usize) -> Check {
    let database = f.options.state_directory.join("state.db");
    let open = std::fs::read_dir("/proc/self/fd")?
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter(|target| *target == database)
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

/// Make `change` to a store whose reader kept a connection for this alone, and
/// require the refusal an ordinary open gives, never a read past the change.
#[cfg(unix)]
fn assert_refused_like_an_ordinary_open(change: impl FnOnce(&std::path::Path) -> Check) -> Check {
    let f = Fixture::new()?;
    // As in a command, no other connection of this process is open: SQLite would
    // lend a new open the handles it retains beside another connection's locks.
    f.direct()?.0.close()?;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
    let reads = reader.reuse_after(&mut snapshot);
    snapshot.close()?;
    change(&f.options.state_directory.join("state.db"))?;
    let kept = reads.snapshot(f.scoped(Visibility::Owner)).err();
    let cold = reader.snapshot(f.scoped(Visibility::Owner)).err();
    let cold = cold.ok_or("the ordinary open was not refused")?;
    let kept = kept.ok_or("the kept connection read past the change")?;
    assert_eq!((kept.code, &kept.cause), (cold.code, &cold.cause));
    Ok(reads.close()?)
}

#[cfg(unix)]
#[test]
fn a_deleted_store_is_refused_like_an_ordinary_open() -> Check {
    assert_refused_like_an_ordinary_open(|database| Ok(std::fs::remove_file(database)?))
}

#[cfg(unix)]
#[test]
fn a_replaced_store_is_refused_like_an_ordinary_open() -> Check {
    assert_refused_like_an_ordinary_open(|database| {
        let copy = database.with_file_name("copy.db");
        std::fs::copy(database, &copy)?;
        Ok(std::fs::rename(copy, database)?)
    })
}

/// Protects: an open handle outlives the permission to open the file again.
#[cfg(unix)]
#[test]
fn an_unreadable_store_is_refused_like_an_ordinary_open() -> Check {
    use std::os::unix::fs::PermissionsExt;
    let probe = Fixture::new()?;
    let probe = probe.options.state_directory.join("probe");
    std::fs::write(&probe, "")?;
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o000))?;
    if std::fs::File::open(&probe).is_ok() {
        // A privileged user reads any mode, through either connection.
        return Ok(());
    }
    for name in ["state.db", "state.db-wal"] {
        assert_refused_like_an_ordinary_open(|database| {
            let file = database.with_file_name(name);
            Ok(std::fs::set_permissions(
                file,
                std::fs::Permissions::from_mode(0o000),
            )?)
        })
        .map_err(|error| format!("{name}: {error}"))?;
    }
    Ok(())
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
