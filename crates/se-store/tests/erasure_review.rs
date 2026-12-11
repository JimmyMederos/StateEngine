//! Reviewer judge: forgetting one message removes its bytes from every file the
//! store owns, keeps the neighbouring message, and refuses a mismatched approval.
use se_store::*;
use std::time::{Duration, Instant};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[allow(dead_code)]
#[path = "support/host_fixture.rs"]
mod native_host;
use native_host::{host, options, wait_until};

const FORGOTTEN: &str = "forget-me-7f3a9c2e-synthetic-private-text";
const KEPT: &str = "keep-me-41d8b6aa-synthetic-neighbour-text";
const BUDGET: Duration = Duration::from_secs(60);

/// Reads one owned file. Windows refuses reads of the lease file and SQLite's
/// shared-memory index while they are locked (ERROR_LOCK_VIOLATION); neither
/// holds message text, so only those two may be skipped, and only for that error.
fn read_owned(path: &std::path::Path) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error)
            if cfg!(windows)
                && error.raw_os_error() == Some(33)
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name == "runtime.lock" || name.ends_with("-shm")) =>
        {
            Ok(None)
        }
        Err(error) => Err(format!("{}: {error}", path.display()).into()),
    }
}
/// The backup copies holding the text; backups do not change underneath a scan.
fn backup_copies(files: &[String]) -> Vec<String> {
    files
        .iter()
        .filter(|path| path.contains("backups"))
        .cloned()
        .collect()
}
/// Whether the live database or its WAL holds the text. One scan reads the
/// database and its WAL one after the other, and a background checkpoint can move
/// the text from the WAL into the database between those two reads, so a scan
/// that misses it is repeated for a bounded time before concluding it is gone.
fn live_holds(home: &std::path::Path, needle: &[u8]) -> Result<bool, Box<dyn std::error::Error>> {
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        let live = files_holding(home, needle)?
            .iter()
            .any(|path| path.ends_with("state.db") || path.ends_with("state.db-wal"));
        if live || Instant::now() >= end {
            return Ok(live);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
fn files_holding(
    root: &std::path::Path,
    needle: &[u8],
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut hits = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file()
                && read_owned(&entry.path())?
                    .is_some_and(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
            {
                hits.push(entry.path().display().to_string());
            }
        }
    }
    hits.sort();
    Ok(hits)
}

#[test]
fn forget_erases_one_body_from_database_log_and_backups() -> Check {
    let f = Fixture::new()?;
    let Running {
        writer,
        client,
        lease,
    } = serve(&f)?;
    let owner = Actor::Human(f.owner.clone());
    let agent = Actor::Agent(f.a.clone());
    let deadline = || Instant::now() + BUDGET;
    let forgotten = wait_until(
        client.submit(f.send(owner.clone(), agent.clone(), message()?, FORGOTTEN, "gone")?)?,
        deadline(),
    )??;
    let kept = wait_until(
        client.submit(f.send(owner.clone(), agent, message()?, KEPT, "kept")?)?,
        deadline(),
    )??;
    assert_eq!(forgotten.state, CommitState::Committed);
    assert_eq!(kept.state, CommitState::Committed);
    drop(SqliteFactory::backup(
        &f.options,
        lease.clone(),
        writer.backup_context(),
        BUDGET,
    )?);
    let home = f.options.state_directory.clone();
    let before = files_holding(&home, FORGOTTEN.as_bytes())?;
    assert!(
        before.iter().any(|p| p.contains("backups")),
        "positive control: a pre-erasure backup holds the text in the clear: {before:?}"
    );

    let plan = wait_until(
        client.erasure_plan(vec![forgotten.primary_event.clone()])?,
        deadline(),
    )??;
    assert!(
        !plan.owned_generations.is_empty(),
        "the plan names the backup"
    );
    assert_eq!(plan.targets.len(), 1);

    let request_key = se_types::IdempotencyKey::new("forget")?;
    let approval = |incarnation| ErasureApproval {
        erasure: plan.id,
        owner: f.owner.clone(),
        request_key: request_key.clone(),
        expected_incarnation: incarnation,
        buffer_witnesses: vec![],
        accept_named_residuals: true,
    };
    let refused = wait_until(client.erase(plan.clone(), approval(99))?, deadline())?;
    assert!(refused.is_err(), "a stale incarnation is refused");
    assert_eq!(
        backup_copies(&files_holding(&home, FORGOTTEN.as_bytes())?),
        backup_copies(&before),
        "a refused approval keeps every backup copy"
    );
    assert!(
        live_holds(&home, FORGOTTEN.as_bytes())?,
        "a refused approval erased the live text"
    );
    let unconfirmed = ErasureApproval {
        accept_named_residuals: false,
        ..approval(1)
    };
    if !plan.residuals.is_empty() {
        let refused = wait_until(client.erase(plan.clone(), unconfirmed)?, deadline())?;
        assert!(refused.is_err(), "named residuals need explicit acceptance");
    }

    let report = wait_until(client.erase(plan.clone(), approval(1))?, deadline())??;
    assert!(report.cleanup_complete, "cleanup completed: {report:?}");
    assert!(report.completed_event.is_some());
    assert_eq!(
        files_holding(&home, FORGOTTEN.as_bytes())?,
        Vec::<String>::new(),
        "while the writer still runs, no owned file keeps the forgotten text"
    );
    // The forgotten event alone replans the same erasure, which reports its completion.
    let alone = vec![forgotten.primary_event.clone()];
    let alone = wait_until(client.erasure_plan(alone)?, deadline())??;
    let again = wait_until(client.erase(alone, approval(1))?, deadline())??;
    assert_eq!(again.completed_event, report.completed_event);
    let both = vec![forgotten.primary_event.clone(), kept.primary_event.clone()];
    let replan = wait_until(client.erasure_plan(both)?, deadline())?;
    assert!(replan.is_err(), "a forgotten body cannot be planned again");

    drop(wait_until(writer.drain(BUDGET), deadline())??);
    drop(lease);
    assert_eq!(
        files_holding(&home, FORGOTTEN.as_bytes())?,
        Vec::<String>::new(),
        "no owned file keeps the forgotten text"
    );
    assert!(
        !files_holding(&home, KEPT.as_bytes())?.is_empty(),
        "the neighbouring message survives"
    );
    Ok(())
}

struct Running {
    writer: <SqliteHost as HostStore>::Writer,
    client: SqliteClient,
    lease: std::sync::Arc<Lease>,
}
fn serve(f: &Fixture) -> Result<Running, Box<dyn std::error::Error>> {
    let (h, lease) = host(f)?;
    drop(h);
    drop(lease);
    let lease = Lease::acquire_with_backup_ports(
        &f.options.state_directory,
        LeaseMode::Host,
        Some(f.store.clone()),
        true,
    )?;
    let h = present(SqliteFactory::open_host(&f.options, &*lease)?)?;
    let writer = h.start_writer(options(256)?, lease.clone())?;
    Ok(Running {
        client: writer.client(),
        writer,
        lease,
    })
}
impl Running {
    fn wait<T>(
        &self,
        completion: impl std::future::Future<Output = T>,
    ) -> Result<T, Box<dyn std::error::Error>> {
        wait_until(completion, Instant::now() + BUDGET)
    }
    fn send(
        &self,
        f: &Fixture,
        text: &str,
        key: &str,
    ) -> Result<se_types::EventId, Box<dyn std::error::Error>> {
        let (from, to) = (Actor::Human(f.owner.clone()), Actor::Agent(f.a.clone()));
        let batch = f.send(from, to, message()?, text, key)?;
        Ok(self.wait(self.client.submit(batch)?)??.primary_event)
    }
    fn plan(&self, event: &se_types::EventId) -> Result<ErasurePlan, Box<dyn std::error::Error>> {
        Ok(self.wait(self.client.erasure_plan(vec![event.clone()])?)??)
    }
    fn erase(
        &self,
        plan: &ErasurePlan,
        owner: &se_types::HumanId,
        key: &str,
    ) -> Result<StoreResult<ErasureReport>, Box<dyn std::error::Error>> {
        let approval = ErasureApproval {
            erasure: plan.id,
            owner: owner.clone(),
            request_key: se_types::IdempotencyKey::new(key)?,
            expected_incarnation: 1,
            buffer_witnesses: vec![],
            accept_named_residuals: true,
        };
        self.wait(self.client.erase(plan.clone(), approval)?)
    }
}
fn refusal<T>(result: StoreResult<T>) -> Result<StoreError, Box<dyn std::error::Error>> {
    match result {
        Ok(_) => Err("expected a refusal".into()),
        Err(error) => Ok(*error),
    }
}

/// Protects: an owner key forgets only the events it was first used for. Another
/// target is refused with its body intact, and the first one replays.
#[test]
fn a_reused_key_never_forgets_another_event() -> Check {
    let f = Fixture::new()?;
    let r = serve(&f)?;
    let first = r.send(&f, FORGOTTEN, "gone")?;
    let second = r.send(&f, KEPT, "kept")?;
    let plan = r.plan(&first)?;
    let done = r.erase(&plan, &f.owner, "K")??;
    assert!(done.cleanup_complete, "cleanup completed: {done:?}");

    let other = r.plan(&second)?;
    let refused = refusal(r.erase(&other, &f.owner, "K")?)?;
    assert_eq!(refused.code, StoreErrorCode::IdempotencyKeyReused);
    let StoreDetail::Request { original_event, .. } = refused.detail else {
        return Err("the refusal names no original request".into());
    };
    assert!(original_event.is_some());
    let keyed = r.client.erasure_plan_keyed(
        vec![second.clone()],
        f.owner.clone(),
        se_types::IdempotencyKey::new("K")?,
    )?;
    assert_eq!(
        refusal(r.wait(keyed)?)?.code,
        StoreErrorCode::IdempotencyKeyReused,
        "planning refuses a key its confirmation could not use"
    );
    let keyed = r.client.erasure_plan_keyed(
        vec![second.clone()],
        f.owner.clone(),
        se_types::IdempotencyKey::new("kept")?,
    )?;
    assert_eq!(
        refusal(r.wait(keyed)?)?.code,
        StoreErrorCode::IdempotencyKeyReused,
        "planning refuses an ordinary operation's key"
    );
    let refused = refusal(r.erase(&other, &f.owner, "kept")?)?;
    assert_eq!(
        refused.code,
        StoreErrorCode::IdempotencyKeyReused,
        "a key that sent a message forgets nothing"
    );
    assert!(
        live_holds(&f.options.state_directory, KEPT.as_bytes())?,
        "a refused erasure leaves the body intact"
    );

    let again = r.erase(&r.plan(&first)?, &f.owner, "K")??;
    assert_eq!(again.completed_event, done.completed_event);
    let forgotten = r.erase(&r.plan(&second)?, &f.owner, "K2")??;
    assert!(
        forgotten.cleanup_complete,
        "a new key forgets: {forgotten:?}"
    );
    drop(wait_until(
        r.writer.drain(BUDGET),
        Instant::now() + BUDGET,
    )??);
    Ok(())
}

/// Protects: erasure facts come only from the owner's own erasure. Neither the
/// owner nor an agent can append one directly, and another human cannot forget.
#[test]
fn only_the_owners_erasure_records_erasure_facts() -> Check {
    let f = Fixture::new()?;
    let r = serve(&f)?;
    let target = r.send(&f, KEPT, "kept")?;
    let plan = r.plan(&target)?;
    let by = f.owner.clone();
    let (erasure, original_bytes) = (plan.id, KEPT.len() as u64);
    let facts = || {
        [
            EventBody::ErasureRequested {
                erasure,
                targets: plan.targets.clone(),
                residuals: vec![],
                generations: Some(vec![]),
            },
            EventBody::TurnErased {
                target: target.clone(),
                erasure,
                original_bytes,
                by: by.clone(),
            },
            EventBody::MessageErased {
                target: target.clone(),
                erasure,
                original_bytes,
                by: by.clone(),
            },
            EventBody::ErasureCompleted {
                erasure,
                manifest_sha256: [0; 32],
                incarnation: 1,
                witnesses: vec![],
            },
        ]
    };
    let project = Scope::Project(f.project.clone());
    for actor in [Actor::Human(f.owner.clone()), Actor::Agent(f.a.clone())] {
        for (index, fact) in facts().into_iter().enumerate() {
            let admission = f.admission(project.clone(), actor.clone());
            let key = request(&format!("forged-{}-{index}", actor.kind()))?;
            let batch = f.batch(admission, Some(key), vec![fact])?;
            let refused = refusal(r.wait(r.client.submit(batch)?)?)?;
            assert_eq!(
                refused.code,
                StoreErrorCode::InvalidTransition,
                "{refused:?}"
            );
        }
    }
    let stranger = se_types::HumanId::from_parts(1_700_000_000_000 + serial(), [9; 10])?;
    let refused = refusal(r.erase(&plan, &stranger, "stranger")?)?;
    assert_eq!(refused.code, StoreErrorCode::ScopeMismatch, "{refused:?}");
    assert!(
        live_holds(&f.options.state_directory, KEPT.as_bytes())?,
        "the refused facts erased nothing"
    );
    let done = r.erase(&plan, &f.owner, "owner")??;
    assert!(done.cleanup_complete, "the owner still forgets: {done:?}");
    drop(wait_until(
        r.writer.drain(BUDGET),
        Instant::now() + BUDGET,
    )??);
    Ok(())
}

/// Protects: a second key that replays a completed erasure is bound to its
/// events, so it can never forget others.
#[test]
fn a_key_that_replayed_an_erasure_forgets_nothing_else() -> Check {
    let f = Fixture::new()?;
    let r = serve(&f)?;
    let first = r.send(&f, FORGOTTEN, "gone")?;
    let second = r.send(&f, KEPT, "kept")?;
    let done = r.erase(&r.plan(&first)?, &f.owner, "K")??;
    assert!(done.cleanup_complete, "cleanup completed: {done:?}");
    for _ in 0..2 {
        let again = r.erase(&r.plan(&first)?, &f.owner, "K2")??;
        assert_eq!(again.completed_event, done.completed_event);
    }
    let refused = refusal(r.erase(&r.plan(&second)?, &f.owner, "K2")?)?;
    assert_eq!(refused.code, StoreErrorCode::IdempotencyKeyReused);
    assert!(live_holds(&f.options.state_directory, KEPT.as_bytes())?);
    drop(wait_until(
        r.writer.drain(BUDGET),
        Instant::now() + BUDGET,
    )??);
    Ok(())
}

/// Protects: a second key that resumes an interrupted erasure is bound to its
/// events, whether or not that resume finishes.
#[test]
fn a_key_that_resumed_an_erasure_forgets_nothing_else() -> Check {
    let f = Fixture::new()?;
    let r = serve(&f)?;
    let first = r.send(&f, FORGOTTEN, "gone")?;
    let second = r.send(&f, KEPT, "kept")?;
    // A reader that keeps its snapshot open stops the log from being truncated.
    let held = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
    held.execute_batch("BEGIN")?;
    let _: i64 = held.query_row("SELECT count(*) FROM events", [], |row| row.get(0))?;
    let interrupted = r.erase(&r.plan(&first)?, &f.owner, "K")??;
    assert!(!interrupted.cleanup_complete, "positive control");
    let resumed = r.erase(&r.plan(&first)?, &f.owner, "K2")??;
    assert!(!resumed.cleanup_complete, "still held: {resumed:?}");
    let other = r.plan(&second)?;
    let refused = refusal(r.erase(&other, &f.owner, "K2")?)?;
    assert_eq!(refused.code, StoreErrorCode::IdempotencyKeyReused);
    held.execute_batch("ROLLBACK")?;
    drop(held);
    let finished = r.erase(&r.plan(&first)?, &f.owner, "K2")??;
    assert!(finished.cleanup_complete, "cleanup resumed: {finished:?}");
    let refused = refusal(r.erase(&other, &f.owner, "K2")?)?;
    assert_eq!(refused.code, StoreErrorCode::IdempotencyKeyReused);
    assert!(live_holds(&f.options.state_directory, KEPT.as_bytes())?);
    drop(wait_until(
        r.writer.drain(BUDGET),
        Instant::now() + BUDGET,
    )??);
    Ok(())
}

/// Protects: a key binds to its events across projects, however it was bound.
#[test]
fn a_key_forgets_nothing_in_another_project() -> Check {
    let f = Fixture::new()?;
    let r = serve(&f)?;
    let first = r.send(&f, FORGOTTEN, "gone")?;
    let project = se_types::ProjectId::from_parts(1_700_000_000_000 + serial(), [8; 10])?;
    let recipient = Actor::Agent(agent()?);
    let bodies = [
        EventBody::ProjectRegistered {
            project: project.clone(),
            name: "Other".into(),
            roots: vec![],
            owner: f.owner.clone(),
            history_from: None,
            expected: Expected::Absent,
        },
        EventBody::PrincipalRegistered {
            principal: recipient.clone(),
            kind: PrincipalKind::Agent,
            owner: f.owner.clone(),
            created_by: None,
            name: "Rowan".into(),
            role: "builder".into(),
            ephemeral: None,
            expected: Expected::Absent,
        },
        EventBody::MessageSent {
            quiet: false,
            message: message()?,
            recipient,
            kind: "finding".into(),
            body: InputText::Inline(KEPT.into()),
            refs: vec![],
            reply_to: None,
        },
    ];
    let mut sent = None;
    for (index, body) in bodies.into_iter().enumerate() {
        let admission = f.admission(
            Scope::Project(project.clone()),
            Actor::Human(f.owner.clone()),
        );
        let key = request(&format!("other-{index}"))?;
        let batch = f.batch(admission, Some(key), vec![body])?;
        sent = Some(r.wait(r.client.submit(batch)?)??.primary_event);
    }
    let other = r.plan(&sent.ok_or("nothing was sent")?)?;
    for key in ["K", "K2"] {
        let done = r.erase(&r.plan(&first)?, &f.owner, key)??;
        assert!(done.cleanup_complete, "cleanup completed: {done:?}");
        let refused = refusal(r.erase(&other, &f.owner, key)?)?;
        assert_eq!(refused.code, StoreErrorCode::IdempotencyKeyReused, "{key}");
    }
    assert!(live_holds(&f.options.state_directory, KEPT.as_bytes())?);
    let done = r.erase(&other, &f.owner, "K3")??;
    assert!(done.cleanup_complete, "a new key forgets: {done:?}");
    drop(wait_until(
        r.writer.drain(BUDGET),
        Instant::now() + BUDGET,
    )??);
    Ok(())
}
