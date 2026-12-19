//! Reviewer judge: forgetting removes every content digest an erased turn left
//! behind, keeps the backup fence through the whole physical cleanup, reports
//! a cleanup it could not finish, and replays a completed erasure idempotently.
use se_store::*;
use se_types::SessionId;
use sha2::{Digest, Sha256};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[allow(dead_code, reason = "Only the host start and wait helpers are used.")]
#[path = "support/host_fixture.rs"]
mod native_host;
use native_host::{host_from_existing, options, wait_until};
#[allow(dead_code, reason = "Only the capture constructors are used.")]
#[path = "support/capture_fixture.rs"]
mod capture_fixture;
use capture_fixture::*;

type R<T> = Result<T, Box<dyn std::error::Error>>;
const BUDGET: Duration = Duration::from_secs(60);
/// The evidence every fixture capture digests.
const EVIDENCE: &[u8] = b"ten bytes!";

struct Running {
    writer: <SqliteHost as HostStore>::Writer,
    lease: Arc<Lease>,
}
/// The store as a host with backup ports, the way the runtime serves it.
fn serve(f: &Fixture) -> R<Running> {
    let (host, lease) = host_from_existing(f)?;
    drop(host);
    drop(lease);
    let lease = Lease::acquire_with_backup_ports(
        &f.options.state_directory,
        LeaseMode::Host,
        Some(f.store.clone()),
        true,
    )?;
    let host = present(SqliteFactory::open_host(&f.options, &*lease)?)?;
    let writer = host.start_writer(options(256)?, lease.clone())?;
    Ok(Running { writer, lease })
}
fn backup(f: &Fixture, running: &Running, bound: Duration) -> StoreResult<BackupReport> {
    let (lease, context) = (running.lease.clone(), running.writer.backup_context());
    SqliteFactory::backup(&f.options, lease, context, bound)
}
fn plan(running: &Running, events: Vec<se_types::EventId>) -> R<StoreResult<ErasurePlan>> {
    let client = running.writer.client();
    wait_until(client.erasure_plan(events)?, Instant::now() + BUDGET)
}
fn erase(f: &Fixture, running: &Running, plan: &ErasurePlan) -> R<StoreResult<ErasureReport>> {
    let approval = ErasureApproval {
        erasure: plan.id,
        owner: f.owner.clone(),
        // Each planned erasure is its own request.
        request_key: se_types::IdempotencyKey::new(se_types::hex_lower(plan.id.as_bytes()))?,
        expected_incarnation: 1,
        buffer_witnesses: vec![],
        accept_named_residuals: true,
    };
    let client = running.writer.client();
    wait_until(
        client.erase(plan.clone(), approval)?,
        Instant::now() + BUDGET,
    )
}
fn stop(running: Running) -> Check {
    drop(wait_until(
        running.writer.drain(BUDGET),
        Instant::now() + BUDGET,
    )??);
    drop(running.lease);
    Ok(())
}
fn database(f: &Fixture) -> R<rusqlite::Connection> {
    open_database(&f.options)
}
fn open_database(options: &StoreOptions) -> R<rusqlite::Connection> {
    Ok(rusqlite::Connection::open_with_flags(
        options.state_directory.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?)
}
/// Every owned file under the state directory that holds `needle`.
fn files_holding(root: &std::path::Path, needle: &[u8]) -> R<Vec<String>> {
    let mut hits = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                stack.push(entry.path());
            } else if std::fs::read(entry.path())?
                .windows(needle.len())
                .any(|w| w == needle)
            {
                hits.push(entry.path().display().to_string());
            }
        }
    }
    Ok(hits)
}
/// A Codex session on one native conversation, which replay detection follows.
fn bind(f: &Fixture, d: &mut SqliteDirect, lease: &Lease, id: &SessionId, src: RecordId) -> Check {
    let mut binding = source(src, id, b"first", Expected::Absent);
    if let EventBody::CaptureSource { native_ref, .. } = &mut binding {
        *native_ref = "one-thread".into();
    }
    let mut preparation = prepared(f, id, &f.a);
    if let EventBody::SessionPrepared {
        provider,
        native_ref,
        ..
    } = &mut preparation
    {
        *provider = Provider::Codex;
        *native_ref = "one-thread".into();
    }
    let bodies = vec![preparation, activated(id)?, binding];
    let batch = f.batch(
        f.owner_project(),
        Some(request(&format!("bind-{id}"))?),
        bodies,
    )?;
    d.append(batch, lease)?;
    Ok(())
}
fn item(f: &Fixture, id: &SessionId, src: RecordId) -> R<AtomicBatch> {
    let mut batch = capture(f, id, src, b"first", 0, 1, "same-item")?;
    if let EventBody::SessionTurn { provider, .. } = &mut batch.events[0].body {
        *provider = Provider::Codex;
    }
    Ok(batch)
}
fn head(f: &Fixture) -> R<i64> {
    Ok(database(f)?.query_row("SELECT max(seq) FROM events", [], |r| r.get(0))?)
}
/// One captured turn, then the same native item replayed from a second
/// session under its own request key, which records replay evidence.
fn replayed_turn(f: &Fixture) -> R<(se_types::EventId, Vec<u8>)> {
    let (mut d, lease) = f.direct()?;
    let (first, second) = (session()?, session()?);
    let (src_first, src_second) = (record()?, record()?);
    bind(f, &mut d, &lease, &first, src_first)?;
    let original = d.append(item(f, &first, src_first)?, &*lease)?;
    let ended = EventBody::SessionEnded {
        session: first.clone(),
        expected: revision(2)?,
        reason: InputText::Inline("stopped".into()),
        final_turn: None,
        final_cursor: None,
    };
    d.append(
        f.batch(f.owner_project(), Some(request("end")?), vec![ended])?,
        &*lease,
    )?;
    bind(f, &mut d, &lease, &second, src_second)?;
    let mut replay = item(f, &second, src_second)?;
    replay.request = Some(request("replay-capture")?);
    let replayed = d.append(replay, &*lease)?;
    assert_eq!(replayed.primary_event, original.primary_event);
    d.close()?;
    drop(lease);
    let operation: Vec<u8> = database(f)?.query_row(
        "SELECT e.operation_id FROM aux_data a JOIN events e ON e.seq=a.event_seq WHERE json_extract(a.facts,'$.replay_evidence.sha256') IS NOT NULL",
        [],
        |r| r.get(0),
    )?;
    Ok((original.primary_event, operation))
}
fn replay_digests(f: &Fixture, operation: &[u8]) -> R<(i64, bool)> {
    let db = database(f)?;
    let facts = db.query_row(
        "SELECT count(*) FROM aux_data WHERE json_extract(facts,'$.replay_evidence.sha256') IS NOT NULL",
        [],
        |r| r.get(0),
    )?;
    let fingerprint = db.query_row(
        "SELECT fingerprint IS NOT NULL FROM operations WHERE operation_id=?",
        [operation],
        |r| r.get(0),
    )?;
    Ok((facts, fingerprint))
}

#[test]
fn forgetting_a_replayed_turn_scrubs_every_digest_and_replays_idempotently() -> Check {
    let f = Fixture::new()?;
    let (turn, operation) = replayed_turn(&f)?;
    let digest: [u8; 32] = Sha256::digest(EVIDENCE).into();
    let as_json = serde_json::to_string(&digest)?;
    assert_eq!(
        replay_digests(&f, &operation)?,
        (1, true),
        "positive control: the replay records the digest in its facts and request"
    );
    // Scanned while no writer holds the store open: Windows refuses reads of
    // its locked lease and shared-memory files.
    let home = f.options.state_directory.clone();
    assert!(
        !files_holding(&home, as_json.as_bytes())?.is_empty(),
        "positive control: the stored facts spell the digest"
    );
    let running = serve(&f)?;
    drop(backup(&f, &running, BUDGET)?);
    assert!(
        !files_holding(&home.join("backups"), as_json.as_bytes())?.is_empty(),
        "positive control: the backup the erasure replaces holds the digest"
    );

    let planned = plan(&running, vec![turn.clone()])??;
    let report = erase(&f, &running, &planned)??;
    assert!(report.cleanup_complete, "cleanup completed: {report:?}");
    assert_eq!(
        replay_digests(&f, &operation)?,
        (0, false),
        "the replay's facts or request still hold the erased turn's digest"
    );
    // A retry of the same request, as a client repeats a call whose answer it
    // lost, reports the same completion and commits nothing new.
    let before = head(&f)?;
    let replanned = plan(&running, vec![turn.clone()])??;
    assert_eq!(replanned.id, planned.id);
    let again = erase(&f, &running, &replanned)??;
    assert!(again.cleanup_complete);
    assert_eq!(again.completed_event, report.completed_event);
    assert_eq!(head(&f)?, before);
    stop(running)?;

    for needle in [&digest[..], as_json.as_bytes()] {
        assert_eq!(
            files_holding(&home, needle)?,
            Vec::<String>::new(),
            "an owned file keeps the erased turn's digest"
        );
    }
    let db = database(&f)?;
    let check: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    assert_eq!(check, "ok");
    assert!(!db.prepare("PRAGMA foreign_key_check")?.exists([])?);
    Ok(())
}

#[test]
fn a_cleanup_that_cannot_empty_the_log_says_so_and_keeps_the_fence() -> Check {
    let f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let sent = d.append(
        f.send(
            Actor::Human(f.owner.clone()),
            Actor::Agent(f.a.clone()),
            message()?,
            "forget-me-under-a-held-reader",
            "gone",
        )?,
        &*lease,
    )?;
    d.close()?;
    drop(lease);
    let running = serve(&f)?;
    let planned = plan(&running, vec![sent.primary_event.clone()])??;
    // A reader that keeps its snapshot open stops the log from being truncated.
    let held = database(&f)?;
    held.execute_batch("BEGIN")?;
    let _: i64 = held.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;

    let done = Arc::new(AtomicBool::new(false));
    let watcher = {
        let (options, done) = (f.options.clone(), done.clone());
        let (lease, context) = (running.lease.clone(), running.writer.backup_context());
        std::thread::spawn(move || {
            let observe = || -> R<Vec<String>> {
                let end = Instant::now() + BUDGET;
                while !done.load(Ordering::Acquire) && Instant::now() < end {
                    let count: i64 = open_database(&options)?.query_row(
                        "SELECT count(*) FROM erasures",
                        [],
                        |r| r.get(0),
                    )?;
                    if count == 1 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                // The rewrite then waits at least the 2 s writer timeout for the log.
                let window = Instant::now() + Duration::from_millis(1500);
                let mut outcomes = Vec::new();
                while Instant::now() < window {
                    let bound = Duration::from_millis(500);
                    let attempt =
                        SqliteFactory::backup(&options, lease.clone(), context.clone(), bound);
                    if Instant::now() < window {
                        outcomes.push(match attempt {
                            Ok(_) => "published".into(),
                            Err(error) => format!("{:?}: {}", error.code, error.cause),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(outcomes)
            };
            observe().map_err(|error| error.to_string())
        })
    };
    let report = erase(&f, &running, &planned)??;
    done.store(true, Ordering::Release);
    let outcomes = watcher.join().map_err(|_| "watcher panicked")??;
    assert!(
        !outcomes.is_empty(),
        "no backup was attempted in the window"
    );
    assert!(
        outcomes
            .iter()
            .all(|o| o.starts_with("Backpressure") && o.contains("already pending")),
        "a backup ran while the erasure cleaned up: {outcomes:?}"
    );
    assert!(!report.cleanup_complete);
    assert!(
        report
            .cleanup_failure
            .as_deref()
            .is_some_and(|cause| cause.contains("write-ahead log")),
        "the unfinished rewrite is reported: {report:?}"
    );

    drop(held);
    let resumed = erase(&f, &running, &planned)??;
    assert!(resumed.cleanup_complete, "the retry finishes: {resumed:?}");
    stop(running)
}

/// A keyed request that later replayed a message as a natural member (its
/// `operation_events` row says the event was not newly appended) digested the
/// same body into its own fingerprint; forgetting drops that digest too. The
/// erasure's own commits keep request keys derived from the erasure, so a
/// retried commit replays its receipt.
#[test]
fn forgetting_drops_replay_fingerprints_and_keys_its_own_commits() -> Check {
    let f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let (owner, agent) = (Actor::Human(f.owner.clone()), Actor::Agent(f.a.clone()));
    let sent = d.append(
        f.send(owner, agent, message()?, "replayed-body", "first-send")?,
        &*lease,
    )?;
    d.close()?;
    drop(lease);
    // Stands in for the replaying request the writer records for an import
    // or retry whose events all already existed.
    let replay = vec![0x5a_u8; 16];
    {
        let db = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
        let seq: i64 = db.query_row(
            "SELECT seq FROM events WHERE kind='message.sent'",
            [],
            |r| r.get(0),
        )?;
        db.execute(
            "INSERT INTO operations(operation_id,scope_key,actor_id,request_key,fingerprint_codec,fingerprint,recorded_incarnation,writer_mode,host_generation,durability)
             SELECT ?1,o.scope_key,o.actor_id,'replayed-send',1,?2,o.recorded_incarnation,o.writer_mode,o.host_generation,o.durability
             FROM events e JOIN operations o ON o.operation_id=e.operation_id WHERE e.seq=?3",
            rusqlite::params![replay, vec![7_u8; 32], seq],
        )?;
        db.execute(
            "INSERT INTO operation_events(operation_id,ordinal,event_seq,newly_appended) VALUES(?,0,?,0)",
            rusqlite::params![replay, seq],
        )?;
    }
    let fingerprint = |f: &Fixture| -> R<(bool, bool)> {
        Ok(database(f)?.query_row(
            "SELECT fingerprint IS NOT NULL,erased FROM operations WHERE operation_id=?",
            [&replay],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    };
    assert_eq!(fingerprint(&f)?, (true, false), "positive control");
    let running = serve(&f)?;
    let planned = plan(&running, vec![sent.primary_event])??;
    let report = erase(&f, &running, &planned)??;
    assert!(report.cleanup_complete, "cleanup completed: {report:?}");
    stop(running)?;
    assert_eq!(
        fingerprint(&f)?,
        (false, true),
        "the replaying request still digests the erased body"
    );
    let id = uuid::Uuid::from_bytes(*planned.id.as_bytes());
    let keys: Vec<(String, String, bool)> = database(&f)?
        .prepare("SELECT e.kind,o.request_key,o.fingerprint IS NOT NULL FROM events e JOIN operations o ON o.operation_id=e.operation_id WHERE e.kind IN ('erasure.requested','erasure.completed') ORDER BY e.seq")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    assert_eq!(
        keys,
        [
            (
                "erasure.requested".into(),
                // The owner's own key, as `erase` supplies it.
                se_types::hex_lower(planned.id.as_bytes()),
                true
            ),
            (
                "erasure.completed".into(),
                format!("erasure-{id}-completed"),
                true
            ),
        ]
    );
    Ok(())
}

#[test]
fn a_legacy_project_can_forget_its_mail() -> Check {
    const HISTORICAL: &str = "alpha..beta";
    struct ArchivedRegistry;
    impl se_types::LegacyIdRegistry for ArchivedRegistry {
        fn contains(&self, kind: se_types::IdKind, text: &str) -> se_types::Result<bool> {
            Ok(kind == se_types::IdKind::ProjectId && text == HISTORICAL)
        }
    }
    let mut f = Fixture::new()?;
    f.project = se_types::ProjectId::from_registered_legacy(HISTORICAL, &ArchivedRegistry)?;
    let (mut d, lease) = f.direct()?;
    let (owner, agent) = (Actor::Human(f.owner.clone()), Actor::Agent(f.a.clone()));
    let sent = d.append(
        f.send(owner, agent, message()?, "legacy-project-secret", "gone")?,
        &*lease,
    )?;
    d.close()?;
    drop(lease);
    let running = serve(&f)?;
    let planned = plan(&running, vec![sent.primary_event])??;
    let report = erase(&f, &running, &planned)??;
    assert!(report.cleanup_complete, "cleanup completed: {report:?}");
    stop(running)?;
    let home = f.options.state_directory.clone();
    assert!(files_holding(&home, b"legacy-project-secret")?.is_empty());
    Ok(())
}

/// Hashing the backups an erasure replaces reads each one whole, so it needs
/// more than a short call bound once the store is large.
#[test]
fn a_large_store_plans_and_erases_past_a_short_call_bound() -> Check {
    let mut f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let (owner, agent) = (Actor::Human(f.owner.clone()), Actor::Agent(f.a.clone()));
    let mut first = None;
    for n in 0..200 {
        let body = format!("{n:08}-{}", "large-store-filler-".repeat(1700));
        let batch = f.send(
            owner.clone(),
            agent.clone(),
            message()?,
            &body,
            &format!("fill-{n}"),
        )?;
        let receipt = d.append(batch, &*lease)?;
        first.get_or_insert(receipt.primary_event);
    }
    d.close()?;
    drop(lease);
    f.options.busy_timeout = Duration::from_millis(1);
    let running = serve(&f)?;
    drop(backup(&f, &running, BUDGET)?);
    let planned = plan(&running, vec![first.ok_or("no message")?])??;
    assert!(!planned.owned_generations.is_empty());
    let report = erase(&f, &running, &planned)??;
    assert!(report.cleanup_complete, "cleanup completed: {report:?}");
    stop(running)
}

/// A temporary file SQLite opened: an `etilqs_*` name it unlinked at once, or
/// an anonymous `O_TMPFILE` inode. Either one only shows as an open descriptor.
#[cfg(target_os = "linux")]
fn spilled(target: &str) -> bool {
    let name = target.rsplit('/').next().unwrap_or_default();
    name.starts_with("etilqs_") || (name.starts_with('#') && name.ends_with(" (deleted)"))
}
/// The rebuild's temporary copy, as large as the store, goes to a file rather
/// than memory, and holds only live rows: the erased body never reaches it.
#[cfg(target_os = "linux")]
#[test]
fn erasure_rebuild_spills_only_live_rows() -> Check {
    const ERASED: &[u8] = b"erased-body-7c41e0-";
    const KEPT: &[u8] = b"kept-filler-";
    let f = Fixture::new()?;
    let (mut d, lease) = f.direct()?;
    let (owner, agent) = (Actor::Human(f.owner.clone()), Actor::Agent(f.a.clone()));
    let mut first = None;
    // Several megabytes, so a rebuild through file storage spills its cache.
    for n in 0..200 {
        let filler = if n == 0 { ERASED } else { KEPT };
        let body = format!("{n:08}-{}", String::from_utf8_lossy(filler).repeat(1700));
        let batch = f.send(
            owner.clone(),
            agent.clone(),
            message()?,
            &body,
            &format!("fill-{n}"),
        )?;
        let receipt = d.append(batch, &*lease)?;
        first.get_or_insert(receipt.primary_event);
    }
    d.close()?;
    drop(lease);
    let running = serve(&f)?;
    let planned = plan(&running, vec![first.ok_or("no message")?])??;
    let done = Arc::new(AtomicBool::new(false));
    let watcher = {
        let done = done.clone();
        std::thread::spawn(move || {
            // Which temporary files held live rows, and which held the erased body.
            // SQLite closes a spill file as soon as the rebuild ends, which can
            // be before a later poll sees its rows; holding an open handle keeps
            // the inode, so its final content is read too.
            let observe = || -> R<(Vec<String>, Vec<String>)> {
                use std::io::{Read, Seek};
                use std::os::fd::AsRawFd;
                let (mut live, mut erased) = (Vec::new(), Vec::new());
                let mut held: Vec<(String, std::fs::File)> = Vec::new();
                let holds =
                    |bytes: &[u8], needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
                let mut scan = |target: &str, file: &mut std::fs::File| -> R<()> {
                    let mut bytes = Vec::new();
                    file.rewind()?;
                    file.read_to_end(&mut bytes)?;
                    if holds(&bytes, KEPT) && !live.iter().any(|t| t == target) {
                        live.push(target.to_owned());
                    }
                    if holds(&bytes, ERASED) && !erased.iter().any(|t| t == target) {
                        erased.push(target.to_owned());
                    }
                    Ok(())
                };
                while !done.load(Ordering::Acquire) {
                    for entry in std::fs::read_dir("/proc/self/fd")?.flatten() {
                        let Ok(target) = std::fs::read_link(entry.path()) else {
                            continue;
                        };
                        let target = target.display().to_string();
                        if !spilled(&target) || held.iter().any(|(t, _)| *t == target) {
                            continue;
                        }
                        // A descriptor can close between listing and opening it, and
                        // its number can then name another file: keep only a handle
                        // that itself resolves to this temporary file.
                        let Ok(file) = std::fs::File::open(entry.path()) else {
                            continue;
                        };
                        let own =
                            std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
                        if own.display().to_string() == target {
                            held.push((target, file));
                        }
                    }
                    for (target, file) in &mut held {
                        scan(target, file)?;
                    }
                }
                for (target, file) in &mut held {
                    scan(target, file)?;
                }
                Ok((live, erased))
            };
            observe().map_err(|error| error.to_string())
        })
    };
    let report = erase(&f, &running, &planned)??;
    done.store(true, Ordering::Release);
    let (live, erased) = watcher.join().map_err(|_| "watcher panicked")??;
    assert!(report.cleanup_complete, "cleanup completed: {report:?}");
    assert!(!live.is_empty(), "the rebuild copied the store in memory");
    assert_eq!(
        erased,
        Vec::<String>::new(),
        "a temporary file held the erased body"
    );
    stop(running)
}
