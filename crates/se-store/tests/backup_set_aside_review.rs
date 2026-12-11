//! Reviewer judge: one damaged, missing or unindexed backup copy no longer
//! blocks every later backup. Such a copy is reported and never vouched for
//! again; a pile of them still refuses by name. Inventory hashing of a large
//! copy gets time for its size, and a restore key replays only its own intent.
#![cfg(any(target_os = "linux", windows))]
use se_store::*;
use std::{
    io::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[allow(
    dead_code,
    reason = "Only native host construction and writer waits are needed here."
)]
#[path = "support/host_fixture.rs"]
mod native_host;
use native_host::{host, options, wait_until};

const BUDGET: Duration = Duration::from_secs(60);

struct Home {
    f: Fixture,
    lease: Arc<Lease>,
    host: SqliteHost,
}
impl Home {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let f = Fixture::new()?;
        let (h, lease) = host(&f)?;
        drop(h);
        drop(lease);
        let lease = Lease::acquire_with_backup_ports(
            &f.options.state_directory,
            LeaseMode::Host,
            Some(f.store.clone()),
            true,
        )?;
        let host = present(SqliteFactory::open_host(&f.options, &*lease)?)?;
        Ok(Self { f, lease, host })
    }
    fn backup(&self) -> StoreResult<BackupReport> {
        let context = self.host.backup_context();
        SqliteFactory::backup(&self.f.options, self.lease.clone(), context, BUDGET)
    }
    fn backups(&self) -> PathBuf {
        self.f.options.state_directory.join("backups")
    }
}

/// An owner-only copy outside the index, as an interrupted publication leaves.
fn stray_copy(from: &Path, to: &Path) -> Check {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(to)?.write_all(&std::fs::read(from)?)?;
    Ok(())
}

/// Protects: a retained copy whose bytes changed and one that vanished leave the
/// index while the new backup publishes; the changed file stays in place, is
/// reported, and inventory vouches only for the intact copy.
#[test]
fn damaged_and_missing_retained_copies_no_longer_block_a_backup() -> Check {
    let home = Home::new()?;
    let first = home.backup()?.published;
    let second = home.backup()?.published;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&first.path)?
        .write_all(b"damage")?;
    let damaged = std::fs::read(&first.path)?;
    std::fs::remove_file(&second.path)?;
    let report = home.backup()?;
    assert_eq!(report.set_aside, vec![first.path.clone()]);
    assert_eq!(
        report.missing,
        vec![second.id],
        "a vanished copy went unreported"
    );
    assert_eq!(report.removed, Vec::<RecordId>::new());
    let retained: Vec<RecordId> = report.retained.iter().map(|g| g.id).collect();
    assert_eq!(retained, vec![report.published.id]);
    assert_eq!(
        std::fs::read(&first.path)?,
        damaged,
        "a set-aside copy was rewritten"
    );
    let inventory = SqliteFactory::inspect_backups(&home.f.options, budget(16, 65536, None)?)?;
    let vouched: Vec<RecordId> = inventory
        .items()
        .iter()
        .map(|item| match item {
            se_types::Read::Present { value } => Ok(value.id),
            _ => Err("inventory reported an unverified copy"),
        })
        .collect::<Result<_, _>>()?;
    assert_eq!(vouched, vec![report.published.id]);
    Ok(())
}

/// Protects: copies outside the index are kept and reported up to the bound;
/// one more refuses with every kept copy named, so none piles up unnoticed.
#[test]
fn unindexed_copies_are_reported_until_their_bound_refuses_by_name() -> Check {
    let home = Home::new()?;
    let published = home.backup()?.published;
    let strays: Vec<PathBuf> = (0..3)
        .map(|n| {
            home.backups()
                .join(format!("state-backup-{}.db", uuid::Uuid::from_u128(n + 1)))
        })
        .collect();
    stray_copy(&published.path, &strays[0])?;
    let report = home.backup()?;
    assert_eq!(report.set_aside, vec![strays[0].clone()]);
    stray_copy(&published.path, &strays[1])?;
    stray_copy(&published.path, &strays[2])?;
    let refused = home
        .backup()
        .err()
        .ok_or("a third unindexed copy was accepted")?;
    assert_eq!(refused.code, StoreErrorCode::BackupFailed);
    for stray in &strays {
        assert!(
            refused.cause.contains(&stray.display().to_string()),
            "{}",
            refused.cause
        );
    }
    Ok(())
}

/// Protects: the inventory's bound grows with the recorded size it must hash,
/// so a caller's short bound does not report an intact copy as unreadable.
#[test]
fn inventory_bound_grows_with_the_copies_it_hashes() -> Check {
    let home = Home::new()?;
    let published = home.backup()?.published;
    let mut short = budget(16, 65536, None)?;
    short.deadline = Duration::ZERO;
    let inventory = SqliteFactory::inspect_backups(&home.f.options, short)?;
    assert!(
        matches!(inventory.items(), [se_types::Read::Present { value }] if value.id == published.id),
        "an intact copy was not verified within its size allowance"
    );
    Ok(())
}

/// Protects: a restore key replays only the intent it recorded; the same key
/// with another intent is refused as reused, never answered with the receipt.
#[test]
fn restore_replay_refuses_a_different_intent_under_the_same_key() -> Check {
    let Home { f, lease, host } = Home::new()?;
    let writer = host.start_writer(options(256)?, lease.clone())?;
    let backup = SqliteFactory::backup(&f.options, lease.clone(), writer.backup_context(), BUDGET)?;
    drop(wait_until(writer.drain(BUDGET), Instant::now() + BUDGET)??);
    let admission = f.admission(Scope::Registry, Actor::Human(f.owner.clone()));
    let bootstrap_key = request("owner")?;
    let refused = SqliteFactory::restore_backup(
        &f.options,
        backup.published.clone(),
        &bootstrap_key,
        f.store.clone(),
        &admission,
        &*lease,
    )
    .err()
    .ok_or("a registry operation key was accepted for restore")?;
    assert_eq!(refused.code, StoreErrorCode::IdempotencyKeyReused);
    assert!(!f.options.state_directory.join("preserved").exists());
    let original = request("restore-intent")?;
    let restored = SqliteFactory::restore_backup(
        &f.options,
        backup.published.clone(),
        &original,
        f.store.clone(),
        &admission,
        &*lease,
    )?;
    drop(restored.host);
    let replayed = SqliteFactory::recovery_receipt(&f.options, &original, &admission)?;
    assert!(matches!(replayed, se_types::Read::Present { .. }));
    let mut other = original.clone();
    other.intent.sha256 = [7; 32];
    let refused = SqliteFactory::recovery_receipt(&f.options, &other, &admission)
        .err()
        .ok_or("a different intent replayed the restore receipt")?;
    assert_eq!(refused.code, StoreErrorCode::IdempotencyKeyReused);
    let refused = SqliteFactory::restore_backup(
        &f.options,
        backup.published.clone(),
        &other,
        f.store.clone(),
        &admission,
        &*lease,
    )
    .err()
    .ok_or("restore changed the live store before checking the key")?;
    assert_eq!(refused.code, StoreErrorCode::IdempotencyKeyReused);
    let retried = SqliteFactory::restore_backup(
        &f.options,
        backup.published,
        &original,
        f.store.clone(),
        &admission,
        &*lease,
    )?;
    assert_eq!(
        retried.receipt.original_receipt,
        restored.receipt.original_receipt
    );
    assert_eq!(retried.receipt.event, restored.receipt.event);

    Ok(())
}

#[test]
fn failed_recovery_record_leaves_the_live_store_intact() -> Check {
    use sha2::{Digest, Sha256};
    let home = Home::new()?;
    let mut backup = home.backup()?.published;
    let Home { f, lease, host } = home;
    drop(host);

    // The backup still opens and passes integrity_check, but its copy will
    // refuse a recovery event after the identity update.
    let db = rusqlite::Connection::open(&backup.path)?;
    db.execute_batch(
        "CREATE TRIGGER refuse_recovery BEFORE INSERT ON events
         WHEN NEW.kind='recovery.recorded'
         BEGIN SELECT RAISE(ABORT, 'injected recovery failure'); END;",
    )?;
    drop(db);
    let bytes = std::fs::read(&backup.path)?;
    backup.bytes = bytes.len().try_into()?;
    backup.sha256 = Sha256::digest(bytes).into();

    let live = f.options.state_directory.join("state.db");
    let read_header = || -> rusqlite::Result<(i64, i64)> {
        rusqlite::Connection::open(&live)?.query_row(
            "SELECT incarnation,(SELECT MAX(seq) FROM events) FROM store_info",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    };
    let before = read_header()?;
    let admission = f.admission(Scope::Registry, Actor::Human(f.owner.clone()));
    let request = request("refused-recovery")?;
    let error = SqliteFactory::restore_backup(
        &f.options,
        backup,
        &request,
        f.store.clone(),
        &admission,
        &*lease,
    )
    .err()
    .ok_or("recovery unexpectedly committed")?;
    assert!(
        error.cause.contains("injected recovery failure"),
        "{}",
        error.cause
    );
    assert_eq!(read_header()?, before);
    assert!(matches!(
        SqliteFactory::recovery_receipt(&f.options, &request, &admission)?,
        se_types::Read::Absent { .. }
    ));
    Ok(())
}

#[test]
fn damaged_live_database_is_replaced_with_a_recorded_recovery() -> Check {
    let home = Home::new()?;
    let backup = home.backup()?.published;
    let Home { f, lease, host } = home;
    drop(host);

    let damaged = b"truncated database";
    std::fs::write(f.options.state_directory.join("state.db"), damaged)?;
    let wal = f.options.state_directory.join("state.db-wal");
    let mut sidecar = lease.files().create_staging(&f.options.state_directory)?;
    sidecar.file.write_all(b"damaged sidecar")?;
    drop(sidecar.file);
    lease.files().publish_no_replace(&sidecar.path, &wal)?;
    let admission = f.admission(Scope::Registry, Actor::Human(f.owner.clone()));
    let request = request("damaged-restore")?;
    lease.interrupt_restore_sidecar_retirement()?;
    let interrupted = SqliteFactory::restore_backup(
        &f.options,
        backup.clone(),
        &request,
        f.store.clone(),
        &admission,
        &*lease,
    )
    .err()
    .ok_or("restore sidecar retirement was not interrupted")?;
    assert!(interrupted.cause.contains("injected interruption"));
    assert!(matches!(
        lease
            .files()
            .inspect_metadata(&f.options.state_directory.join("state.db"))?,
        se_types::Read::Absent { .. }
    ));
    assert_eq!(std::fs::read(&wal)?, b"damaged sidecar");
    let different = SqliteFactory::restore_backup(
        &f.options,
        backup.clone(),
        &fixture::request("another-restore")?,
        f.store.clone(),
        &admission,
        &*lease,
    )
    .err()
    .ok_or("another request took over the interrupted restore")?;
    assert_eq!(different.code, StoreErrorCode::RecoveryIncomplete);
    let restored = SqliteFactory::restore_backup(
        &f.options,
        backup,
        &request,
        f.store.clone(),
        &admission,
        &*lease,
    )?;
    let event = restored.receipt.event;
    drop(restored.host);

    let receipt = present(SqliteFactory::recovery_receipt(
        &f.options, &request, &admission,
    )?)?;
    assert_eq!(receipt.event, event);
    let payload: serde_json::Value = serde_json::from_str(&receipt.original_receipt)?;
    let preserved = payload["preserved"]
        .as_str()
        .ok_or("damaged source was not preserved")?;
    assert_eq!(std::fs::read(preserved)?, damaged);
    assert_eq!(
        std::fs::read(format!("{preserved}-wal"))?,
        b"damaged sidecar"
    );
    Ok(())
}

#[test]
fn foreign_or_newer_sqlite_header_is_preserved_and_replaced() -> Check {
    for pragma in ["PRAGMA application_id=42", "PRAGMA user_version=2147483647"] {
        let home = Home::new()?;
        let backup = home.backup()?.published;
        let Home { f, lease, host } = home;
        drop(host);
        let path = f.options.state_directory.join("state.db");
        let db = rusqlite::Connection::open(&path)?;
        db.execute_batch(pragma)?;
        db.close().map_err(|(_, error)| error)?;
        let damaged = std::fs::read(&path)?;
        let restored = SqliteFactory::restore_backup(
            &f.options,
            backup,
            &request("restore-incompatible-header")?,
            f.store.clone(),
            &f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
            &*lease,
        )?;
        let receipt: serde_json::Value = serde_json::from_str(&restored.receipt.original_receipt)?;
        let preserved = receipt["preserved"].as_str().ok_or("no preserved source")?;
        assert_eq!(std::fs::read(preserved)?, damaged);
        assert!(restored.receipt.source.is_none());
    }
    Ok(())
}

/// One sent secret, and the writer-side forget that removes it.
struct Secret {
    f: Fixture,
    lease: Arc<Lease>,
    writer: SqliteWriter,
    event: se_types::EventId,
}
impl Secret {
    fn send(text: &str, key: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let Home { f, lease, host } = Home::new()?;
        let writer = host.start_writer(options(256)?, lease.clone())?;
        let batch = f.send(
            Actor::Human(f.owner.clone()),
            Actor::Agent(f.a.clone()),
            message()?,
            text,
            key,
        )?;
        let sent = wait_until(writer.client().submit(batch)?, deadline())??;
        let event = sent.primary_event.clone();
        Ok(Self {
            f,
            lease,
            writer,
            event,
        })
    }
    fn backup(&self) -> StoreResult<BackupReport> {
        let context = self.writer.backup_context();
        SqliteFactory::backup(&self.f.options, self.lease.clone(), context, BUDGET)
    }
    /// The report, and the home it ran in: dropping the fixture deletes every
    /// copy, so a caller keeps it while checking what the erasure left.
    fn forget(self) -> Result<(ErasureReport, Fixture), Box<dyn std::error::Error>> {
        let client = self.writer.client();
        let plan = wait_until(client.erasure_plan(vec![self.event.clone()])?, deadline())??;
        let approval = ErasureApproval {
            erasure: plan.id,
            owner: self.f.owner.clone(),
            request_key: se_types::IdempotencyKey::new("forget")?,
            expected_incarnation: 1,
            buffer_witnesses: vec![],
            accept_named_residuals: true,
        };
        let report = wait_until(client.erase(plan, approval)?, deadline())??;
        drop(wait_until(self.writer.drain(BUDGET), deadline())??);
        Ok((report, self.f))
    }
}
fn deadline() -> Instant {
    Instant::now() + BUDGET
}
fn holds(path: &Path, secret: &str) -> Result<bool, std::io::Error> {
    Ok(path.exists()
        && std::fs::read(path)?
            .windows(secret.len())
            .any(|w| w == secret.as_bytes()))
}

/// Protects: a forget whose pinned backup copy was damaged still completes; the
/// damaged copy may hold the erased text, so the approved erasure removes it.
#[test]
fn forget_removes_a_damaged_pinned_copy_and_completes() -> Check {
    let secret = Secret::send(
        "set-aside-forget-3b9f-synthetic-private-text",
        "set-aside-secret",
    )?;
    let pinned = secret.backup()?.published;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&pinned.path)?
        .write_all(b"damage")?;
    let (report, _home) = secret.forget()?;
    assert!(report.cleanup_complete, "cleanup completed: {report:?}");
    assert!(
        !pinned.path.exists(),
        "the damaged pinned copy was left behind"
    );
    Ok(())
}

/// Protects: copies outside the index, one set aside by an earlier ordinary
/// backup and one left by an interrupted publication, still hold the erased
/// text; a forget that reports cleanup complete leaves neither behind.
#[test]
fn forget_removes_earlier_set_aside_and_unindexed_copies() -> Check {
    const TEXT: &str = "earlier-set-aside-7c1e-synthetic-private-text";
    let secret = Secret::send(TEXT, "earlier-set-aside-secret")?;
    let first = secret.backup()?.published;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&first.path)?
        .write_all(b"damage")?;
    let ordinary = secret.backup()?;
    assert_eq!(ordinary.set_aside, vec![first.path.clone()]);
    let stray = first
        .path
        .with_file_name(format!("state-backup-{}.db", uuid::Uuid::from_u128(0x5eed)));
    stray_copy(&ordinary.published.path, &stray)?;
    for copy in [&first.path, &stray] {
        assert!(holds(copy, TEXT)?, "the fixture copy lacks the text");
    }
    let (report, _home) = secret.forget()?;
    assert!(report.cleanup_complete, "cleanup completed: {report:?}");
    for copy in [&first.path, &stray] {
        assert!(!copy.exists(), "{} was left behind", copy.display());
    }
    Ok(())
}
