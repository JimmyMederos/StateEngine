//! Owner restore from an automatic backup. The live store is copied to a
//! preserved name and verified before anything is removed; it is never repaired
//! or salvaged. A verified copy of the backup then takes its place under the
//! target identity and a new incarnation, with a keyed recovery fact.
use crate::{connection, error::*, identity, open::SqliteHost, transaction::Engine, *};
mod cutover;
mod receipt;
pub(crate) use receipt::receipt;
use receipt::receipt_on;
use se_types::EventId;
use sha2::{Digest, Sha256};
use std::{
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const SIDECARS: [&str; 4] = ["", "-wal", "-shm", "-journal"];

fn restore_failed(cause: impl Into<String>) -> Box<StoreError> {
    fail(StoreErrorCode::RecoveryIncomplete, cause)
}
fn check(deadline: Instant) -> StoreResult<()> {
    if Instant::now() >= deadline {
        return Err(restore_failed("restore deadline exhausted"));
    }
    Ok(())
}
fn digest(mut file: std::fs::File, deadline: Instant) -> StoreResult<(u64, [u8; 32])> {
    let (mut bytes, mut hash, mut buffer) = (0u64, Sha256::new(), vec![0u8; 65536]);
    loop {
        check(deadline)?;
        let count = file.read(&mut buffer).map_err(invalid)?;
        if count == 0 {
            return Ok((bytes, hash.finalize().into()));
        }
        bytes += count as u64;
        hash.update(&buffer[..count]);
    }
}
fn present(files: &dyn StateFiles, path: &Path) -> StoreResult<Option<std::fs::File>> {
    match files.readback(path)? {
        se_types::Read::Present { value } => Ok(Some(value)),
        se_types::Read::Absent { .. } => Ok(None),
        _ => Err(restore_failed(format!(
            "{} is unreadable, not absent",
            path.display()
        ))),
    }
}
/// Copy one file into a fresh staging file, then publish it at `to`.
fn copy(
    files: &dyn StateFiles,
    from: std::fs::File,
    staging: &Path,
    to: &Path,
    deadline: Instant,
) -> StoreResult<()> {
    let staged = stage_copy(files, from, staging, deadline)?;
    files.publish_no_replace(&staged, to)
}

fn stage_copy(
    files: &dyn StateFiles,
    from: std::fs::File,
    staging: &Path,
    deadline: Instant,
) -> StoreResult<PathBuf> {
    let mut staged = files.create_staging(staging)?;
    let mut source = from;
    let mut buffer = vec![0u8; 65536];
    loop {
        check(deadline)?;
        let count = source.read(&mut buffer).map_err(invalid)?;
        if count == 0 {
            break;
        }
        staged.file.write_all(&buffer[..count]).map_err(invalid)?;
    }
    // Publication flushes the staged data before moving its name.
    drop(staged.file);
    Ok(staged.path)
}
/// The backup copy must still match its record and open as a sound store.
/// Returns the owners it registers.
fn verify_backup(
    files: &dyn StateFiles,
    backup: &BackupGeneration,
    deadline: Instant,
) -> StoreResult<Vec<se_types::HumanId>> {
    let file = present(files, &backup.path)?
        .ok_or_else(|| restore_failed("the backup generation is absent"))?;
    if digest(file, deadline)? != (backup.bytes, backup.sha256) {
        return Err(restore_failed(
            "the backup generation no longer matches its recorded digest",
        ));
    }
    let c = connection::connect(&backup.path, false, Duration::ZERO)?;
    let info = connection::info_at(&c, &backup.path)?;
    let (store, incarnation, _) = backup.through.storage_parts();
    let integrity: String = c
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(sql)?;
    // A backup of a store without events records through-sequence 0 for its absent head.
    let same_head = match &info.head {
        Some(head) => head == &backup.through,
        None => backup.through.sequence() == 0,
    };
    if &info.id != store
        || info.incarnation != incarnation
        || info.schema_version != backup.schema_version
        || !same_head
        || integrity != "ok"
    {
        return Err(restore_failed(
            "the backup generation does not open as the store it records",
        ));
    }
    // Every owner the copy registers: restore compares the whole set with the
    // live store's, so no count bound may stand in for an owner registration.
    let mut owners = Vec::new();
    let mut q = c
        .prepare("SELECT human_id FROM owners ORDER BY human_id")
        .map_err(sql)?;
    let mut rows = q.query([]).map_err(sql)?;
    while let Some(row) = rows.next().map_err(sql)? {
        check(deadline)?;
        let id: Vec<u8> = row.get(0).map_err(sql)?;
        owners.push(
            identity::wire(&c, "human", &id, &[0])?
                .parse()
                .map_err(invalid)?,
        );
    }
    if owners.is_empty() && backup.through.sequence() == 0 {
        return Err(restore_failed(
            "the backup was taken before any history was saved and holds nothing to restore",
        ));
    }
    if owners.is_empty() {
        return Err(restore_failed(
            "the backup generation has no owner registration",
        ));
    }
    Ok(owners)
}
/// The owners a verified backup registers, read before any restore.
pub(crate) fn owners(
    options: &StoreOptions,
    files: &dyn StateFiles,
    backup: &BackupGeneration,
) -> StoreResult<Vec<se_types::HumanId>> {
    let deadline = Instant::now() + options.busy_timeout.max(Duration::from_secs(300));
    verify_backup(files, backup, deadline)
}
struct Preserved {
    info: Option<StoreInfo>,
    evidence: SourceEvidence,
    originals: [Option<[u8; 32]>; SIDECARS.len()],
}
/// Copy the live database and its sidecars to a preserved name and verify each
/// copy before the originals are removed. A missing live store is preserved as
/// absent; an unreadable one is still copied byte for byte.
fn preserve(
    files: &dyn StateFiles,
    home: &Path,
    recovery: &RecordId,
    info: Option<StoreInfo>,
    deadline: Instant,
) -> StoreResult<Preserved> {
    let folder = home.join("preserved");
    files.prepare_directory(&folder)?;
    let name = format!("state-{}.db", uuid::Uuid::from_bytes(*recovery.as_bytes()));
    let mut evidence = SourceEvidence {
        path: None,
        incarnation: Vec::new(),
        offset: 0,
        length: 0,
        sha256: None,
    };
    let mut originals = [None; SIDECARS.len()];
    for (original, sidecar) in originals.iter_mut().zip(SIDECARS) {
        let from = home.join(format!("state.db{sidecar}"));
        let Some(file) = present(files, &from)? else {
            continue;
        };
        let (bytes, hash) = digest(file, deadline)?;
        let to = folder.join(format!("{name}{sidecar}"));
        let file = present(files, &from)?
            .ok_or_else(|| restore_failed("the live store disappeared while being preserved"))?;
        copy(files, file, &folder, &to, deadline)?;
        let copied =
            present(files, &to)?.ok_or_else(|| restore_failed("the preserved copy is absent"))?;
        if digest(copied, deadline)? != (bytes, hash) {
            return Err(restore_failed(format!(
                "the preserved copy of {} differs; the live store was kept",
                from.display()
            )));
        }
        if sidecar.is_empty() {
            evidence = SourceEvidence {
                path: Some(se_types::NativePath::from_local(to).map_err(invalid)?),
                incarnation: info
                    .as_ref()
                    .map(|i| i.incarnation.to_be_bytes().to_vec())
                    .unwrap_or_default(),
                offset: 0,
                length: bytes,
                sha256: Some(hash),
            };
        }
        *original = Some(hash);
    }
    Ok(Preserved {
        info,
        evidence,
        originals,
    })
}

/// Bind the restored copy to its target identity and a new incarnation, so no
/// writer of the replaced store can append to it.
fn rebind(c: &rusqlite::Connection, target: &StoreId, incarnation: u64) -> StoreResult<()> {
    let bytes = crate::identity::canonical(target.as_str())
        .ok_or_else(|| invalid("canonical target store ID required"))?;
    let changed = c
        .execute(
            "UPDATE store_info SET store_id=?,incarnation=?,state='ready' WHERE singleton=1",
            crate::sql_value::sql_params![bytes, incarnation],
        )
        .map_err(sql)?;
    if changed != 1 {
        return Err(restore_failed("the restored copy has no store header"));
    }
    Ok(())
}
/// The facts one restore records, in its receipt and in its recovery event.
struct Recovery {
    id: RecordId,
    random: [u8; 10],
    preserved: Preserved,
    backup: BackupGeneration,
    target: StoreId,
    target_incarnation: u64,
    restored_through: StorePosition,
    loss: RestoreLoss,
}
impl Recovery {
    fn source(&self) -> Option<StoreId> {
        self.preserved.info.as_ref().map(|i| i.id.clone())
    }
    fn source_incarnation(&self) -> Option<u64> {
        self.preserved.info.as_ref().map(|i| i.incarnation)
    }
    fn receipt(&self, request: &RequestIdentity) -> StoreResult<String> {
        let position = |p: &StorePosition| serde_json::json!(p.storage_parts());
        let uuid = |bytes: &[u8; 16]| uuid::Uuid::from_bytes(*bytes).to_string();
        let preserved = (self.preserved.evidence.path.as_ref())
            .map(|p| p.to_local().map(|l| l.display().to_string()))
            .transpose()
            .map_err(invalid)?;
        Ok(serde_json::json!({
            "schema": "se.restore/v1",
            "request_key": request.key.as_str(),
            "recovery": uuid(self.id.as_bytes()),
            "backup": uuid(self.backup.id.as_bytes()),
            "source": self.source().map(|id| id.as_str().to_string()),
            "source_incarnation": self.source_incarnation(),
            "preserved": preserved,
            "target": self.target.as_str(),
            "target_incarnation": self.target_incarnation,
            "restored_through": position(&self.restored_through),
            "lost_after": position(&self.loss.after),
            "prior_head": self.loss.prior_head.as_ref().map(position),
            "state": "restored",
        })
        .to_string())
    }
}
pub(crate) fn restore(
    options: &StoreOptions,
    backup: BackupGeneration,
    request: &RequestIdentity,
    target: StoreId,
    admission: &Admission,
    lease: &dyn RuntimeLease,
) -> StoreResult<RestoreOutcome<SqliteHost>> {
    let identity = lease.identity()?;
    connection::validate_lease_state(&target, StoreState::Ready, &identity, LeaseMode::Host)?;
    if admission.session.is_some()
        || admission.scope != Scope::Registry
        || !matches!(admission.actor, Actor::Human(_))
    {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "restore needs the owner under the exclusive runtime lease",
        ));
    }
    let deadline = Instant::now() + options.busy_timeout.max(Duration::from_secs(300));
    let (files, home) = (lease.files(), &options.state_directory);
    if let Some(receipt) = cutover::resume(
        options, files, &backup, &target, request, admission, deadline,
    )? {
        return Ok(RestoreOutcome {
            receipt,
            host: open_host(options, lease)?,
        });
    }
    let mut reader = SqliteReader::with_slots(options, Default::default())?;
    let (live, prior) = read_live(files, &mut reader, request, admission)?;
    if let Some(receipt) = prior {
        require_target(&receipt, &backup, &target)?;
        return Ok(RestoreOutcome {
            receipt,
            host: open_host(options, lease)?,
        });
    }
    if live.as_ref().is_some_and(|info| info.id != target) {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "live store identity differs from the held restore target",
        ));
    }
    let owners = verify_backup(files, &backup, deadline)?;
    if !matches!(&admission.actor, Actor::Human(owner) if owners.contains(owner)) {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "the backup does not register this owner",
        ));
    }
    let mut random = [0u8; 10];
    random.copy_from_slice(&se_proc::random_secret().map_err(invalid)?.expose()[..10]);
    let id = RecordId::from_parts(
        u64::try_from(connection::now()? / 1000).map_err(invalid)?,
        random,
    )?;
    let readable = live.is_some();
    let preserved = preserve(files, home, &id, live, deadline)?;
    let candidate = copy_backup(files, home, &backup, deadline)?;
    let target_incarnation = next_incarnation(&backup, preserved.info.as_ref())?;
    let restored_through = StorePosition::new_internal(
        target.clone(),
        target_incarnation,
        backup.through.sequence(),
    )?;
    let loss = RestoreLoss {
        after: restored_through.clone(),
        prior_head: preserved.info.as_ref().and_then(|i| i.head.clone()),
    };
    let originals = preserved.originals;
    let recovery = Recovery {
        id,
        random,
        preserved,
        backup,
        target,
        target_incarnation,
        restored_through,
        loss,
    };
    let receipt = prepare_recovery(
        &candidate,
        options.busy_timeout,
        identity,
        recovery,
        request,
        admission,
    )?;
    if readable {
        install_in_sqlite(files, &candidate, &reader, deadline)?;
    } else {
        cutover::install(files, home, &candidate, id, originals, &receipt, deadline)?;
    }
    Ok(RestoreOutcome {
        receipt,
        host: open_host(options, lease)?,
    })
}

fn require_target(
    receipt: &RestoreReceipt,
    backup: &BackupGeneration,
    target: &StoreId,
) -> StoreResult<()> {
    if receipt.backup != backup.id || &receipt.target != target {
        return Err(fail(
            StoreErrorCode::IdempotencyKeyReused,
            "the key already identifies a different backup or target; use a new key",
        ));
    }
    Ok(())
}

fn copy_backup(
    files: &dyn StateFiles,
    home: &Path,
    backup: &BackupGeneration,
    deadline: Instant,
) -> StoreResult<PathBuf> {
    // Keep any interrupted candidate under the same custody inventory as
    // preserved copies. A forget can then account for its residual data.
    let copy_source = present(files, &backup.path)?
        .ok_or_else(|| restore_failed("the backup generation is absent"))?;
    let candidate = stage_copy(files, copy_source, &home.join("preserved"), deadline)?;
    let staged_bytes = present(files, &candidate)?
        .ok_or_else(|| restore_failed("the prepared restore is absent"))?;
    if digest(staged_bytes, deadline)? != (backup.bytes, backup.sha256) {
        return Err(restore_failed(
            "the staged backup differs from its recorded digest",
        ));
    }
    Ok(candidate)
}

fn next_incarnation(backup: &BackupGeneration, live: Option<&StoreInfo>) -> StoreResult<u64> {
    let (_, backup_incarnation, _) = backup.through.storage_parts();
    // A damaged source cannot disclose its incarnation. A time-based floor
    // keeps it above historical store counters when no readable header remains.
    let source_incarnation = match live {
        Some(info) => info.incarnation,
        None => u64::try_from(connection::now()?).map_err(invalid)?,
    };
    backup_incarnation
        .max(source_incarnation)
        .checked_add(1)
        .ok_or_else(|| restore_failed("store incarnation is exhausted"))
}

fn read_live(
    files: &dyn StateFiles,
    reader: &mut SqliteReader,
    request: &RequestIdentity,
    admission: &Admission,
) -> StoreResult<(Option<StoreInfo>, Option<RestoreReceipt>)> {
    let bytes = match files.inspect_metadata(&reader.path)? {
        se_types::Read::Present { value } => value.len(),
        se_types::Read::Absent { .. } => return Ok((None, None)),
        se_types::Read::Unreadable { reason, .. } => return Err(restore_failed(reason)),
        se_types::Read::Unknown { what } => return Err(restore_failed(what)),
    };
    if bytes < 100 {
        return Ok((None, None));
    }
    reader.bind_identity()?;
    let Some((c, info)) = live_snapshot(reader)? else {
        return Ok((None, None));
    };
    // Once the header and registry are readable, a bad operation or receipt
    // refuses restore; corrupt registry schema/rows still count as damaged.
    let receipt = match receipt_on(&c, &info, request, admission) {
        Ok(receipt) => receipt,
        Err(error) if damaged_header(&error) => return Ok((None, None)),
        Err(error) => return Err(error),
    };
    Ok((Some(info), receipt))
}

impl SqliteReader {
    /// Restore's preflight distinguishes a damaged registry from a later
    /// receipt lookup failure so the CLI keeps its live session checks.
    #[doc(hidden)]
    pub fn restore_source_info(&self) -> StoreResult<Option<StoreInfo>> {
        Ok(live_snapshot(self)?.map(|(_, info)| info))
    }
}

fn live_snapshot(reader: &SqliteReader) -> StoreResult<Option<(rusqlite::Connection, StoreInfo)>> {
    match (|| -> StoreResult<_> {
        let c = reader.connect()?;
        connection::begin_snapshot(&c, &reader.path)?;
        let info = connection::info_at(&c, &reader.path)?;
        let registry: bool = c
            .query_row(
                "SELECT count(*)=4 FROM sqlite_schema WHERE type='table'
             AND name IN ('owners','identities','operations','operation_events')",
                [],
                |row| row.get(0),
            )
            .map_err(sql)?;
        Ok(registry.then_some((c, info)))
    })() {
        Err(error) if damaged_header(&error) => Ok(None),
        result => result,
    }
}

fn damaged_header(error: &StoreError) -> bool {
    matches!(
        error.code,
        StoreErrorCode::ApplicationMismatch
            | StoreErrorCode::TooNew
            | StoreErrorCode::VersionUnsupported
            | StoreErrorCode::EventInvalid
            | StoreErrorCode::Corrupt
    ) || (error.code == StoreErrorCode::Unreadable
        && matches!(
            error.detail,
            StoreDetail::Io {
                stage: StoreIoStage::HeaderReadback,
                sqlite_extended_code: None | Some(1),
                ..
            } | StoreDetail::Sqlite {
                extended_code: 1,
                ..
            }
        ))
}

/// Finish rebind and record privately. Only the complete, checkpointed database
/// can be published as the live store.
fn prepare_recovery(
    candidate: &Path,
    timeout: Duration,
    identity: LeaseIdentity,
    recovery: Recovery,
    request: &RequestIdentity,
    admission: &Admission,
) -> StoreResult<RestoreReceipt> {
    let db = connection::connect(candidate, true, timeout)?;
    crate::erasure::permit::install(&db)?;
    crate::migration::upgrade_verified_copy(&db)?;
    rebind(&db, &recovery.target, recovery.target_incarnation)?;
    let mut engine = Engine::new(db, candidate.to_owned(), timeout, identity);
    if receipt_on(
        &engine.db,
        &connection::info(&engine.db)?,
        request,
        admission,
    )?
    .is_some()
    {
        return Err(fail(
            StoreErrorCode::IdempotencyKeyReused,
            "the backup already recorded this restore key; use a new key",
        ));
    }
    let receipt = record(&mut engine, recovery, request, admission)?;
    let mode: String = engine
        .db
        .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
        .map_err(sql)?;
    if mode != "delete" {
        return Err(restore_failed(
            "the staged recovery receipt could not be checkpointed; retry the same request",
        ));
    }
    engine.db.close().map_err(|(_, error)| sql(error))?;
    Ok(receipt)
}

fn open_host(options: &StoreOptions, lease: &dyn RuntimeLease) -> StoreResult<SqliteHost> {
    match SqliteFactory::open_host(options, lease)? {
        se_types::Read::Present { value } => Ok(value),
        se_types::Read::Absent { checked } => Err(restore_failed(checked)),
        se_types::Read::Unreadable { reason, .. } => Err(restore_failed(reason)),
        se_types::Read::Unknown { what } => Err(restore_failed(what)),
    }
}

/// Replace a readable database in a SQLite transaction so its current WAL and
/// main file remain a consistent pair through crashes and failed writes.
fn install_in_sqlite(
    files: &dyn StateFiles,
    candidate: &Path,
    reader: &SqliteReader,
    deadline: Instant,
) -> StoreResult<()> {
    let file = present(files, candidate)?
        .ok_or_else(|| restore_failed("the completed restore candidate is absent"))?;
    let hash = digest(file, deadline)?.1;
    replace_sqlite(candidate, reader, deadline)?;
    files.remove_owned(candidate, hash)
}

fn replace_sqlite(candidate: &Path, reader: &SqliteReader, deadline: Instant) -> StoreResult<()> {
    use rusqlite::backup::{Backup, StepResult};
    let source = connection::connect(candidate, false, reader.timeout)?;
    let (mut destination, _) = SqliteFactory::open_verified_writer(reader, reader.timeout)?;
    destination
        .execute_batch("PRAGMA synchronous=FULL")
        .map_err(sql)?;
    let backup = Backup::new(&source, &mut destination).map_err(sql)?;
    loop {
        check(deadline)?;
        match backup.step(64).map_err(sql)? {
            StepResult::Done => return Ok(()),
            StepResult::More => std::thread::yield_now(),
            StepResult::Busy | StepResult::Locked => {
                return Err(restore_failed(
                    "the live database is busy; retry the same restore request",
                ));
            }
            _ => return Err(restore_failed("unknown SQLite restore step result")),
        }
    }
}
/// Commit the keyed recovery fact that carries the receipt verbatim.
fn record(
    engine: &mut Engine,
    recovery: Recovery,
    request: &RequestIdentity,
    admission: &Admission,
) -> StoreResult<RestoreReceipt> {
    let receipt = recovery.receipt(request)?;
    let (source, source_incarnation) = (recovery.source(), recovery.source_incarnation());
    let event = EventId::from_parts(
        u64::try_from(connection::now()? / 1000).map_err(invalid)?,
        recovery.random,
    )
    .map_err(invalid)?;
    let info = connection::info(&engine.db)?;
    let batch = AtomicBatch {
        expected_incarnation: info.incarnation,
        admission: Admission {
            scope: Scope::Registry,
            session: None,
            generation: engine.identity.generation,
            ..admission.clone()
        },
        request: Some(request.clone()),
        events: vec![NewEvent {
            header: EventHeader {
                event: event.clone(),
                scope: Scope::Registry,
                actor: admission.actor.clone(),
                session: None,
                origin: recovery.target.clone(),
                door: Door::Cli,
                occurred_at_us: connection::now()?,
                cause: None,
                supersedes: None,
            },
            body: EventBody::RecoveryRecorded {
                recovery: recovery.id,
                request_key: request.key.clone(),
                source: source.clone(),
                source_incarnation,
                source_artifact: recovery.preserved.evidence,
                target: recovery.target.clone(),
                target_incarnation: recovery.target_incarnation,
                backup: recovery.backup.id,
                restored_through: recovery.restored_through.clone(),
                loss: recovery.loss.clone(),
                schema_version: recovery.backup.schema_version,
                witnesses: Vec::new(),
                receipt: InputText::Inline(receipt.clone()),
            },
        }],
        import_checkpoint: None,
        delegated: None,
    };
    let (mut results, _) = engine.group(vec![(batch, None)], true)?;
    let committed = results
        .pop()
        .ok_or_else(|| invalid("recovery commit returned no receipt"))??;
    Ok(RestoreReceipt {
        original_receipt: receipt,
        request_key: request.key.clone(),
        event,
        backup: recovery.backup.id,
        source,
        source_incarnation,
        target: recovery.target,
        target_incarnation: recovery.target_incarnation,
        restored_through: recovery.restored_through,
        loss: recovery.loss,
        writer: committed.writer,
    })
}
