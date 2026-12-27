//! Private pre-admission inventory for the native owner guard, never a product reader.
use crate::codec::process;
use crate::{connection, error::*, identity, open::SqliteReader, *};
use rusqlite::{Connection, OpenFlags};
use se_types::Read;
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
pub(crate) fn read(
    reader: &SqliteReader,
    files: &dyn StateFiles,
    budget: ReadBudget,
) -> StoreResult<OwnerGuardInventory> {
    with_source(reader.store_path(), files, budget, |budget, deadline| {
        let mut phase = reader.read_phase()?;
        let result = inventory_at(
            &mut phase.db,
            &phase.path,
            budget,
            deadline,
            Some(&phase.info),
        );
        phase.finish(result)
    })
}
pub(crate) fn read_at(
    phase: &mut ReadPhase,
    files: &dyn StateFiles,
    budget: ReadBudget,
) -> StoreResult<OwnerGuardInventory> {
    with_source(&phase.path, files, budget, |budget, deadline| {
        inventory_at(
            &mut phase.db,
            &phase.path,
            budget,
            deadline,
            Some(&phase.info),
        )
    })
}
fn with_source(
    path: &std::path::Path,
    files: &dyn StateFiles,
    budget: ReadBudget,
    read: impl FnOnce(&ReadBudget, Instant) -> StoreResult<OwnerGuardInventory>,
) -> StoreResult<OwnerGuardInventory> {
    check_budget(&budget)?;
    let start = Instant::now();
    // A reader path alone proves no native custody. Require the actual native port.
    let _file = match files
        .inspect_metadata(path)
        .map_err(|error| context(error, path, StoreIoStage::Open))?
    {
        Read::Present { value } => value,
        _ => {
            return Err(fail(
                StoreErrorCode::Unreadable,
                "protected owner-guard store access is not present; no empty inventory inferred",
            ));
        }
    };
    read(&budget, start + budget.deadline)
}
fn check_budget(budget: &ReadBudget) -> StoreResult<()> {
    if budget.page.after.is_some()
        || budget.page.limit.get() > 1000
        || budget.page.max_bytes.get() > 2 * 1024 * 1024
        || budget.deadline.is_zero()
        || budget.deadline > Duration::from_secs(5)
    {
        return Err(fail(
            StoreErrorCode::ReadBudgetTooSmall,
            "owner guard requires one finite inventory: at most 1000 items, 2 MiB and five seconds, without a cursor",
        ));
    }
    Ok(())
}

/// Read the same complete inventory for a permission repair while the caller
/// retains the existing runtime lock. SQLite sees a checkpointed, immutable
/// database, and neither recovery nor creation of sidecars is possible.
pub(crate) fn read_for_permission_repair(
    database: &se_proc::PermissionRepairPin,
    runtime: &se_proc::PermissionRepairPin,
    budget: ReadBudget,
) -> StoreResult<(OwnerGuardInventory, std::fs::File)> {
    check_budget(&budget)?;
    let deadline = Instant::now() + budget.deadline;
    let path = database.path();
    let native = |error| io(error, path, StoreIoStage::Open);
    let home = path
        .parent()
        .ok_or_else(|| invalid("state.db has no state home"))?;
    if database.snapshot().kind != se_proc::PermissionKind::File
        || path.file_name() != Some("state.db".as_ref())
        || runtime.path() != home.join("runtime.lock")
    {
        return Err(invalid(
            "permission repair requires the pinned database and runtime.lock in one state home",
        ));
    }
    let lock = claim_runtime(runtime)?;
    se_proc::verify_repair_read(database).map_err(native)?;
    require_checkpointed(home)?;
    let mut reader = SqliteReader::with_slots(
        &StoreOptions {
            state_directory: home.to_owned(),
            busy_timeout: Duration::from_millis(250),
        },
        Default::default(),
    )?;
    reader.bind_identity()?;
    let mut db = connection::open_with_name(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI,
        |path| se_proc::sqlite_checkpoint_uri(&path).map(PathBuf::from),
    )?;
    reader.validate_connection(&db, true)?;
    se_proc::verify_repair_read(database).map_err(native)?;
    connection::configure(&db, path, false, reader.timeout)?;
    connection::set_temp_store(&db, path, true)?;
    let result = inventory_at(&mut db, path, &budget, deadline, None);
    reader.validate_connection(&db, true)?;
    db.close()
        .map_err(|(_, error)| context(sql(error), path, StoreIoStage::ReadSnapshot))?;
    se_proc::verify_repair_read(database).map_err(native)?;
    se_proc::verify_repair_read(runtime).map_err(native)?;
    require_checkpointed(home)?;
    Ok((result?, lock))
}

fn claim_runtime(runtime: &se_proc::PermissionRepairPin) -> StoreResult<std::fs::File> {
    use std::{fs::TryLockError, io::Error};
    let path = runtime.path();
    let native = |error| io(error, path, StoreIoStage::Open);
    se_proc::verify_repair_read(runtime).map_err(native)?;
    let source = se_proc::NativeSourcePin::open(path)
        .map_err(|error| native(Error::other(error)))?
        .filter(|source| source.identity() == runtime.snapshot().object)
        .ok_or_else(|| native(Error::other("runtime.lock disappeared or changed identity")))?;
    let lock = source
        .try_clone_file()
        .map_err(|error| native(Error::other(error)))?;
    lock.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => {
            let mut busy = fail(StoreErrorCode::Busy, "runtime.lock is held by the running runtime or another operation");
            busy.remedy.text = "Stop the running host normally with se down, or let the other operation complete, then retry permission repair.".into();
            context(busy, path, StoreIoStage::Open)
        }
        TryLockError::Error(error) => native(error),
    })?;
    source
        .validate_path(path)
        .map_err(|error| native(Error::other(error)))?;
    Ok(lock)
}

fn require_checkpointed(home: &std::path::Path) -> StoreResult<()> {
    for name in ["state.db-wal", "state.db-shm", "state.db-journal"] {
        let path = home.join(name);
        let stage = StoreIoStage::Open;
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(io(error, &path, stage)),
            // A read-only SQLite connection can leave an empty WAL and its index.
            Ok(meta) if name == "state.db-shm" || name == "state.db-wal" && meta.len() == 0 => {
                let pin = se_proc::PermissionRepairPin::open(&path)
                    .map_err(|e| io(std::io::Error::other(e), &path, stage))?
                    .filter(|pin| pin.snapshot().kind == se_proc::PermissionKind::File)
                    .ok_or_else(|| invalid("the SQLite sidecar ceased to be a regular file"))?;
                se_proc::verify_repair_read(&pin).map_err(|e| io(e, &path, stage))?;
            }
            Ok(_) => {
                let mut error = fail(
                    StoreErrorCode::NotReady,
                    format!("SQLite recovery evidence {name} remains"),
                );
                error.remedy.text = "Let the existing runtime close and checkpoint the store, then retry the repair. Preserve all database sidecars.".into();
                return Err(context(error, &path, stage));
            }
        }
    }
    Ok(())
}

fn inventory_at(
    db: &mut Connection,
    path: &std::path::Path,
    budget: &ReadBudget,
    deadline: Instant,
    pinned: Option<&StoreInfo>,
) -> StoreResult<OwnerGuardInventory> {
    db.progress_handler(1000, Some(move || Instant::now() >= deadline))
        .map_err(sql)?;
    let home = path
        .parent()
        .ok_or_else(|| invalid("owner-guard store path has no data home"))?
        .to_owned();
    // Permission repair uses an immutable connection without a read phase.
    let store = pinned.cloned().map_or_else(|| connection::info(db), Ok);
    let result = store
        .and_then(|store| inventory(db, home, budget, deadline, store))
        .map_err(|mut error| {
            if Instant::now() >= deadline {
                error.code = StoreErrorCode::ReadIncomplete;
                error.cause = format!("owner-guard deadline exhausted: {}", error.cause);
            }
            error
        });
    db.progress_handler(0, None::<fn() -> bool>).map_err(sql)?;
    result.map_err(|error| context(error, path, StoreIoStage::ReadSnapshot))
}
fn inventory(
    db: &Connection,
    home: std::path::PathBuf,
    budget: &ReadBudget,
    deadline: Instant,
    store: StoreInfo,
) -> StoreResult<OwnerGuardInventory> {
    if store.state != StoreState::Ready {
        return Err(fail(
            StoreErrorCode::NotReady,
            "owner-guard store is in maintenance",
        ));
    }
    if budget.page.max_bytes.get() < 1024 {
        return Err(fail(
            StoreErrorCode::ReadIncomplete,
            "owner-guard metadata exceeds the byte budget; no inventory returned",
        ));
    }
    let has_process_records = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM processes LIMIT 1)",
            [],
            |row| row.get(0),
        )
        .map_err(sql)?;
    let mut bytes = 1024usize;
    let mut count = 0usize;
    let mut charge = |size: usize| -> StoreResult<()> {
        count += 1;
        bytes = bytes
            .checked_add(size)
            .ok_or_else(|| invalid("owner-guard byte accounting overflow"))?;
        if count > budget.page.limit.get() as usize
            || bytes > budget.page.max_bytes.get() as usize
            || Instant::now() >= deadline
        {
            return Err(fail(
                StoreErrorCode::ReadIncomplete,
                "owner-guard inventory exceeds its item/byte/deadline budget; no partial inventory returned",
            ));
        }
        Ok(())
    };
    let mut owners = Vec::new();
    let mut q = db
        .prepare("SELECT human_id FROM owners ORDER BY human_id LIMIT ?")
        .map_err(sql)?;
    let mut rows = q
        .query([i64::from(budget.page.limit.get()) + 1])
        .map_err(sql)?;
    while let Some(row) = rows.next().map_err(sql)? {
        let id: Vec<u8> = row.get(0).map_err(sql)?;
        let owner = identity::wire(db, "human", &id, &[0])?;
        charge(owner.len() + 64)?;
        owners.push(owner.parse().map_err(invalid)?);
    }
    let mut processes = Vec::new();
    // A durable exit can precede final capture/session closure. Include that
    // exact session's terminal process so startup resumes cleanup before ready.
    // Start the second arm from live sessions, rather than walking exit history.
    let mut q = db.prepare(
        "SELECT project_id,process_id,revision,last_seq,state FROM processes INDEXED BY processes_live
         WHERE ownership_released=0 AND state NOT IN ('exited','historical')
         UNION ALL
         SELECT h.project_id,h.process_id,h.revision,h.last_seq,h.state
         FROM sessions s CROSS JOIN process_data d ON d.target_session_id=s.session_id
         CROSS JOIN processes h ON h.project_id=s.project_id AND h.process_id=d.process_id AND h.last_seq=d.event_seq
         WHERE s.state IN ('prepared','active') AND h.state='exited' AND h.ownership_released=0
         LIMIT ?"
    ).map_err(sql)?;
    let mut rows = q
        .query([i64::from(budget.page.limit.get()) + 1])
        .map_err(sql)?;
    while let Some(row) = rows.next().map_err(sql)? {
        let project: Vec<u8> = row.get(0).map_err(sql)?;
        let id: Vec<u8> = row.get(1).map_err(sql)?;
        let revision = crate::codec::revision(crate::sql_value::value(row, 2).map_err(sql)?)?;
        let seq: i64 = row.get(3).map_err(sql)?;
        let state: String = row.get(4).map_err(sql)?;
        let size = process::stored_size(db, seq)?;
        charge(
            size.checked_add(2048)
                .ok_or_else(|| invalid("owner-guard process size overflow"))?,
        )?;
        let identity =
            process::identity(db, seq, &project, &id, revision.value.get(), &state, true)?;
        processes.push(OwnerGuardProcess {
            project: identity::project_from_key(db, &project)?,
            revision,
            state: process::state(&state)?,
            identity,
        });
    }
    if Instant::now() >= deadline {
        return Err(fail(
            StoreErrorCode::ReadIncomplete,
            "owner-guard deadline exhausted",
        ));
    }
    Ok(OwnerGuardInventory {
        store,
        home,
        owners,
        has_process_records,
        processes,
    })
}
