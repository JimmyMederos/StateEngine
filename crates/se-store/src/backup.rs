//! Protected online snapshots used by automatic backup and clean close.
use crate::{connection, error::*, open::SqliteReader, *};
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read as _,
    path::Path,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
const INDEX: &str = "backup-index.json";
const PENDING: &str = ".se-stage-backup-pending";
/// Generation files kept outside the index, for inspection, before a new
/// backup refuses: each is store-sized, so they must not pile up unnoticed.
const MAX_SET_ASIDE: usize = 2;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: RecordId,
    store: StoreId,
    incarnation: u64,
    schema: u32,
    application: u32,
    through: u64,
    bytes: u64,
    sha256: [u8; 32],
    file: String,
    validated: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    version: u16,
    store: StoreId,
    generations: Vec<Entry>,
}
fn backup_err(msg: impl Into<String>) -> Box<StoreError> {
    fail(StoreErrorCode::BackupFailed, msg)
}
fn check(deadline: Instant) -> StoreResult<()> {
    if Instant::now() >= deadline {
        Err(backup_err("backup deadline exhausted"))
    } else {
        Ok(())
    }
}
fn present(files: &dyn StateFiles, path: &Path) -> StoreResult<File> {
    match files.readback(path)? {
        se_types::Read::Present { value } => Ok(value),
        _ => Err(backup_err(format!(
            "protected backup file not present: {}",
            path.display()
        ))),
    }
}
fn digest(mut file: File, deadline: Instant) -> StoreResult<(u64, [u8; 32])> {
    let mut bytes = 0u64;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        check(deadline)?;
        let count = file.read(&mut buffer).map_err(invalid)?;
        if count == 0 {
            break;
        }
        bytes = bytes
            .checked_add(count as u64)
            .ok_or_else(|| invalid("backup byte length overflow"))?;
        hash.update(&buffer[..count]);
    }
    Ok((bytes, hash.finalize().into()))
}
fn filename(id: RecordId) -> String {
    format!("state-backup-{}.db", uuid::Uuid::from_bytes(*id.as_bytes()))
}
impl Entry {
    fn generation(&self, root: &Path) -> StoreResult<BackupGeneration> {
        if self.file != filename(self.id)
            || !(connection::MIN_SCHEMA..=connection::SCHEMA).contains(&self.schema)
            || self.application != connection::APP
            || self.incarnation == 0
            || !self.validated
        {
            return Err(backup_err(
                "backup manifest has unsupported or inconsistent fields",
            ));
        }
        Ok(BackupGeneration {
            id: self.id,
            through: StorePosition::new_internal(
                self.store.clone(),
                self.incarnation,
                self.through,
            )?,
            schema_version: self.schema,
            bytes: self.bytes,
            sha256: self.sha256,
            path: root.join(&self.file),
        })
    }
}
/// Generations an erasure must replace: every indexed copy predates it. A copy
/// whose bytes changed must be replaced too, so none is hashed here.
pub(crate) fn generation_ids(
    files: &dyn StateFiles,
    home: &Path,
    store: &StoreId,
) -> StoreResult<Vec<RecordId>> {
    let (index, _) = read_index(files, &home.join("backups"), store)?;
    Ok(index.generations.iter().map(|entry| entry.id).collect())
}
/// Indexed generations whose copy ends before sequence `seq` of this incarnation.
/// One from another incarnation cannot be ordered against `seq`, so it counts as earlier.
pub(crate) fn generations_before(
    files: &dyn StateFiles,
    home: &Path,
    info: &StoreInfo,
    seq: u64,
) -> StoreResult<Vec<RecordId>> {
    let (index, _) = read_index(files, &home.join("backups"), &info.id)?;
    Ok(index
        .generations
        .iter()
        .filter(|entry| entry.incarnation != info.incarnation || entry.through < seq)
        .map(|entry| entry.id)
        .collect())
}
/// The parsed index; retained generation bytes are not read here.
fn read_index(
    files: &dyn StateFiles,
    root: &Path,
    store: &StoreId,
) -> StoreResult<(Index, Option<[u8; 32]>)> {
    let file = match files.readback(&root.join(INDEX))? {
        se_types::Read::Absent { .. } => {
            return Ok((
                Index {
                    version: 1,
                    store: store.clone(),
                    generations: Vec::new(),
                },
                None,
            ));
        }
        se_types::Read::Present { value } => value,
        _ => {
            return Err(backup_err("backup index is unreadable, not absent"));
        }
    };
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes).map_err(invalid)?;
    if bytes.len() > 65536 {
        return Err(backup_err("backup index exceeds 64 KiB"));
    }
    let index: Index = serde_json::from_slice(&bytes).map_err(invalid)?;
    if index.version != 1 || index.store != *store || index.generations.len() > 2 {
        return Err(backup_err("backup index version/store/count differs"));
    }
    let mut ids = Vec::new();
    for entry in &index.generations {
        if entry.store != *store || ids.contains(&entry.id) {
            return Err(backup_err(
                "backup index contains foreign or duplicate generations",
            ));
        }
        ids.push(entry.id);
        entry.generation(root)?;
    }
    Ok((index, Some(Sha256::digest(&bytes).into())))
}
/// What a retained generation's file shows now.
enum Retained {
    Intact,
    /// Measured absent: nothing is left to vouch for.
    Absent,
    /// Fully read and different from its record: never vouched for again.
    Changed,
}
fn verify_retained(
    files: &dyn StateFiles,
    root: &Path,
    entry: &Entry,
    deadline: Instant,
) -> StoreResult<Retained> {
    let generation = entry.generation(root)?;
    let file = match files.readback(&generation.path)? {
        se_types::Read::Absent { .. } => return Ok(Retained::Absent),
        se_types::Read::Present { value } => value,
        _ => {
            return Err(backup_err(format!(
                "retained backup generation is unreadable, not absent: {}",
                generation.path.display()
            )));
        }
    };
    Ok(if digest(file, deadline)? == (entry.bytes, entry.sha256) {
        Retained::Intact
    } else {
        Retained::Changed
    })
}
/// Each retained generation is hashed on its own thread while `work` copies and
/// validates the new one here. SHA-256 of a large file is the slowest step, so
/// overlapping it takes the verification off the critical path without skipping it.
/// Also returns each retained generation's state, in index order. A deadline
/// or read failure is no verdict about the bytes and still fails the backup.
fn alongside_retained_checks<T>(
    files: &dyn StateFiles,
    root: &Path,
    index: &Index,
    deadline: Instant,
    work: impl FnOnce() -> StoreResult<T>,
) -> StoreResult<(T, Vec<Retained>)> {
    std::thread::scope(|scope| {
        let checks = index
            .generations
            .iter()
            .map(|entry| scope.spawn(move || verify_retained(files, root, entry, deadline)))
            .collect::<Vec<_>>();
        let done = work();
        // Join every worker, so each failure is reported and none outlives the
        // scope; staging cleanup runs only after all of them have finished.
        let mut verified = Ok(Vec::new());
        for check in checks {
            verified = both(verified, joined(check)).map(|(mut states, state)| {
                states.push(state);
                states
            });
        }
        both(done, verified)
    })
}
fn joined<T>(handle: std::thread::ScopedJoinHandle<'_, StoreResult<T>>) -> StoreResult<T> {
    handle
        .join()
        .unwrap_or_else(|_| Err(backup_err("backup verification thread panicked")))
}
/// Both results, or the first failure with any second failure named in its cause.
fn both<A, B>(first: StoreResult<A>, second: StoreResult<B>) -> StoreResult<(A, B)> {
    match (first, second) {
        (Ok(a), Ok(b)) => Ok((a, b)),
        (Err(mut error), Err(other)) => {
            error.cause.push_str(&format!("; also: {}", other.cause));
            Err(error)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}
/// Generation files the index does not name: a copy whose index publication
/// failed, or one set aside because its bytes changed. They are kept for
/// inspection and never vouched for; past [`MAX_SET_ASIDE`] a backup refuses.
fn unindexed(
    files: &dyn StateFiles,
    root: &Path,
    index: &Index,
    deadline: Instant,
) -> StoreResult<Vec<std::path::PathBuf>> {
    let unindexed = unindexed_paths(files, root, index, deadline)?;
    if unindexed.len() > MAX_SET_ASIDE {
        let names: Vec<String> = unindexed.iter().map(|p| p.display().to_string()).collect();
        return Err(backup_err(format!(
            "{} backup copies outside the backup index are kept for inspection: {}; move or delete them, then retry",
            unindexed.len(),
            names.join(", ")
        )));
    }
    Ok(unindexed)
}
/// Every generation-named file in the backups folder that the index does not name.
fn unindexed_paths(
    files: &dyn StateFiles,
    root: &Path,
    index: &Index,
    deadline: Instant,
) -> StoreResult<Vec<std::path::PathBuf>> {
    let entries = files.list_owned(root, 4096)?;
    if entries.len() > 4096 {
        return Err(backup_err("native backup listing exceeded its bound"));
    }
    let mut unindexed = Vec::new();
    for path in entries {
        check(deadline)?;
        if path.parent() != Some(root) {
            return Err(fail(
                StoreErrorCode::LocationUnsafe,
                "backup listing escaped the held directory",
            ));
        }
        if let Some(name) = path.file_name().and_then(|s| s.to_str())
            && name.starts_with("state-backup-")
            && name.ends_with(".db")
            && !index.generations.iter().any(|e| e.file == name)
        {
            unindexed.push(path);
        }
    }
    Ok(unindexed)
}
/// Remove every backup copy outside the index. Any of them, set aside earlier
/// or left by a failed publication, may hold text an approved erasure removes;
/// the caller holds the backup fence, so no publication is in flight.
pub(crate) fn remove_unindexed(
    files: &dyn StateFiles,
    home: &Path,
    store: &StoreId,
    deadline: Instant,
) -> StoreResult<()> {
    let root = &home.join("backups");
    files.prepare_directory(root)?;
    let (index, _) = read_index(files, root, store)?;
    for path in unindexed_paths(files, root, &index, deadline)? {
        remove_if_present(files, &path, deadline)?;
    }
    Ok(())
}
/// Whether a generation's file is natively absent from the backups folder now.
pub(crate) fn generation_absent(
    files: &dyn StateFiles,
    home: &Path,
    id: RecordId,
) -> StoreResult<bool> {
    let path = home.join("backups").join(filename(id));
    // Only measured absence counts; an unreadable or unknown file is not retired.
    Ok(matches!(
        files.inspect_metadata(&path)?,
        se_types::Read::Absent { .. }
    ))
}
pub(crate) fn remove_if_present(
    files: &dyn StateFiles,
    path: &Path,
    deadline: Instant,
) -> StoreResult<()> {
    match files.readback(path)? {
        se_types::Read::Absent { .. } => Ok(()),
        se_types::Read::Present { value } => {
            let (_, hash) = digest(value, deadline)?;
            files.remove_owned(path, hash)
        }
        _ => Err(backup_err(format!(
            "owned pending file unreadable: {}",
            path.display()
        ))),
    }
}
fn cleanup(files: &dyn StateFiles, root: &Path, deadline: Instant) -> StoreResult<()> {
    for suffix in ["-journal", "-wal", "-shm", ""] {
        remove_if_present(files, &root.join(format!("{PENDING}{suffix}")), deadline)?;
    }
    Ok(())
}
fn wal_limit(files: &dyn StateFiles, root: &Path, context: &BackupContext) -> StoreResult<()> {
    if context.state.abort.load(Ordering::Acquire) {
        return Err(backup_err("backup aborted at the 64 MiB WAL limit"));
    }
    match files.inspect_metadata(&root.join("state.db-wal"))? {
        se_types::Read::Absent { .. } => Ok(()),
        se_types::Read::Present { value } if value.len() < crate::backup_context::MAX_WAL_BYTES => {
            Ok(())
        }
        se_types::Read::Present { .. } => {
            context.state.abort.store(true, Ordering::Release);
            Err(backup_err("backup aborted at the 64 MiB WAL limit"))
        }
        _ => Err(backup_err("WAL length is unreadable, not zero")),
    }
}
fn copy(
    source: Connection,
    files: &dyn StateFiles,
    home: &Path,
    staging: &Path,
    context: &BackupContext,
    deadline: Instant,
) -> StoreResult<StoreInfo> {
    let source_path = home.join("state.db");
    connection::begin_snapshot(&source, &source_path)?;
    let info = connection::info_at(&source, &source_path)?;
    let mut destination = connection::open(
        &staging.join(PENDING),
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    destination
        .execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL")
        .map_err(sql)?;
    {
        let backup = Backup::new(&source, &mut destination).map_err(sql)?;
        loop {
            check(deadline)?;
            wal_limit(files, home, context)?;
            match backup.step(64).map_err(sql)? {
                StepResult::Done => break,
                StepResult::More => std::thread::yield_now(),
                StepResult::Busy | StepResult::Locked => {
                    return Err(backup_err(
                        "online backup is busy; no partial generation published",
                    ));
                }
                _ => {
                    return Err(backup_err("unknown SQLite backup step result"));
                }
            }
        }
    }
    source.execute_batch("ROLLBACK").map_err(sql)?;
    source.close().map_err(|(_, e)| sql(e))?;
    destination
        .execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL")
        .map_err(sql)?;
    destination.close().map_err(|(_, e)| sql(e))?;
    Ok(info)
}
fn validate(path: &Path, expected: &StoreInfo, deadline: Instant) -> StoreResult<()> {
    check(deadline)?;
    let mut c = connection::connect(path, false, Duration::ZERO)?;
    c.progress_handler(1000, Some(move || Instant::now() >= deadline))
        .map_err(sql)?;
    let observed = connection::info_at(&c, path)?;
    if observed.id != expected.id
        || observed.incarnation != expected.incarnation
        || observed.schema_version != expected.schema_version
        || observed.state != StoreState::Ready
        || observed.head != expected.head
    {
        return Err(backup_err(
            "independently reopened backup header/high-water differs",
        ));
    }
    let integrity: String = c
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(sql)?;
    if integrity != "ok" {
        return Err(backup_err(format!("backup integrity failed: {integrity}")));
    }
    let mut q = c.prepare("PRAGMA foreign_key_check").map_err(sql)?;
    if q.query([]).map_err(sql)?.next().map_err(sql)?.is_some() {
        return Err(backup_err("backup foreign-key check failed"));
    }
    drop(q);
    c.close().map_err(|(_, e)| sql(e))?;
    check(deadline)
}
/// Validate the pending copy and hash it; both only read it, so they overlap.
/// Windows byte-range locks are mandatory: the validating connection briefly
/// locks SQLite's lock byte at 1 GiB, which a concurrent read would hit there.
fn validate_and_digest(
    files: &dyn StateFiles,
    pending: &Path,
    expected: &StoreInfo,
    deadline: Instant,
) -> StoreResult<(u64, [u8; 32])> {
    let hash = || digest(present(files, pending)?, deadline);
    if cfg!(windows) {
        validate(pending, expected, deadline)?;
        return hash();
    }
    std::thread::scope(|scope| {
        let hashed = scope.spawn(hash);
        let validated = validate(pending, expected, deadline);
        both(validated, joined(hashed)).map(|((), hashed)| hashed)
    })
}
fn publish_generation(
    files: &dyn StateFiles,
    dirs: (&Path, &Path, &Path),
    info: &StoreInfo,
    index: &mut Index,
    old_hash: Option<[u8; 32]>,
    (bytes, hash): (u64, [u8; 32]),
) -> StoreResult<BackupReport> {
    let (root, staging, stage_path) = dirs;
    let now = connection::now()?;
    let mut entropy = Sha256::new();
    entropy.update(hash);
    entropy.update(
        stage_path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| invalid("native staging name is not ASCII"))?
            .as_bytes(),
    );
    entropy.update(now.to_be_bytes());
    let random: [u8; 10] = entropy.finalize()[..10].try_into().map_err(invalid)?;
    let id = RecordId::from_parts(u64::try_from(now / 1000).map_err(invalid)?, random)?;
    let entry = Entry {
        id,
        store: info.id.clone(),
        incarnation: info.incarnation,
        schema: info.schema_version,
        application: connection::APP,
        through: info.head.as_ref().map(StorePosition::sequence).unwrap_or(0),
        bytes,
        sha256: hash,
        file: filename(id),
        validated: true,
    };
    let destination = root.join(&entry.file);
    files.publish_no_replace(&staging.join(PENDING), &destination)?;
    // Once the copy is published, failures name it; never delete an unknown winner.
    let published = entry.generation(root)?;
    let old = (index.generations.len() == 2).then(|| index.generations.remove(0));
    index.generations.push(entry);
    let pointer = serde_json::to_vec(index).map_err(invalid)?;
    let publication = (|| {
        files.replace_owned(&root.join(INDEX), old_hash, &pointer)?;
        let mut observed = Vec::new();
        present(files, &root.join(INDEX))?
            .take(65537)
            .read_to_end(&mut observed)
            .map_err(invalid)?;
        if observed != pointer {
            return Err(backup_err("backup index publication readback differs"));
        }
        Ok(())
    })();
    if let Err(mut error) = publication {
        // The new immutable copy is retained if pointer publication may have happened.
        error.cause.push_str(&format!(
            "; new generation retained at {}; prior generations retained",
            published.path.display()
        ));
        return Err(error);
    }
    let mut removed = Vec::new();
    if let Some(old) = old {
        let path = root.join(&old.file);
        files.remove_owned(&path, old.sha256).map_err(|mut error| {
            error.cause.push_str(&format!(
                "; new generation published, oldest retained at {}",
                path.display()
            ));
            error
        })?;
        removed.push(old.id);
    }
    let retained = index
        .generations
        .iter()
        .map(|e| e.generation(root))
        .collect::<StoreResult<Vec<_>>>()?;
    Ok(BackupReport {
        published,
        retained,
        removed,
        set_aside: Vec::new(),
        missing: Vec::new(),
    })
}
pub(crate) fn run(
    options: &StoreOptions,
    lease: &dyn RuntimeLease,
    context: BackupContext,
    duration: Duration,
    held: Option<&crate::backup_context::Fence>,
) -> StoreResult<BackupReport> {
    let deadline = Instant::now()
        .checked_add(duration)
        .ok_or_else(|| invalid("backup deadline overflow"))?;
    check(deadline)?;
    let home = &options.state_directory;
    let root = &home.join("backups");
    let staging = &home.join("staging");
    if home.join("state.db") != context.state.path {
        return Err(fail(
            StoreErrorCode::GenerationChanged,
            "backup options do not name the bound state home",
        ));
    }
    let files = lease.files();
    if !matches!(
        files.inspect_metadata(&context.state.path)?,
        se_types::Read::Present { .. }
    ) {
        return Err(backup_err(
            "protected backup source metadata is not present",
        ));
    }
    // Native retirement is also required for crash-left pending artifacts.
    let mut reader = SqliteReader::with_slots(options, context.state.slots.clone())?;
    reader.timeout = options.busy_timeout.min(duration);
    reader.bind_identity()?;
    let _slot = reader.slots.acquire()?;
    let source = reader.connect()?;
    let pre = connection::info_at(&source, &reader.path)?;
    let identity = crate::open::validate_lease(&pre, lease, LeaseMode::Host)?;
    let pin = context.pin(&pre, &identity, &reader.path, held)?;
    let mut allocated_stage = None;
    let result = (|| -> StoreResult<BackupReport> {
        files.prepare_directory(root)?;
        files.prepare_directory(staging)?;
        let (mut index, old_hash) = read_index(files, root, &pre.id)?;
        let mut set_aside = unindexed(files, root, &index, deadline)?;
        cleanup(files, staging, deadline)?;
        let stage = files.create_staging(staging)?;
        let stage_path = stage.path.clone();
        allocated_stage = Some(stage_path.clone());
        drop(stage.file);
        // A fixed reserved pending name makes interrupted copies independently discoverable.
        files.publish_no_replace(&stage_path, &staging.join(PENDING))?;
        let ((info, copied_digest), states) =
            alongside_retained_checks(files, root, &index, deadline, || {
                let copied = copy(source, files, home, staging, &context, deadline);
                pin.release_reader(); // keep the pending-generation reservation through publication/cleanup.
                let info = copied?;
                let pending = staging.join(PENDING);
                let hashed = validate_and_digest(files, &pending, &info, deadline)?;
                Ok((info, hashed))
            })?;
        // A retained copy that is gone or whose bytes changed leaves the index
        // instead of failing every later backup. It is reported, never removed
        // or vouched for again; a changed file stays in place for inspection.
        let mut states = states.into_iter();
        let mut missing = Vec::new();
        index.generations.retain(|entry| match states.next() {
            Some(Retained::Intact) | None => true,
            Some(Retained::Absent) => {
                missing.push(entry.id);
                false
            }
            Some(Retained::Changed) => {
                set_aside.push(root.join(&entry.file));
                false
            }
        });
        let report = publish_generation(
            files,
            (root, staging, &stage_path),
            &info,
            &mut index,
            old_hash,
            copied_digest,
        )?;
        Ok(BackupReport {
            set_aside,
            missing,
            ..report
        })
    })();
    if let Err(mut error) = result {
        // Removing a store-sized staging copy gets this backup's own bound again.
        let cleanup_deadline = Instant::now().checked_add(duration).unwrap_or(deadline);
        let cleanup_result = cleanup(files, staging, cleanup_deadline).and_then(|()| {
            allocated_stage.as_deref().map_or(Ok(()), |path| {
                remove_if_present(files, path, cleanup_deadline)
            })
        });
        if let Err(cleanup_error) = cleanup_result {
            error.cause.push_str(&format!(
                "; pending cleanup refused: {}",
                cleanup_error.cause
            ));
        }
        return Err(error);
    }
    result
}
/// The recorded store and generations; an absent backups folder lists none.
fn listed_generations(
    files: &se_proc::NativeStateFiles,
    root: &Path,
) -> StoreResult<(Option<StoreId>, Vec<Entry>)> {
    let index = match files.readback(&root.join(INDEX)) {
        Ok(index) => index,
        // No backups folder yet means no generations, not an unreadable store.
        Err(e)
            if e.source
                .as_ref()
                .is_some_and(|s| s.kind() == std::io::ErrorKind::NotFound) =>
        {
            None
        }
        Err(e) => return Err(fail(StoreErrorCode::Unreadable, e.to_string())),
    };
    let Some(file) = index else {
        return Ok((None, Vec::new()));
    };
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes).map_err(invalid)?;
    let index: Index = serde_json::from_slice(&bytes).map_err(invalid)?;
    if bytes.len() > 65536 || index.version != 1 || index.generations.len() > 2 {
        return Err(backup_err("backup index has an unsupported form"));
    }
    Ok((Some(index.store), index.generations))
}
/// The newest backup of `store` whose file still exists. Digests are not checked.
pub(crate) fn newest_existing(
    home: &Path,
    store: &StoreId,
) -> StoreResult<Option<std::path::PathBuf>> {
    let unreadable = |e: se_proc::StateFileError| fail(StoreErrorCode::Unreadable, e.to_string());
    let root = home.join("backups");
    let files = se_proc::NativeStateFiles::open(home).map_err(unreadable)?;
    let (owner, mut entries) = listed_generations(&files, &root)?;
    if owner.is_some_and(|owner| owner != *store) || entries.iter().any(|e| e.store != *store) {
        return Err(backup_err("the backup index belongs to another store"));
    }
    entries.sort_by_key(|e| std::cmp::Reverse((e.incarnation, e.through)));
    for entry in &entries {
        let path = entry.generation(&root)?.path;
        if files.inspect_metadata(&path).map_err(unreadable)?.is_some() {
            return Ok(Some(path));
        }
    }
    Ok(None)
}
/// Every indexed automatic generation, each checked against its recorded size
/// and digest; one that fails is reported unreadable, never dropped. It reads
/// native files only, so it still answers when the live store is unreadable.
pub(crate) fn inventory(
    options: &StoreOptions,
    budget: ReadBudget,
) -> StoreResult<se_types::Page<se_types::Read<BackupGeneration>>> {
    use se_types::{Omission, Read, Sequence, Source, StopReason, Window, WindowFields};
    let started = Instant::now();
    let unreadable = |e: se_proc::StateFileError| fail(StoreErrorCode::Unreadable, e.to_string());
    let home = &options.state_directory;
    let root = home.join("backups");
    let files = se_proc::NativeStateFiles::open(home).map_err(unreadable)?;
    let (store, entries) = listed_generations(&files, &root)?;
    // Hashing is the work bounded here, so the caller's bound grows with the
    // recorded size of what must be hashed; a large store's copies still verify.
    let recorded = entries
        .iter()
        .fold(0u64, |sum, e| sum.saturating_add(e.bytes));
    let deadline = started
        .checked_add(budget.deadline)
        .and_then(|at| at.checked_add(crate::backup_allowance::bytes_allowance(recorded)))
        .ok_or_else(|| invalid("backup inventory deadline overflow"))?;
    if entries.len() > budget.page.limit.get() as usize {
        return Err(fail(
            StoreErrorCode::ReadBudgetTooSmall,
            format!(
                "the backup inventory needs room for {} generations",
                entries.len()
            ),
        ));
    }
    let mut items = Vec::with_capacity(entries.len());
    for entry in &entries {
        check(deadline)?;
        let verified = entry.generation(&root).and_then(|generation| {
            let file = files
                .readback(&generation.path)
                .map_err(unreadable)?
                .ok_or_else(|| backup_err("the generation file is absent"))?;
            let (bytes, sha256) = digest(file, deadline)?;
            if (bytes, sha256) != (generation.bytes, generation.sha256) {
                return Err(backup_err(
                    "the generation no longer matches its recorded digest",
                ));
            }
            Ok(generation)
        });
        items.push(match verified {
            Ok(value) => Read::Present { value },
            Err(error) => Read::Unreadable {
                source: root.join(&entry.file).display().to_string(),
                reason: error.cause,
                error: None,
            },
        });
    }
    let failed = items
        .iter()
        .filter(|i| !matches!(i, Read::Present { .. }))
        .count() as u64;
    let window = Window::new(WindowFields {
        // With no index yet, the backups folder itself is what was read.
        source: match store {
            Some(store) => Source::Store {
                store,
                project: None,
            },
            None => Source::Configuration {
                location: root.display().to_string(),
            },
        },
        from: Sequence::new(0).map_err(invalid)?,
        to: Sequence::new(items.len() as u64).map_err(invalid)?,
        start_cursor: None,
        end_cursor: None,
        returned: items.len() as u64,
        limit: budget.page.limit,
        bytes: 0,
        max_bytes: budget.page.max_bytes,
        omitted_before: Omission::None,
        omitted_after: Omission::None,
        unreadable: failed,
        stop_reason: StopReason::Exhausted,
    })
    .map_err(invalid)?;
    se_types::Page::new(items, window, None).map_err(invalid)
}
