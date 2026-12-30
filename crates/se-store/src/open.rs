mod copy;
mod create;
mod existing;
mod untouched;
use crate::{connection, error::*, read::SqliteSnapshot, transaction::Engine, *};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use se_types::{Page, Read};
use std::{num::NonZeroU32, path::PathBuf, sync::Arc, time::Duration};
use untouched::ReadMode;
pub use untouched::{IdleHome, MigrationPolicy, SchemaFit, StoreSchema, UntouchedStore};
/// The database, its log and its log index, each by identity or absent.
pub(crate) type StoreFiles = [Option<se_proc::NativeFileIdentity>; 3];
pub struct SqliteFactory;
#[derive(Clone)]
pub struct SqliteReader {
    pub(crate) path: PathBuf,
    identity: Option<se_proc::NativeFileIdentity>,
    pub(crate) timeout: Duration,
    pub(crate) slots: crate::read_slots::ReadSlots,
    mode: ReadMode,
}
pub struct SqliteDirect {
    pub(crate) reader: SqliteReader,
    pub(crate) engine: Engine,
}
pub struct SqliteHost {
    pub(crate) reader: SqliteReader,
    pub(crate) engine: Engine,
    pub(crate) context: BackupContext,
    // Declared after engine so SQLite closes before custody is released.
    pub(crate) lease: Option<Arc<dyn RuntimeLease>>,
}
impl SqliteHost {
    fn require_checkpoint_home(&self, lease: &dyn RuntimeLease) -> StoreResult<()> {
        if !lease
            .checkpoint_allowed()
            .map_err(|e| fail(StoreErrorCode::Unreadable, e.to_string()))?
        {
            return Err(fail(
                StoreErrorCode::SourceChanged,
                "host home displaced before checkpoint",
            ));
        }
        self.reader.validate_connection(&self.engine.db, true)
    }

    fn maintenance(reader: SqliteReader, mut engine: Engine) -> StoreResult<Self> {
        let context = BackupContext::bound(
            &connection::info(&engine.db)?,
            engine.identity.generation,
            reader.path.clone(),
            reader.slots.clone(),
        );
        engine.backup = Some(context.clone());
        Ok(Self {
            reader,
            engine,
            context,
            lease: None,
        })
    }
}
impl SqliteReader {
    pub(crate) fn with_slots(
        o: &StoreOptions,
        slots: crate::read_slots::ReadSlots,
    ) -> StoreResult<Self> {
        if !o.state_directory.is_absolute() {
            return Err(fail(
                StoreErrorCode::LocationUnsafe,
                "state directory must be resolved and absolute",
            ));
        }
        Ok(Self {
            path: o.state_directory.join("state.db"),
            identity: None,
            timeout: o.busy_timeout,
            slots,
            mode: ReadMode::Ordinary,
        })
    }
    /// The options this reader was opened with.
    pub(crate) fn options(&self) -> StoreResult<StoreOptions> {
        let parent = self.path.parent();
        Ok(StoreOptions {
            state_directory: parent.ok_or_else(|| invalid("state path parent"))?.into(),
            busy_timeout: self.timeout,
        })
    }
    pub(crate) fn connect(&self) -> StoreResult<Connection> {
        match se_proc::NativeFileIdentity::observe(&self.path) {
            Ok(named) => self.require_identity(named)?,
            // Let the actual read-only SQLite open report CANTOPEN, retaining
            // its native diagnostics. A file appearing during that open must
            // still match the retained identity at the check below.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(self.identity_observation_error(e)),
        }
        self.connect_bound(true)
    }
    pub(crate) fn connect_bound(&self, check_path: bool) -> StoreResult<Connection> {
        let check = |db: &Connection| self.validate_connection(db, check_path);
        let db = if self.mode.immutable(&self.path) {
            connection::connect_immutable_checked(&self.path, self.timeout, check)?
        } else {
            connection::connect_checked(&self.path, false, self.timeout, check)?
        };
        if self.mode.untouched() {
            connection::set_temp_store(&db, &self.path, true)?;
        }
        Ok(db)
    }
    /// The home's `state.db`, also while this reader opens a private copy of it.
    pub(crate) fn store_path(&self) -> &std::path::Path {
        match &self.mode {
            ReadMode::Copied(copy) => copy.source(),
            ReadMode::Ordinary | ReadMode::Stopped | ReadMode::Idle { .. } => &self.path,
        }
    }
    /// The files an ordinary open would read now; `None` when one of them is
    /// anything but absent or a readable regular file.
    pub(crate) fn observe_files(&self) -> Option<StoreFiles> {
        let mut files = StoreFiles::default();
        let names = ["state.db", "state.db-wal", "state.db-shm"];
        for (file, name) in files.iter_mut().zip(names) {
            let path = self.path.with_file_name(name);
            *file = match se_proc::NativeFileIdentity::observe_readable(&path) {
                Ok(found) => Some(found),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return None,
            };
        }
        Some(files)
    }
    /// Whether an idle connection that read `files` may serve another snapshot:
    /// only while an ordinary open would read the same ones. An immutable one
    /// never notices a log, so it serves only while no sidecar exists.
    pub(crate) fn reusable(&self, db: &Connection, files: &StoreFiles) -> bool {
        let sees_changes = match &self.mode {
            ReadMode::Ordinary | ReadMode::Idle { .. } | ReadMode::Copied(_) => true,
            ReadMode::Stopped => self.mode.immutable(&self.path),
        };
        sees_changes
            && self.observe_files().as_ref() == Some(files)
            && self.validate_connection(db, true).is_ok()
    }
    pub(crate) fn bind_identity(&mut self) -> StoreResult<()> {
        self.identity = Some(
            se_proc::NativeFileIdentity::observe(&self.path)
                .map_err(|e| io(e, &self.path, StoreIoStage::Open))?,
        );
        Ok(())
    }
    pub(crate) fn validate_connection(&self, db: &Connection, check_path: bool) -> StoreResult<()> {
        #[cfg(unix)]
        let matches = se_proc::NativeFileIdentity::sqlite_path_moved(db).map(|moved| !moved);
        #[cfg(windows)]
        let matches = se_proc::NativeFileIdentity::observe_sqlite(db)
            .map(|opened| self.identity == Some(opened));
        let matches = matches.map_err(|error| {
            let unsupported = error.kind() == std::io::ErrorKind::Unsupported;
            let mut error = io(error, &self.path, StoreIoStage::Open);
            if unsupported {
                error.remedy.text = "Preserve the existing store. Install a supported distribution using SQLite's native platform VFS, then reopen the store. The named native file control must be available; do not initialize over the existing store.".into();
            }
            error
        })?;
        if !matches {
            return Err(self.identity_changed("SQLite's opened database file no longer matches"));
        }
        if check_path || cfg!(unix) {
            self.validate_identity()?;
        }
        Ok(())
    }
    pub(crate) fn identity_observation_error(&self, error: std::io::Error) -> Box<StoreError> {
        if error.kind() == std::io::ErrorKind::InvalidInput {
            self.identity_changed(format!(
                "database file is no longer a regular non-link file: {error}"
            ))
        } else {
            io(error, &self.path, StoreIoStage::Open)
        }
    }
    pub(crate) fn require_identity(&self, named: se_proc::NativeFileIdentity) -> StoreResult<()> {
        if self.identity != Some(named) {
            return Err(self.identity_changed("database file identity changed"));
        }
        Ok(())
    }
    fn identity_changed(&self, cause: impl Into<String>) -> Box<StoreError> {
        let mut error = fail(StoreErrorCode::SourceChanged, cause);
        error.remedy.text = "Preserve the database and its sidecars. Restore the intended state file, then reopen the store reader before retrying.".into();
        context(error, &self.path, StoreIoStage::Open)
    }
}
impl SqliteFactory {
    /// Open an existing read-only store with an immutable capacity of 2–8.
    /// All clones share this budget, including snapshots and private lookups.
    /// Opening a separate reader creates a separate budget; the ordinary
    /// StoreFactory::open_reader constructor continues to use two slots.
    pub fn open_reader_with_capacity(
        options: &StoreOptions,
        capacity: NonZeroU32,
    ) -> StoreResult<Read<SqliteReader>> {
        Self::existing_with_slots(options, crate::read_slots::ReadSlots::new(capacity)?)
    }
    /// Open a writable connection, verifying native file identity and SQLite
    /// header (`application_id` and schema range) BEFORE `configure` runs any
    /// write pragmas (`PRAGMA journal_mode=WAL`), so refusals never mutate a
    /// foreign or too-new file.
    pub(crate) fn open_verified_writer(
        reader: &SqliteReader,
        timeout: Duration,
    ) -> StoreResult<(Connection, StoreInfo)> {
        let mut verified_info = None;
        let db = connection::connect_checked(&reader.path, true, timeout, |db| {
            reader.validate_connection(db, true)?;
            db.busy_timeout(timeout)
                .map_err(|error| sqlite_context(error, &reader.path, StoreIoStage::Open))?;
            verified_info = Some(connection::info_at(db, &reader.path)?);
            Ok(())
        })?;
        let info = verified_info.ok_or_else(|| {
            context(
                invalid("verified writer open returned no store info"),
                &reader.path,
                StoreIoStage::Open,
            )
        })?;
        Ok((db, info))
    }
    /// Read the schema again under the writer's own lease, through SQLite: a
    /// plain file handle here could cancel the locks of this process's readers.
    fn refuse_migration(reader: &SqliteReader) -> StoreResult<()> {
        let mut reader = reader.clone();
        reader.mode = ReadMode::Stopped;
        let info = reader.info()?;
        untouched::needs_migration(&reader.options()?.state_directory, &info).map_or(Ok(()), Err)
    }
    /// Open this home's host writer. No user configuration surface grows.
    #[doc(hidden)]
    pub fn open_host_writer(
        o: &StoreOptions,
        lease: &dyn RuntimeLease,
        migration: MigrationPolicy,
    ) -> StoreResult<Read<SqliteHost>> {
        match Self::existing_protected(o, lease)? {
            Read::Present { value: reader } => {
                match migration {
                    MigrationPolicy::Upgrade => {}
                    MigrationPolicy::Refuse => Self::refuse_migration(&reader)?,
                }
                let (db, info) = Self::open_verified_writer(&reader, o.busy_timeout)?;
                let identity = crate::open::validate_lease(&info, lease, LeaseMode::Host)?;
                crate::erasure::permit::install(&db)?;
                // Skip BackupContext construction and migration::upgrade's
                // redundant info() read on current-schema starts.
                if info.schema_version < connection::SCHEMA {
                    let context = BackupContext::bound(
                        &info,
                        identity.generation,
                        reader.path.clone(),
                        reader.slots.clone(),
                    );
                    crate::migration::upgrade(&db, o, lease, context)?;
                }
                connection::set_temp_store(&db, &reader.path, true)?;
                let reader_path = reader.path.clone();
                Ok(Read::Present {
                    value: SqliteHost::maintenance(
                        reader,
                        Engine {
                            db,
                            path: reader_path,
                            timeout: o.busy_timeout,
                            identity,
                            poisoned: false,
                            pending: Vec::new(),
                            maintenance: None,
                            backup: None,
                            checkpoints: Default::default(),
                            temp_store_memory: true,
                        },
                    )?,
                })
            }
            Read::Absent { checked } => Ok(Read::Absent { checked }),
            Read::Unreadable {
                source,
                reason,
                error,
            } => Ok(Read::Unreadable {
                source,
                reason,
                error,
            }),
            Read::Unknown { what } => Ok(Read::Unknown { what }),
        }
    }
}
impl StoreFactory for SqliteFactory {
    type Reader = SqliteReader;
    type Direct = SqliteDirect;
    type Host = SqliteHost;
    fn open_reader(o: &StoreOptions) -> StoreResult<Read<Self::Reader>> {
        Self::existing(o)
    }
    fn open_direct(o: &StoreOptions, lease: &dyn RuntimeLease) -> StoreResult<Read<Self::Direct>> {
        match Self::existing_protected(o, lease)? {
            Read::Present { value: reader } => {
                let (db, info) = Self::open_verified_writer(&reader, o.busy_timeout)?;
                let identity = crate::open::validate_lease(&info, lease, LeaseMode::DirectClient)?;
                connection::set_temp_store(&db, &reader.path, true)?;
                let reader_path = reader.path.clone();
                Ok(Read::Present {
                    value: SqliteDirect {
                        reader,
                        engine: Engine {
                            db,
                            path: reader_path,
                            timeout: o.busy_timeout,
                            identity,
                            poisoned: false,
                            pending: Vec::new(),
                            maintenance: None,
                            backup: None,
                            checkpoints: Default::default(),
                            temp_store_memory: true,
                        },
                    },
                })
            }
            Read::Absent { checked } => Ok(Read::Absent { checked }),
            Read::Unreadable {
                source,
                reason,
                error,
            } => Ok(Read::Unreadable {
                source,
                reason,
                error,
            }),
            Read::Unknown { what } => Ok(Read::Unknown { what }),
        }
    }
    fn open_host(o: &StoreOptions, lease: &dyn RuntimeLease) -> StoreResult<Read<Self::Host>> {
        Self::open_host_writer(o, lease, MigrationPolicy::Upgrade)
    }
    fn create_direct(
        o: &StoreOptions,
        lease: &dyn RuntimeLease,
        id: StoreId,
    ) -> StoreResult<Self::Direct> {
        let (reader, engine) = Self::create_engine(o, lease, id, LeaseMode::DirectClient)?;
        Ok(SqliteDirect { reader, engine })
    }
    fn create(o: &StoreOptions, lease: &dyn RuntimeLease, id: StoreId) -> StoreResult<Self::Host> {
        let (reader, engine) = Self::create_engine(o, lease, id, LeaseMode::Host)?;
        SqliteHost::maintenance(reader, engine)
    }
    fn backup(
        options: &StoreOptions,
        lease: Arc<dyn RuntimeLease>,
        context: BackupContext,
        deadline: Duration,
    ) -> StoreResult<BackupReport> {
        crate::backup::run(options, &*lease, context, deadline, None)
    }
    fn erasure_plan(
        options: &StoreOptions,
        targets: Vec<EraseTarget>,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<ErasurePlan> {
        crate::erasure::plan(options, targets, lease)
    }
    fn inspect_backups(
        options: &StoreOptions,
        budget: ReadBudget,
    ) -> StoreResult<Page<Read<BackupGeneration>>> {
        crate::backup::inventory(options, budget)
    }
    fn recovery_receipt(
        options: &StoreOptions,
        request: &RequestIdentity,
        admission: &Admission,
    ) -> StoreResult<Read<RestoreReceipt>> {
        crate::restore::receipt(options, request, admission)
    }
    fn restore_backup(
        options: &StoreOptions,
        backup: BackupGeneration,
        request: &RequestIdentity,
        target: StoreId,
        admission: &Admission,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<RestoreOutcome<Self::Host>> {
        crate::restore::restore(options, backup, request, target, admission, lease)
    }
    fn backup_owners(
        options: &StoreOptions,
        files: &dyn StateFiles,
        backup: &BackupGeneration,
    ) -> StoreResult<Vec<se_types::HumanId>> {
        crate::restore::owners(options, files, backup)
    }
}
impl ReadStore for SqliteReader {
    type Snapshot = SqliteSnapshot;
    fn info(&self) -> StoreResult<StoreInfo> {
        let info = connection::info_at(&self.connect()?, &self.path)?;
        self.validate_identity()?;
        Ok(info)
    }
    fn snapshot(&self, scope: ReadScope) -> StoreResult<Self::Snapshot> {
        SqliteSnapshot::open(self, scope)
    }
    fn runtime_owner(&self) -> StoreResult<Read<RuntimeOwnerHead>> {
        let phase = self.read_phase()?;
        let result = phase.runtime_owner();
        phase.finish(result)
    }
    fn owner_guard(
        &self,
        files: &dyn StateFiles,
        budget: ReadBudget,
    ) -> StoreResult<OwnerGuardInventory> {
        crate::owner_guard::read(self, files, budget)
    }
    fn credential(&self, hash: [u8; 32]) -> StoreResult<Read<CredentialRecord>> {
        let phase = self.read_phase()?;
        let result = phase.credential(hash);
        phase.finish(result)
    }
    fn inspect_backups(&self, b: ReadBudget) -> StoreResult<Page<Read<BackupGeneration>>> {
        SqliteFactory::inspect_backups(&self.options()?, b)
    }
}
macro_rules! delegate_reads {
    ($t:ty) => {
        impl ReadStore for $t {
            type Snapshot = SqliteSnapshot;
            fn info(&self) -> StoreResult<StoreInfo> {
                self.reader.info()
            }
            fn snapshot(&self, s: ReadScope) -> StoreResult<Self::Snapshot> {
                self.reader.snapshot(s)
            }
            fn runtime_owner(&self) -> StoreResult<Read<RuntimeOwnerHead>> {
                self.reader.runtime_owner()
            }
            fn owner_guard(
                &self,
                files: &dyn StateFiles,
                budget: ReadBudget,
            ) -> StoreResult<OwnerGuardInventory> {
                self.reader.owner_guard(files, budget)
            }
            fn credential(&self, h: [u8; 32]) -> StoreResult<Read<CredentialRecord>> {
                self.reader.credential(h)
            }
            fn inspect_backups(&self, b: ReadBudget) -> StoreResult<Page<Read<BackupGeneration>>> {
                self.reader.inspect_backups(b)
            }
        }
    };
}
delegate_reads!(SqliteDirect);
delegate_reads!(SqliteHost);
macro_rules! staging {
    ($t:ty) => {
        impl TextStaging for $t {
            fn stage_text(
                &self,
                source: &mut dyn std::io::Read,
                maximum: u64,
                lease: &dyn RuntimeLease,
            ) -> StoreResult<StagedText> {
                crate::staging::stage(
                    &self.reader.path,
                    &connection::info(&self.engine.db)?,
                    &self.engine.identity,
                    source,
                    maximum,
                    lease,
                )
            }
        }
    };
}
staging!(SqliteDirect);
staging!(SqliteHost);
impl DirectStore for SqliteDirect {
    fn append(
        &mut self,
        batch: AtomicBatch,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<CommitReceipt> {
        self.engine
            .reopen(&self.reader.path, self.reader.timeout, lease)?;
        let identity = crate::open::validate_lease(
            &connection::info(&self.engine.db)?,
            lease,
            LeaseMode::DirectClient,
        )?;
        if identity.generation != self.engine.identity.generation {
            return Err(fail(
                StoreErrorCode::GenerationChanged,
                "direct generation changed",
            ));
        }
        let (mut results, _) = self.engine.group(vec![(batch, None)], false)?;
        results
            .pop()
            .ok_or_else(|| invalid("direct commit returned no operation"))?
    }
    fn close(self) -> StoreResult<()> {
        self.engine.require_resolved()?;
        self.engine.db.close().map_err(|(_, e)| sql(e))
    }
}
impl HostStore for SqliteHost {
    type Writer = crate::writer::SqliteWriter;
    fn runtime_ownership_fact(&self, id: se_types::EventId) -> StoreResult<Read<StoredEvent>> {
        let s = vec![0];
        let k = crate::identity::key(&self.engine.db, "event", id.as_str(), &s, false)?;
        let seq:Option<i64>=self.engine.db.query_row("SELECT seq FROM events WHERE event_id=? AND kind IN ('runtime.owner','runtime.handover') AND project_id IS NULL",[k],|r|crate::sql_value::value(r,0)).optional().map_err(sql)?;
        match seq {
            None => Ok(Read::Absent {
                checked: "private runtime event ID absent".into(),
            }),
            Some(s) => Ok(Read::Present {
                value: crate::read::load_event(
                    &self.engine.db,
                    s,
                    &connection::info(&self.engine.db)?,
                )?,
            }),
        }
    }
    fn backup_context(&self) -> BackupContext {
        self.context.clone()
    }
    fn start_writer(
        self,
        options: WriterOptions,
        lease: Arc<dyn RuntimeLease>,
    ) -> StoreResult<Self::Writer> {
        crate::writer::start(self, options, lease)
    }
    fn record_runtime_ownership(
        &mut self,
        b: AtomicBatch,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<CommitReceipt> {
        self.engine
            .reopen(&self.reader.path, self.reader.timeout, lease)?;
        crate::open::validate_lease(&connection::info(&self.engine.db)?, lease, LeaseMode::Host)?;
        if b.events.len() != 1
            || !matches!(b.events[0].body, EventBody::RuntimeOwnerEstablished { .. })
        {
            return Err(invalid(
                "exclusive ownership requires one runtime.owner fact",
            ));
        }
        let (mut r, _) = self.engine.group(vec![(b, None)], true)?;
        r.pop()
            .ok_or_else(|| invalid("ownership receipt missing"))?
    }
    fn record_first_binding(
        &mut self,
        binding: FirstBinding,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<FirstBindingReceipt> {
        self.engine
            .reopen(&self.reader.path, self.reader.timeout, lease)?;
        crate::open::validate_lease(&connection::info(&self.engine.db)?, lease, LeaseMode::Host)?;
        self.engine.first_binding(binding)
    }
    fn checkpoint(
        &mut self,
        mode: CheckpointMode,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<CheckpointReport> {
        self.require_checkpoint_home(lease)?;
        crate::open::validate_lease(&connection::info(&self.engine.db)?, lease, LeaseMode::Host)?;
        let gate = self.engine.checkpoints.gate.clone();
        let _permit = gate.acquire(self.engine.timeout)?;
        let report = self
            .engine
            .db
            .query_row(
                match mode {
                    CheckpointMode::Passive => "PRAGMA wal_checkpoint(PASSIVE)",
                    CheckpointMode::Truncate => "PRAGMA wal_checkpoint(TRUNCATE)",
                },
                [],
                |r| {
                    Ok(CheckpointReport {
                        busy: crate::sql_value::value::<i64>(r, 0)? != 0,
                        wal_frames: crate::sql_value::value(r, 1)?,
                        checkpointed_frames: crate::sql_value::value(r, 2)?,
                    })
                },
            )
            .map_err(sql);
        self.engine.maintenance = match &report {
            Ok(value) if !value.busy && value.checkpointed_frames >= value.wal_frames => None,
            Ok(_) => Some(fail(StoreErrorCode::Busy, "checkpoint has pending frames")),
            Err(error) => Some(error.clone()),
        };
        self.engine
            .checkpoint_finished(self.engine.maintenance.is_none());
        report
    }
    fn erase(
        &mut self,
        plan: ErasurePlan,
        approval: ErasureApproval,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<ErasureReport> {
        crate::erasure::erase(self, plan, approval, lease)
    }
    fn close_clean(
        mut self,
        lease: &dyn RuntimeLease,
        deadline: Duration,
    ) -> StoreResult<BackupReport> {
        self.require_checkpoint_home(lease)?;
        let start = std::time::Instant::now();
        self.engine.require_resolved()?;
        self.engine
            .reopen(&self.reader.path, self.reader.timeout, lease)?;
        crate::open::validate_lease(&connection::info(&self.engine.db)?, lease, LeaseMode::Host)?;
        if deadline.is_zero() {
            return Err(fail(
                StoreErrorCode::BackupFailed,
                "clean-close deadline is zero",
            ));
        }
        let options = self.reader.options()?;
        let report = crate::backup::run(&options, lease, self.context.clone(), deadline, None)?;
        if start.elapsed() >= deadline {
            return Err(fail(
                StoreErrorCode::BackupFailed,
                "clean-close deadline expired after backup publication",
            ));
        }
        self.engine
            .db
            .busy_timeout(deadline.saturating_sub(start.elapsed()))
            .map_err(sql)?;
        let checkpoint = self.checkpoint(CheckpointMode::Truncate, lease)?;
        if checkpoint.busy {
            return Err(fail(
                StoreErrorCode::Busy,
                "clean-close checkpoint is pinned by another reader",
            ));
        }
        // Only a successful clean close on the original name may let
        // SQLite retire its WAL and shared-memory files on last close.
        self.require_checkpoint_home(lease)?;
        self.engine
            .db
            .set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                false,
            )
            .map_err(sql)?;
        self.engine.db.close().map_err(|(db, error)| {
            // A failed close returns a live connection. Its destructor will
            // retry after the final name check, so restore explicit custody.
            let mut failure = sql(error);
            if let Err(restore) = connection::explicit_checkpoints(&db) {
                failure.cause.push_str(&format!(
                    "; could not restore explicit checkpoints: {}",
                    restore.cause
                ));
            }
            failure
        })?;
        if start.elapsed() >= deadline {
            return Err(fail(
                StoreErrorCode::BackupFailed,
                "clean-close deadline expired during checkpoint/connection close",
            ));
        }
        Ok(report)
    }
}
/// The held runtime lease must name this store, in the mode the opening needs.
pub(crate) fn validate_lease(
    info: &StoreInfo,
    lease: &dyn RuntimeLease,
    mode: LeaseMode,
) -> StoreResult<LeaseIdentity> {
    let identity = lease.identity()?;
    connection::validate_lease_state(&info.id, info.state, &identity, mode)?;
    Ok(identity)
}
