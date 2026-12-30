//! Reading a store without creating, changing or removing any file in its home.
//!
//! Even a read-only SQLite connection may create, lock, resize or remove the
//! `-wal` and `-shm` files. So SQLite opens a file in the home only with
//! `immutable=1`, which never looks at them, and only while [`IdleHome`] keeps
//! every host and direct writer out and no log holds newer changes. In every
//! other case it opens a [`PrivateCopy`] made with plain read-only handles.
use super::copy::{PrivateCopy, ended, moving};
use super::*;
use std::{fs::File, path::Path};

/// Proof that no host and no direct writer uses a home: the exclusive lock on
/// its `runtime.lock`, which stays held until the last clone is dropped.
#[derive(Clone, Debug)]
pub struct IdleHome {
    _lock: Arc<File>,
}

impl IdleHome {
    /// `lock` is the home's `runtime.lock`, exclusively locked by its holder.
    pub fn new(lock: Arc<File>) -> Self {
        Self { _lock: lock }
    }
}

/// How a reader opens its database file.
#[derive(Clone, Debug)]
pub(crate) enum ReadMode {
    /// SQLite may create or write the `-wal` and `-shm` sidecars.
    Ordinary,
    /// Immutable while no sidecar exists, otherwise ordinary.
    Stopped,
    /// Immutable, for as long as this proof is held.
    Idle { _held: IdleHome },
    /// Ordinary, in a folder outside the home.
    Copied(Arc<PrivateCopy>),
}

impl ReadMode {
    pub(crate) fn immutable(&self, database: &Path) -> bool {
        match self {
            Self::Ordinary | Self::Copied(_) => false,
            Self::Idle { .. } => true,
            Self::Stopped => {
                database.to_str().is_some()
                    && database
                        .parent()
                        .is_some_and(SqliteFactory::sidecars_absent)
            }
        }
    }
    /// Whether SQLite's own temporary files must stay in memory: the folder it
    /// would choose may be inside the home.
    pub(crate) fn untouched(&self) -> bool {
        match self {
            Self::Ordinary | Self::Stopped => false,
            Self::Idle { .. } | Self::Copied(_) => true,
        }
    }
}

/// The length of one file in the home, zero when it is positively absent. Busy
/// means the file was being removed.
pub(super) fn sidecar_bytes(home: &Path, name: &str) -> StoreResult<u64> {
    let path = home.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => Ok(metadata.len()),
        Ok(_) => Err(context(
            fail(
                StoreErrorCode::Unreadable,
                format!("{name} must be a regular file without symbolic links"),
            ),
            &path,
            StoreIoStage::Open,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        // Windows calls a file denied while its removal is under way, too.
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            let again = se_proc::NativeStateFiles::open(home)
                .and_then(|files| files.inspect_metadata(&path));
            match again {
                Ok(found) => Ok(found.map_or(0, |metadata| metadata.len())),
                Err(again) if again.is_unlinked() => Err(moving(home)),
                Err(_) => Err(io(error, &path, StoreIoStage::Open)),
            }
        }
        Err(error) => Err(io(error, &path, StoreIoStage::Open)),
    }
}

/// A rollback journal can be finished only by writing to the database.
fn refuse_unfinished_change(home: &Path) -> StoreResult<()> {
    if sidecar_bytes(home, "state.db-journal")? == 0 {
        return Ok(());
    }
    let mut error = fail(
        StoreErrorCode::Unreadable,
        "state.db-journal holds an unfinished change; reading past it would write to this home",
    );
    error.remedy.text = "Preserve state.db and its sidecar files. Run the ordinary `se status` with the same --home, which lets SQLite finish recovery, then retry.".into();
    Err(context(error, &home.join("state.db"), StoreIoStage::Open))
}

/// The schema version a store records, beside the versions this build knows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreSchema {
    pub recorded: u32,
}

/// What this build can do with a recorded schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchemaFit {
    Current,
    /// Readable now; a host of this build upgrades it when it starts.
    MigrationRequired,
    /// Written by a newer build.
    Newer,
    /// Older than anything this build can read or upgrade.
    Unsupported,
}

impl StoreSchema {
    /// The schema this build writes and a host of it upgrades stores to.
    pub const SUPPORTED: u32 = connection::SCHEMA;
    /// The oldest schema this build can still read and upgrade.
    pub const OLDEST: u32 = connection::MIN_SCHEMA;

    pub fn fit(self) -> SchemaFit {
        if self.recorded > Self::SUPPORTED {
            SchemaFit::Newer
        } else if self.recorded == Self::SUPPORTED {
            SchemaFit::Current
        } else if self.recorded >= Self::OLDEST {
            SchemaFit::MigrationRequired
        } else {
            SchemaFit::Unsupported
        }
    }
}

/// Whether a host may upgrade the store it opens.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MigrationPolicy {
    /// Back an older store up, then upgrade it.
    #[default]
    Upgrade,
    /// Refuse an older store before backing it up or opening it for writing.
    Refuse,
}

/// A store opened without touching its home.
pub struct UntouchedStore {
    pub schema: StoreSchema,
    /// Present when this read had the home to itself.
    pub idle: Option<IdleHome>,
    /// Absent exactly when this build cannot read the recorded schema. The
    /// phase comes first, so its connection closes before a private copy goes.
    pub reader: Option<(ReadPhase, SqliteReader)>,
}

impl UntouchedStore {
    /// The refusal of [`MigrationPolicy::Refuse`], if this store needs one.
    pub fn needs_migration(&self, home: &Path) -> Option<Box<StoreError>> {
        let (phase, _) = self.reader.as_ref()?;
        needs_migration(home, &phase.info)
    }
    /// End the read; an error names a private copy that could not be removed.
    pub fn retire(self) -> StoreResult<()> {
        let Some((phase, reader)) = self.reader else {
            return Ok(());
        };
        drop(phase);
        reader.retire()
    }
}

/// The refusal owed to a store this build would have to upgrade, naming the
/// newest backup of that same store.
pub(super) fn needs_migration(home: &Path, info: &StoreInfo) -> Option<Box<StoreError>> {
    let schema = StoreSchema {
        recorded: info.schema_version,
    };
    match schema.fit() {
        SchemaFit::MigrationRequired => {}
        SchemaFit::Current | SchemaFit::Newer | SchemaFit::Unsupported => return None,
    }
    let backups = home.join("backups");
    let newest_backup = match crate::backup::newest_existing(home, &info.id) {
        Ok(Some(path)) => Read::Present {
            value: path.display().to_string(),
        },
        Ok(None) => Read::Absent {
            checked: format!("no backup of this store exists in {}", backups.display()),
        },
        Err(error) => Read::Unreadable {
            source: backups.display().to_string(),
            reason: error.cause,
            error: None,
        },
    };
    let mut error = fail(
        StoreErrorCode::MigrationRequired,
        format!(
            "schema {} would have to become {} and this start may not migrate",
            schema.recorded,
            StoreSchema::SUPPORTED
        ),
    );
    error.detail = StoreDetail::NeedsMigration {
        database: home.join("state.db"),
        found: schema.recorded,
        expected: StoreSchema::SUPPORTED,
        backups,
        newest_backup,
    };
    Some(error)
}

/// The refusal owed to a store whose schema this build cannot read.
fn unreadable_schema(schema: StoreSchema) -> Option<Box<StoreError>> {
    let StoreSchema { recorded } = schema;
    let refusal = |code| {
        let supported = StoreSchema::SUPPORTED;
        fail(
            code,
            format!("schema {recorded}; supported schema is {supported}"),
        )
    };
    match schema.fit() {
        SchemaFit::Current | SchemaFit::MigrationRequired => None,
        SchemaFit::Newer => {
            let mut error = refusal(StoreErrorCode::TooNew);
            error.detail = StoreDetail::Version {
                application_id: connection::APP,
                found: recorded,
                minimum: StoreSchema::OLDEST,
                maximum: StoreSchema::SUPPORTED,
            };
            Some(error)
        }
        SchemaFit::Unsupported => Some(refusal(StoreErrorCode::VersionUnsupported)),
    }
}

impl SqliteReader {
    /// End an untouched read; an error names a private copy that could not be
    /// removed. While a clone remains, its last holder removes the copy.
    pub fn retire(self) -> StoreResult<()> {
        match self.mode {
            ReadMode::Copied(copy) => retire_copy(Some(copy)),
            ReadMode::Ordinary | ReadMode::Stopped | ReadMode::Idle { .. } => Ok(()),
        }
    }
    /// A clone that keeps this reader's private copy until it is retired, if it
    /// reads one: whoever holds it learns how the copy went on every outcome.
    pub fn private_copy(&self) -> Option<Self> {
        match &self.mode {
            ReadMode::Copied(_) => Some(self.clone()),
            ReadMode::Ordinary | ReadMode::Stopped | ReadMode::Idle { .. } => None,
        }
    }
}

fn retire_copy(copy: Option<Arc<PrivateCopy>>) -> StoreResult<()> {
    copy.and_then(Arc::into_inner)
        .map_or(Ok(()), PrivateCopy::remove)
}

impl ReadPhase {
    pub fn schema(&self) -> StoreSchema {
        StoreSchema {
            recorded: self.info.schema_version,
        }
    }
}

impl SqliteFactory {
    /// Open an existing store, creating and writing no file in its home, and
    /// report its schema even when this build cannot read the rest. Busy means
    /// another process kept changing the store: retry.
    pub fn open_untouched(
        o: &StoreOptions,
        idle: Option<IdleHome>,
    ) -> StoreResult<Read<UntouchedStore>> {
        existing::try_map_present(Self::existing_reader(o, Default::default())?, |found| {
            let home = &o.state_directory;
            refuse_unfinished_change(home)?;
            let (directory, mode, copy) = match &idle {
                Some(idle)
                    if found.path.to_str().is_some()
                        && sidecar_bytes(home, "state.db-wal")? == 0 =>
                {
                    let mode = ReadMode::Idle {
                        _held: idle.clone(),
                    };
                    (home.clone(), mode, None)
                }
                Some(_) | None => {
                    let copy = Arc::new(PrivateCopy::take(home)?);
                    let mode = ReadMode::Copied(copy.clone());
                    (copy.directory().to_owned(), mode, Some(copy))
                }
            };
            let options = StoreOptions {
                state_directory: directory,
                busy_timeout: o.busy_timeout,
            };
            let opened = Self::existing_finish_mode(
                &options,
                Default::default(),
                false,
                mode,
                |r, db, before| Self::finish_untouched(r, db, before, idle),
            );
            match opened {
                Ok(Read::Present { value }) if value.reader.is_some() => {
                    Ok(Read::Present { value })
                }
                // Nothing reads the copy any more.
                opened => ended(opened, retire_copy(copy)),
            }
        })
    }

    fn finish_untouched(
        reader: SqliteReader,
        db: Connection,
        before: Option<StoreFiles>,
        idle: Option<IdleHome>,
    ) -> StoreResult<UntouchedStore> {
        let recorded = connection::recorded_schema(&db)
            .map_err(|error| context(error, reader.store_path(), StoreIoStage::HeaderReadback))?;
        let schema = StoreSchema { recorded };
        let reader = match schema.fit() {
            SchemaFit::Newer | SchemaFit::Unsupported => {
                db.close().map_err(|(_, error)| sql(error))?;
                None
            }
            SchemaFit::Current | SchemaFit::MigrationRequired => {
                let slot = reader.slots.acquire()?;
                Some((reader.read_phase_on(slot, db, before)?, reader))
            }
        };
        Ok(UntouchedStore {
            schema,
            idle,
            reader,
        })
    }

    /// Refuse a store a host of this build would have to upgrade, or could not
    /// serve at all, touching no file in its home. The host calls it with its own exclusive lock, before
    /// any connection that could create a sidecar file.
    pub fn require_no_migration(o: &StoreOptions, idle: IdleHome) -> StoreResult<()> {
        let Read::Present { value: store } = Self::open_untouched(o, Some(idle))? else {
            // The ordinary open that follows reports what is wrong instead.
            return Ok(());
        };
        let refusal = store
            .needs_migration(&o.state_directory)
            .or_else(|| unreadable_schema(store.schema));
        ended(refusal.map_or(Ok(()), Err), store.retire())
    }
}
