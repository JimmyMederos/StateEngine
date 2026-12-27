//! Reading a store without creating or writing any file in its home.
use super::*;
use std::path::Path;

/// How a reader may open the database file.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ReadMode {
    /// SQLite may create or write the `-wal` and `-shm` sidecars.
    Ordinary,
    /// Immutable while no sidecar exists, otherwise ordinary.
    Stopped,
    /// Never creates or writes a file. `idle` says the caller holds the
    /// exclusive lock on `runtime.lock` for as long as the reader lives.
    Untouched { idle: bool },
}

/// The open a [`ReadMode`] chose for the files present now.
pub(crate) enum Access {
    Ordinary,
    Immutable,
    ExistingIndex,
}

impl ReadMode {
    pub(crate) fn access(self, database: &Path) -> StoreResult<Access> {
        let home = database
            .parent()
            .ok_or_else(|| invalid("state path parent"))?;
        match self {
            Self::Ordinary => Ok(Access::Ordinary),
            Self::Stopped
                if database.to_str().is_some() && SqliteFactory::sidecars_absent(home) =>
            {
                Ok(Access::Immutable)
            }
            Self::Stopped => Ok(Access::Ordinary),
            Self::Untouched { idle } => untouched_access(home, idle),
        }
    }
}

fn untouched_access(home: &Path, idle: bool) -> StoreResult<Access> {
    if sidecar_bytes(home, "state.db-journal")?.is_some_and(|bytes| bytes > 0) {
        return Err(needs_recovery(
            home,
            "state.db-journal holds an unfinished change",
        ));
    }
    let log = sidecar_bytes(home, "state.db-wal")?;
    let index = sidecar_bytes(home, "state.db-shm")?;
    match (log, index) {
        // An empty log holds nothing, so the database file is the whole store.
        (None | Some(0), _) if idle => Ok(Access::Immutable),
        (Some(_), Some(_)) => Ok(Access::ExistingIndex),
        (None | Some(0), _) => Err(context(
            fail(
                StoreErrorCode::Busy,
                "another StateEngine process is opening or closing this store, or its runtime.lock is unavailable",
            ),
            &home.join("state.db"),
            StoreIoStage::Open,
        )),
        (Some(_), None) => Err(needs_recovery(
            home,
            "state.db-wal holds changes, but its index state.db-shm is missing",
        )),
    }
}

/// The store can be read only after SQLite writes a recovery file.
fn needs_recovery(home: &Path, cause: &str) -> Box<StoreError> {
    let mut error = fail(
        StoreErrorCode::Unreadable,
        format!("{cause}; reading it would write to this home"),
    );
    error.remedy.text = "Preserve state.db and its sidecar files. Run the ordinary `se status` with the same --home, which lets SQLite finish recovery, then retry.".into();
    context(error, &home.join("state.db"), StoreIoStage::Open)
}

/// The length of one sidecar file; `None` only when it is positively absent.
fn sidecar_bytes(home: &Path, name: &str) -> StoreResult<Option<u64>> {
    let path = home.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => Ok(Some(metadata.len())),
        Ok(_) => Err(context(
            fail(
                StoreErrorCode::Unreadable,
                format!("{name} must be a regular file without symbolic links"),
            ),
            &path,
            StoreIoStage::Open,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io(error, &path, StoreIoStage::Open)),
    }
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

/// A store opened without touching its home. `reader` is absent exactly when
/// this build cannot read the recorded schema.
pub struct UntouchedStore {
    pub schema: StoreSchema,
    pub reader: Option<(SqliteReader, ReadPhase)>,
}

impl SqliteFactory {
    /// Whether an untouched read of this home needs the exclusive lock on
    /// `runtime.lock`. A log with content and its index can be read beside a
    /// live host; anything else is only stable while no process uses the store.
    pub fn untouched_read_needs_idle(home: &Path) -> StoreResult<bool> {
        let log = sidecar_bytes(home, "state.db-wal")?;
        Ok(log.is_none_or(|bytes| bytes == 0) || sidecar_bytes(home, "state.db-shm")?.is_none())
    }

    /// Open an existing store, creating and writing no file in its home, and
    /// report its schema even when this build cannot read the rest. Pass `idle`
    /// only while holding the exclusive lock on `runtime.lock` for the reader's
    /// lifetime. Busy means a process is between two stable states: retry.
    pub fn open_untouched(o: &StoreOptions, idle: bool) -> StoreResult<Read<UntouchedStore>> {
        Self::existing_finish_mode(
            o,
            crate::read_slots::ReadSlots::default(),
            false,
            ReadMode::Untouched { idle },
            |reader, db| {
                let recorded = connection::recorded_schema(&db)
                    .map_err(|error| context(error, &reader.path, StoreIoStage::HeaderReadback))?;
                let schema = StoreSchema { recorded };
                match schema.fit() {
                    SchemaFit::Newer | SchemaFit::Unsupported => {
                        db.close().map_err(|(_, error)| sql(error))?;
                        Ok(UntouchedStore {
                            schema,
                            reader: None,
                        })
                    }
                    SchemaFit::Current | SchemaFit::MigrationRequired => {
                        let slot = reader.slots.acquire()?;
                        let phase = reader.read_phase_on(slot, db)?;
                        Ok(UntouchedStore {
                            schema: StoreSchema {
                                recorded: phase.info.schema_version,
                            },
                            reader: Some((reader, phase)),
                        })
                    }
                }
            },
        )
    }

    /// The newest automatic backup this home's index records, if any. Its file
    /// is present, but its digest is not checked again here.
    pub fn newest_recorded_backup(home: &Path) -> StoreResult<Option<PathBuf>> {
        crate::backup::newest_recorded(home)
    }
}
