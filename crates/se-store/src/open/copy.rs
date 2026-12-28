//! A private, consistent copy of a store that another process may be changing.
use super::*;
use se_proc::{NativeFileIdentity, NativeStateFiles, StateFileError, StateFileErrorCode};
use std::{
    fs::{self, File},
    io::{Read as _, Seek as _, Write as _},
    path::Path,
    time::{Instant, SystemTime},
};

#[cfg(test)]
mod tests;

const DATABASE: &str = "state.db";
const LOG: &str = "state.db-wal";
const JOURNAL: &str = "state.db-journal";
/// A log no longer than its own header holds no change.
const LOG_HEADER: usize = 32;
const CHUNK: usize = 256 * 1024;
/// The largest database and log together that are copied for one read.
const LARGEST: u64 = 1024 * 1024 * 1024;
/// How long one copy may take, beside the time its size allows it.
const COPY_WAIT: Duration = Duration::from_secs(5);
/// File systems stamp a write with a clock that ticks at least this often.
const CLOCK_TICK: Duration = Duration::from_millis(20);

/// What one copy may still use: a store that is too large, or that grows while
/// it is read, must not fill the temporary folder or hold its reader forever.
struct Allowance {
    limit: u64,
    left: u64,
    until: Instant,
}

impl Allowance {
    fn new(limit: u64, wait: Duration) -> Self {
        Self {
            limit,
            left: limit,
            until: Instant::now() + wait,
        }
    }

    /// Refuse before the first byte what cannot fit. SQLite may move the log
    /// into the copied database, so a copy needs up to twice its size.
    fn measure(home: &Path, copy: &Path) -> StoreResult<Self> {
        let store = untouched::sidecar_bytes(home, DATABASE)?
            .saturating_add(untouched::sidecar_bytes(home, LOG)?);
        let free = NativeStateFiles::open(copy)
            .and_then(|files| files.available_bytes())
            .map_err(unreadable)?;
        let limit = LARGEST.min(free / 2);
        if store > limit {
            return Err(Self::exceeded(limit));
        }
        let wait = COPY_WAIT + crate::backup_allowance::bytes_allowance(store);
        Ok(Self::new(limit, wait))
    }

    fn spend(&mut self, bytes: usize) -> StoreResult<()> {
        if Instant::now() >= self.until {
            return Err(refused(
                "copying this store for reading took too long".into(),
            ));
        }
        self.left = u64::try_from(bytes)
            .ok()
            .and_then(|bytes| self.left.checked_sub(bytes))
            .ok_or_else(|| Self::exceeded(self.limit))?;
        Ok(())
    }

    fn exceeded(limit: u64) -> Box<StoreError> {
        refused(format!(
            "this store is too large to copy for reading: at most {limit} bytes fit the {LARGEST}-byte ceiling and half the free space of the temporary folder"
        ))
    }
}

/// A copy that was not made. A home nothing else uses needs none.
fn refused(cause: String) -> Box<StoreError> {
    let mut error = fail(StoreErrorCode::ReadBudgetTooSmall, cause);
    error.remedy.text = "Stop the host with `se down` for this --home, which lets the store be read in place, or point TMPDIR (Unix) or TEMP (Windows) at a folder with more space; then retry.".into();
    error
}

/// A folder outside the home, readable by this user only. [`Self::remove`]
/// deletes it and reports a folder that would not go.
#[derive(Debug)]
pub(crate) struct PrivateCopy {
    directory: PathBuf,
    source: PathBuf,
}

impl PrivateCopy {
    /// Read the home's files, changing none of them. Busy means the store moved
    /// under the copy: take another.
    pub(super) fn take(home: &Path) -> StoreResult<Self> {
        let copy = Self::create(home)?;
        let filled = Allowance::measure(home, &copy.directory)
            .and_then(|mut allowance| copy.fill(home, &mut allowance));
        match filled {
            Ok(()) => Ok(copy),
            Err(error) => ended(Err(error), copy.remove()),
        }
    }

    pub(super) fn directory(&self) -> &Path {
        &self.directory
    }

    /// The home's own `state.db`, which this copy stands for.
    pub(super) fn source(&self) -> &Path {
        &self.source
    }

    pub(super) fn remove(mut self) -> StoreResult<()> {
        let directory = std::mem::take(&mut self.directory);
        fs::remove_dir_all(&directory).map_err(|error| {
            let mut error = io(error, &directory, StoreIoStage::Stage);
            leave_behind(&mut error, directory);
            error
        })
    }

    fn create(home: &Path) -> StoreResult<Self> {
        let mut random = [0; 16];
        se_proc::fill_entropy(&mut random).map_err(|error| {
            fail(
                StoreErrorCode::Unreadable,
                format!("no random name for a private copy: {error}"),
            )
        })?;
        let directory =
            temporary_place(home)?.join(format!("se-inspect-{}", se_types::hex_lower(&random)));
        NativeStateFiles::create(&directory).map_err(|error| {
            fail(
                StoreErrorCode::Unreadable,
                format!("no private folder for a copy of the store: {error}"),
            )
        })?;
        Ok(Self {
            directory,
            source: home.join(DATABASE),
        })
    }

    fn fill(&self, home: &Path, allowance: &mut Allowance) -> StoreResult<()> {
        let files = NativeStateFiles::open(home).map_err(unreadable)?;
        let path = home.join(DATABASE);
        let named = || {
            NativeFileIdentity::observe(&path).map_err(|error| io(error, &path, StoreIoStage::Open))
        };
        let identity = named()?;
        let generation = log_generation(&files, home)?;
        let mut database = open_source(&files, home, DATABASE)?;
        let settled = if generation.is_some() {
            self.write(DATABASE, &mut database, allowance)?;
            // Pages a checkpoint replaced during the copy above came from this
            // same log, which is copied after them, so replaying it completes
            // them. Only a restarted log could have lost some, and it differs.
            self.write(LOG, &mut open_source(&files, home, LOG)?, allowance)?;
            true
        } else {
            // Without a log no checkpoint is under way, and without a journal
            // no change that would need one, so the file is complete now. The
            // copy is that file only if nothing wrote to it since. Reading it
            // twice is no proof: writes that go back and forth between two
            // states can show both readings the same mixture. Nor is SQLite's
            // change counter in the header: in WAL mode it moves only when
            // page 1 does, not with every commit. The stamp is: a checkpoint
            // writes this file, and that moves its time at once, even while
            // the writer keeps the file open.
            let journal = || untouched::sidecar_bytes(home, JOURNAL);
            let stamp = Stamp::settled(&database).map_err(|e| io(e, &path, StoreIoStage::Open))?;
            if journal()? != 0 {
                return Err(moving(home));
            }
            self.write(DATABASE, &mut database, allowance)?;
            log_generation(&files, home)?.is_none()
                && self.matches(DATABASE, &mut database, allowance)?
                && Stamp::of(&database).map_err(|e| io(e, &path, StoreIoStage::Open))? == stamp
                && journal()? == 0
        };
        if !settled || log_generation(&files, home)? != generation || named()? != identity {
            return Err(moving(home));
        }
        allowance.spend(0)
    }

    fn write(&self, name: &str, source: &mut File, allowance: &mut Allowance) -> StoreResult<()> {
        let path = self.directory.join(name);
        let failed = |error| io(error, &path, StoreIoStage::Stage);
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut target = options.open(&path).map_err(failed)?;
        let mut chunk = Vec::with_capacity(CHUNK);
        while next_chunk(source, &mut chunk).map_err(failed)? {
            allowance.spend(chunk.len())?;
            target.write_all(&chunk).map_err(failed)?;
        }
        allowance.spend(0)
    }

    fn matches(
        &self,
        name: &str,
        source: &mut File,
        allowance: &mut Allowance,
    ) -> StoreResult<bool> {
        let path = self.directory.join(name);
        let failed = |error| io(error, &path, StoreIoStage::Stage);
        source.rewind().map_err(failed)?;
        let copied = File::open(&path).map_err(failed)?;
        let (mut left, mut right) = (Vec::with_capacity(CHUNK), Vec::with_capacity(CHUNK));
        loop {
            allowance.spend(0)?;
            let more = next_chunk(source, &mut left).map_err(failed)?;
            next_chunk(&copied, &mut right).map_err(failed)?;
            if left != right {
                return Ok(false);
            }
            if !more {
                return Ok(true);
            }
        }
    }
}

/// Replace `chunk` with the next bytes of `source`; false at its end.
fn next_chunk(source: &File, chunk: &mut Vec<u8>) -> std::io::Result<bool> {
    chunk.clear();
    source.take(CHUNK as u64).read_to_end(chunk)?;
    Ok(!chunk.is_empty())
}

/// The size and last write of a file: any write after a settled stamp changes it.
#[derive(Debug, Eq, PartialEq)]
struct Stamp {
    bytes: u64,
    written: SystemTime,
}

impl Stamp {
    fn of(file: &File) -> std::io::Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self {
            bytes: metadata.len(),
            written: metadata.modified()?,
        })
    }

    /// Outlast the tick of a write that just happened, or another in the same
    /// tick would leave the same time.
    fn settled(file: &File) -> std::io::Result<Self> {
        let stamp = Self::of(file)?;
        // A time in the future is no recent write: the next one would change it.
        if let Ok(age) = stamp.written.elapsed() {
            std::thread::sleep(CLOCK_TICK.saturating_sub(age));
        }
        Ok(stamp)
    }
}

/// The outcome of a read and of removing the copy it used, losing neither.
pub(super) fn ended<T>(read: StoreResult<T>, removed: StoreResult<()>) -> StoreResult<T> {
    let Err(mut left) = removed else {
        return read;
    };
    let Err(mut error) = read else {
        return Err(left);
    };
    if error.code == StoreErrorCode::Busy {
        // Busy is retried and then forgotten; a folder left behind may not be.
        left.cause.push_str(&format!("; {}", error.cause));
        return Err(left);
    }
    error.cause.push_str(&format!("; {}", left.cause));
    if let StoreDetail::LeftBehind { directory, .. } = left.detail {
        leave_behind(&mut error, directory);
    }
    Err(error)
}

fn leave_behind(error: &mut StoreError, directory: PathBuf) {
    let first = std::mem::replace(&mut error.detail, StoreDetail::None);
    error.detail = StoreDetail::LeftBehind {
        directory,
        first: Box::new(first),
    };
}

impl Drop for PrivateCopy {
    /// A backstop for a panic: every return goes through [`Self::remove`],
    /// which reports and leaves nothing to do here.
    fn drop(&mut self) {
        if self.directory.as_os_str().is_empty() {
            return;
        }
        if let Err(error) = fs::remove_dir_all(&self.directory) {
            eprintln!(
                "warning: a private copy of the store remains at {}: {error}",
                self.directory.display()
            );
        }
    }
}

/// The user's temporary folder, unless that is inside the home: an agent's
/// environment may point it there.
fn temporary_place(home: &Path) -> StoreResult<PathBuf> {
    let home = fs::canonicalize(home).map_err(|error| io(error, home, StoreIoStage::Open))?;
    let shared: &[&str] = if cfg!(unix) {
        &["/tmp", "/var/tmp"]
    } else {
        &[]
    };
    std::iter::once(std::env::temp_dir())
        .chain(shared.iter().map(PathBuf::from))
        .find(|place| fs::canonicalize(place).is_ok_and(|real| !real.starts_with(&home)))
        .ok_or_else(|| {
            let mut error = fail(
                StoreErrorCode::Unreadable,
                "no temporary folder outside the state home is available for a private copy of the store",
            );
            error.remedy.text = "Set TMPDIR (Unix) or TEMP (Windows) to a folder outside the state home, then retry.".into();
            error
        })
}

/// The header of a log that holds changes. SQLite salts it afresh each time it
/// restarts the log, so an equal header is the same, only longer, log.
fn log_generation(files: &NativeStateFiles, home: &Path) -> StoreResult<Option<[u8; LOG_HEADER]>> {
    let path = home.join(LOG);
    let Some(log) = open_present(files, home, LOG)? else {
        return Ok(None);
    };
    let mut start = Vec::with_capacity(LOG_HEADER + 1);
    log.take(LOG_HEADER as u64 + 1)
        .read_to_end(&mut start)
        .map_err(|error| io(error, &path, StoreIoStage::Open))?;
    Ok(start
        .split_first_chunk::<LOG_HEADER>()
        .filter(|(_, frames)| !frames.is_empty())
        .map(|(header, _)| *header))
}

fn open_source(files: &NativeStateFiles, home: &Path, name: &str) -> StoreResult<File> {
    open_present(files, home, name)?.ok_or_else(|| moving(home))
}

/// Open one of the home's own files, or nothing when it is absent. SQLite may
/// remove its log between the opening and the checks of what was opened. Only
/// that means the store is moving; a file that is there and unsafe is refused.
fn open_present(files: &NativeStateFiles, home: &Path, name: &str) -> StoreResult<Option<File>> {
    let path = home.join(name);
    files.readback(&path).map_err(|error| {
        if vanished(&error, &path) {
            moving(home)
        } else {
            unreadable(error)
        }
    })
}

/// Whether `path` itself was removed while it was being opened. Nothing said
/// about the home around it, or about a replaced one, ever counts.
fn vanished(error: &StateFileError, path: &Path) -> bool {
    match error.code {
        StateFileErrorCode::LocationUnsafe | StateFileErrorCode::Unreadable => {
            error.path == path
                && (error.is_unlinked()
                    || fs::symlink_metadata(path)
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound))
        }
        StateFileErrorCode::AlreadyExists
        | StateFileErrorCode::SourceChanged
        | StateFileErrorCode::Unsupported => false,
    }
}

fn unreadable(error: StateFileError) -> Box<StoreError> {
    fail(StoreErrorCode::Unreadable, error.to_string())
}

pub(super) fn moving(home: &Path) -> Box<StoreError> {
    context(
        fail(
            StoreErrorCode::Busy,
            "another StateEngine process kept changing this store while it was being copied for reading",
        ),
        &home.join(DATABASE),
        StoreIoStage::Open,
    )
}
