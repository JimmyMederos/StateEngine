//! A private, consistent copy of a store that another process may be changing.
use super::*;
use se_proc::{NativeFileIdentity, NativeStateFiles};
use std::{
    fs::{self, File},
    io::{Read as _, Seek as _},
    path::Path,
};

#[cfg(test)]
mod tests;

const DATABASE: &str = "state.db";
const LOG: &str = "state.db-wal";
/// A log no longer than its own header holds no change.
const LOG_HEADER: usize = 32;
const COMPARED: u64 = 64 * 1024;

/// A folder outside the home, readable by this user only. The last holder
/// removes it; [`Self::remove`] also reports a folder that would not go.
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
        copy.fill(home)?;
        Ok(copy)
    }

    pub(super) fn directory(&self) -> &Path {
        &self.directory
    }

    /// The home's own `state.db`, which this copy stands for.
    pub(super) fn source(&self) -> &Path {
        &self.source
    }

    pub(super) fn remove(self) -> StoreResult<()> {
        fs::remove_dir_all(&self.directory).map_err(|error| {
            let mut error = io(error, &self.directory, StoreIoStage::Stage);
            error.remedy.text = format!(
                "Delete {}: it is a private copy of the store that this command no longer needs. The state home was not changed.",
                self.directory.display()
            );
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

    fn fill(&self, home: &Path) -> StoreResult<()> {
        let files = NativeStateFiles::open(home).map_err(unreadable)?;
        let path = home.join(DATABASE);
        let named = || {
            NativeFileIdentity::observe(&path).map_err(|error| io(error, &path, StoreIoStage::Open))
        };
        let identity = named()?;
        let generation = log_generation(&files, home)?;
        let mut database = open_source(&files, home, DATABASE)?;
        self.write(DATABASE, &mut database)?;
        let settled = if generation.is_some() {
            // Pages a checkpoint replaced during the copy above came from this
            // same log, which is copied after them, so replaying it completes
            // them. Only a restarted log could have lost some, and it differs.
            self.write(LOG, &mut open_source(&files, home, LOG)?)?;
            true
        } else {
            // Without a log no checkpoint is under way, so the file is complete
            // now. The copy is that file only if nothing changed around it.
            log_generation(&files, home)?.is_none() && self.matches(DATABASE, &mut database)?
        };
        if !settled || log_generation(&files, home)? != generation || named()? != identity {
            return Err(moving(home));
        }
        Ok(())
    }

    fn write(&self, name: &str, source: &mut File) -> StoreResult<()> {
        let path = self.directory.join(name);
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(&path)
            .and_then(|mut target| std::io::copy(source, &mut target))
            .map(|_| ())
            .map_err(|error| io(error, &path, StoreIoStage::Stage))
    }

    fn matches(&self, name: &str, source: &mut File) -> StoreResult<bool> {
        let path = self.directory.join(name);
        let mut compare = || -> std::io::Result<bool> {
            source.rewind()?;
            let mut copied = File::open(&path)?;
            let (mut left, mut right) = (Vec::new(), Vec::new());
            loop {
                left.clear();
                right.clear();
                source.by_ref().take(COMPARED).read_to_end(&mut left)?;
                copied.by_ref().take(COMPARED).read_to_end(&mut right)?;
                if left != right {
                    return Ok(false);
                }
                if left.is_empty() {
                    return Ok(true);
                }
            }
        };
        compare().map_err(|error| io(error, &path, StoreIoStage::Stage))
    }
}

impl Drop for PrivateCopy {
    fn drop(&mut self) {
        // Reached with the folder still there only while another error is being
        // returned; a completed read goes through `remove`, which reports.
        let _ = fs::remove_dir_all(&self.directory);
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
    let Some(log) = files.readback(&path).map_err(unreadable)? else {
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
    files
        .readback(&home.join(name))
        .map_err(unreadable)?
        .ok_or_else(|| moving(home))
}

fn unreadable(error: se_proc::StateFileError) -> Box<StoreError> {
    fail(StoreErrorCode::Unreadable, error.to_string())
}

fn moving(home: &Path) -> Box<StoreError> {
    context(
        fail(
            StoreErrorCode::Busy,
            "another StateEngine process kept changing this store while it was being copied for reading",
        ),
        &home.join(DATABASE),
        StoreIoStage::Open,
    )
}
