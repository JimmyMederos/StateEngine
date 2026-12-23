//! The reads that failed in one index, one line each, beside its store.
use std::{
    fs,
    io::{self, Write as _},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const FILE: &str = "failures.log";
/// Past this length the log starts over.
const LONGEST: u64 = 64 * 1024;

/// Best-effort: the caller has the same words in its error.
pub(super) fn note(directory: &Path, line: &str) {
    let _ = append(&directory.join(FILE), line);
}

fn append(path: &Path, line: &str) -> io::Result<()> {
    let length = match fs::symlink_metadata(path) {
        Ok(found) if found.is_file() => found.len(),
        Ok(_) => return Err(io::ErrorKind::InvalidInput.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => return Err(error),
    };
    if length > LONGEST {
        fs::remove_file(path)?;
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let seconds = now.map_or(0, |since| since.as_secs());
    writeln!(file, "{seconds} {line}")
}

#[cfg(test)]
mod tests {
    use crate::service::root::{RootSpec, Shared};
    use se_types::{ProjectId, code::RootId};

    #[test]
    fn a_read_that_panics_holding_the_locks_leaves_them_working()
    -> Result<(), Box<dyn std::error::Error>> {
        let name = format!("se-atlas-failures-{}", std::process::id());
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&directory)?;
        let (shared, _mailbox) = Shared::new(RootSpec {
            worktree: None,
            project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            root: RootId::from_parts(1_700_000_000_000, [2; 10])?,
            source: directory.clone(),
            directory: directory.clone(),
        });
        for asked in ["first", "second"] {
            let failed: se_types::Result<()> = shared.contained(asked, || {
                let _progress = shared.progress()?;
                let _dirty = shared.dirty()?;
                let _witnesses = shared.witnesses()?;
                panic!("holding the locks")
            });
            let error = failed.err().ok_or("the panic was lost")?.to_string();
            assert!(error.contains("other questions still work"), "{error}");
            shared.contained("state", || shared.summary())?;
            drop(shared.witnesses()?);
        }
        let log = std::fs::read_to_string(directory.join(super::FILE))?;
        std::fs::remove_dir_all(&directory)?;
        assert_eq!(log.lines().count(), 2, "{log}");
        assert!(
            log.contains("answer to first") && log.contains("failures.rs:"),
            "{log}"
        );
        Ok(())
    }
}
