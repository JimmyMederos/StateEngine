//! Everything a read-only command must preserve about a state home.
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

/// A directory's own times also reveal a file created and removed again.
#[derive(Debug, Eq, PartialEq)]
pub struct Entry {
    modified: SystemTime,
    unix: Option<UnixFacts>,
    bytes: u64,
    sha256: Option<[u8; 32]>,
}

/// The inode, mode and change time; the last moves even for a `chmod`.
#[derive(Debug, Eq, PartialEq)]
struct UnixFacts {
    inode: u64,
    mode: u32,
    changed: (i64, i64),
}

#[cfg(unix)]
fn unix_facts(metadata: &fs::Metadata) -> Option<UnixFacts> {
    use std::os::unix::fs::MetadataExt;
    Some(UnixFacts {
        inode: metadata.ino(),
        mode: metadata.mode(),
        changed: (metadata.ctime(), metadata.ctime_nsec()),
    })
}
#[cfg(not(unix))]
fn unix_facts(_: &fs::Metadata) -> Option<UnixFacts> {
    None
}

pub fn snapshot(root: &Path) -> std::io::Result<BTreeMap<PathBuf, Entry>> {
    let mut entries = BTreeMap::new();
    let mut waiting = vec![root.to_owned()];
    while let Some(path) = waiting.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            for child in fs::read_dir(&path)? {
                waiting.push(child?.path());
            }
        }
        let sha256 = if metadata.is_file() {
            match fs::read(&path) {
                Ok(bytes) => Some(Sha256::digest(bytes).into()),
                // A running Windows host holds a mandatory byte-range lock.
                #[cfg(windows)]
                Err(error)
                    if path == root.join("runtime.lock") && error.raw_os_error() == Some(33) =>
                {
                    None
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        entries.insert(
            path,
            Entry {
                modified: metadata.modified()?,
                unix: unix_facts(&metadata),
                bytes: metadata.len(),
                sha256,
            },
        );
    }
    Ok(entries)
}
