//! Bounded executable proofs. Unix reuse requires stable native file identity,
//! modification/change times and size. Persistent Windows reuse requires a positive
//! journal revision bound to its instance while a native handle excludes writers.
//! Unsupported revisions read the bytes once per continuously writer-excluded
//! process-local file pin. A pathname is never a cache identity.
//! Unix change time invalidates same-inode rewrites even when mtime is restored;
//! it is not a qualified persistent journal or protection against hostile same-user mutation.
use super::*;
use sha2::{Digest, Sha256 as Hasher};
use std::{
    collections::VecDeque,
    fs::File,
    sync::{Mutex, OnceLock},
    time::UNIX_EPOCH,
};
#[derive(Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImageKey {
    identity: Vec<u8>,
    modified: (bool, u64, u32),
    size: u64,
    // Unix ctime/nanoseconds, or Windows USN/journal-ID bits. Preserve the
    // two-integer wire shape so older readers can decode and miss this hint.
    // Windows tag 0 was a restorable clock; tag 1 lacked a journal instance.
    #[serde(default)]
    changed: Option<(i64, i64)>,
}
#[cfg(windows)]
use crate::native_file_revision as windows;

impl ImageKey {
    pub(super) fn reusable(&self) -> bool {
        #[cfg(windows)]
        {
            // Journal IDs are opaque bits; reserve earlier unqualified tags:
            // 0 (restorable clock), 1 (no journal instance), 2 (mutable ChangeTime).
            matches!(self.changed, Some((revision, journal))
                if revision > 0 && !matches!(journal, 0..=2))
        }
        #[cfg(not(windows))]
        {
            true
        }
    }
    #[cfg(windows)]
    pub(super) fn same_mapped_image(&self, other: &Self) -> bool {
        self.identity == other.identity
            && self.size == other.size
            && self.modified == other.modified
    }
}
// Never retain open file handles in the global cache; on Windows a pinned
// handle with write-sharing denied blocks upgrades, renames, and uninstalls.
// The third tuple field marks the current process's own continuously mapped
// Windows image (whose running image section blocks in-place writes for the
// entire lifetime of this process).
type Cache = VecDeque<(ImageKey, Sha256, bool)>;
static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
pub(super) fn key(file: &File, metadata: &std::fs::Metadata) -> IpcNativeResult<ImageKey> {
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        [metadata.dev().to_be_bytes(), metadata.ino().to_be_bytes()].concat()
    };
    #[cfg(windows)]
    let identity = {
        let id = se_native_path::windows::file::file_id(file)
            .map_err(|e| error("read executable cache file identity", e))?;
        [id.volume.to_be_bytes().as_slice(), &id.index].concat()
    };
    #[cfg(unix)]
    let changed = {
        use std::os::unix::fs::MetadataExt;
        Some((metadata.ctime(), metadata.ctime_nsec()))
    };
    #[cfg(windows)]
    let revision = windows::revision(file);
    #[cfg(windows)]
    let changed = revision.map(|(usn, journal)| (usn, i64::from_le_bytes(journal.to_le_bytes())));
    let _ = file;
    Ok(ImageKey {
        changed,
        identity,
        modified: match metadata
            .modified()
            .map_err(|e| error("read executable cache modification time", e))?
            .duration_since(UNIX_EPOCH)
        {
            Ok(value) => (false, value.as_secs(), value.subsec_nanos()),
            Err(error) => {
                let value = error.duration();
                (true, value.as_secs(), value.subsec_nanos())
            }
        },
        size: metadata.len(),
    })
}
fn cache() -> &'static Mutex<Cache> {
    CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(64)))
}
/// Executables larger than this refuse before any content read. The streaming
/// counter also rejects growth beyond the cap during an observation.
const MAX_IMAGE_BYTES: u64 = 512 * 1024 * 1024;
/// Large sequential reads; the deadline is still checked between blocks.
const READ_BLOCK: usize = 512 * 1024;

/// Open an executable selected by a peer, a process table or a cache before
/// `hash_image` proves it a regular file. On Unix the open never blocks: a
/// FIFO or device placed at the path would otherwise hang this caller before
/// that check could refuse it. Regular-file reads ignore the flag, and the
/// standard library retries an open interrupted by a signal.
pub(super) fn open_image(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    options.open(path)
}

pub(super) fn hash_image(file: std::fs::File, bound: &IpcIoBound) -> IpcNativeResult<Sha256> {
    hash_image_with_mode(file, bound, false)
}

/// Hash a file proved to be the current process's own continuously mapped
/// Windows executable image (whose kernel image section blocks in-place writes
/// for the entire lifetime of this process), seeding the handle-free cache.
#[cfg(windows)]
pub(super) fn hash_self_mapped_image(
    file: std::fs::File,
    bound: &IpcIoBound,
) -> IpcNativeResult<Sha256> {
    hash_image_with_mode(file, bound, true)
}

fn hash_image_with_mode(
    file: std::fs::File,
    bound: &IpcIoBound,
    self_mapped: bool,
) -> IpcNativeResult<Sha256> {
    #[cfg(windows)]
    let (mut file, guarded) = match windows::pin(&file) {
        Some(pin) => (pin, true),
        None => (file, false),
    };
    #[cfg(not(windows))]
    let mut file = file;
    let before = file
        .metadata()
        .map_err(|e| error("read pinned image metadata", e))?;
    if !before.is_file() || before.len() > MAX_IMAGE_BYTES {
        return Err(refuse(
            IpcNativeErrorCode::Unreadable,
            "peer executable exceeds the 512 MiB regular-file proof bound",
        ));
    }
    bound
        .remaining()
        .map_err(|e| error("executable cache deadline", e))?;
    let stamp = key(&file, &before)?;
    // The current pin overlaps any retained cache pin, preserving exclusion
    // even if another thread evicts that entry after the lookup.
    #[cfg(windows)]
    let reusable = guarded;
    #[cfg(not(windows))]
    let reusable = true;
    let hit = if reusable { cached(&stamp)? } else { None };
    if let Some(digest) = hit {
        let after = file
            .metadata()
            .map_err(|e| error("reobserve cached executable", e))?;
        bound
            .remaining()
            .map_err(|e| error("cached executable proof deadline", e))?;
        if key(&file, &after)? != stamp {
            return Err(refuse(
                IpcNativeErrorCode::PeerChanged,
                "executable changed during cached proof; rediscover and retry the original key",
            ));
        }
        return Ok(digest);
    }
    let (read, digest) = read_content(&mut file, bound)?;
    verify_unchanged(&file, &before, read, &stamp, bound)?;
    if reusable && stamp.reusable() {
        remember(stamp, digest)?;
    } else {
        #[cfg(windows)]
        if reusable && self_mapped {
            remember_self_mapped(stamp, digest)?;
        }
        #[cfg(not(windows))]
        let _ = self_mapped;
    }
    Ok(digest)
}
/// A reusable key's cached digest (or on Windows, the current process's own
/// continuously mapped executable image without retaining any file handle).
fn cached(stamp: &ImageKey) -> IpcNativeResult<Option<Sha256>> {
    let cache = cache().lock().map_err(|_| {
        refuse(
            IpcNativeErrorCode::Unreadable,
            "executable cache poisoned; restart the host",
        )
    })?;
    if stamp.reusable() {
        return Ok(cache
            .iter()
            .find_map(|(stored, digest, _)| (stored == stamp).then_some(*digest)));
    }
    #[cfg(windows)]
    {
        Ok(cache.iter().find_map(|(stored, digest, self_mapped)| {
            (*self_mapped && stored.same_mapped_image(stamp)).then_some(*digest)
        }))
    }
    #[cfg(not(windows))]
    {
        Ok(None)
    }
}
/// Stream the pinned file under the original deadline and byte cap.
fn read_content(file: &mut File, bound: &IpcIoBound) -> IpcNativeResult<(u64, Sha256)> {
    use std::io::Read;
    let mut read = 0u64;
    let mut hasher = Hasher::new();
    let mut buffer = vec![0; READ_BLOCK];
    loop {
        bound
            .remaining()
            .map_err(|e| error("peer executable proof deadline", e))?;
        let count = file
            .read(&mut buffer)
            .map_err(|e| error("read pinned peer executable", e))?;
        if count == 0 {
            break;
        }
        read += count as u64;
        if read > MAX_IMAGE_BYTES {
            return Err(refuse(
                IpcNativeErrorCode::PeerChanged,
                "peer executable grew beyond proof byte cap",
            ));
        }
        hasher.update(&buffer[..count]);
    }
    Ok((read, Sha256::from_bytes(hasher.finalize().into())))
}
/// The exact byte count, size, modification clock and native key must match
/// the observation taken before the read.
fn verify_unchanged(
    file: &File,
    before: &std::fs::Metadata,
    read: u64,
    stamp: &ImageKey,
    bound: &IpcIoBound,
) -> IpcNativeResult<()> {
    bound
        .remaining()
        .map_err(|e| error("finish peer executable proof", e))?;
    let after = file
        .metadata()
        .map_err(|e| error("reobserve pinned image metadata", e))?;
    if read != before.len()
        || !before.is_file()
        || before.len() != after.len()
        || before
            .modified()
            .map_err(|e| error("read pinned image modification clock", e))?
            != after
                .modified()
                .map_err(|e| error("reobserve pinned image modification clock", e))?
    {
        return Err(refuse(
            IpcNativeErrorCode::PeerChanged,
            "executable changed while hashing its native pin",
        ));
    }
    if key(file, &after)? != *stamp {
        return Err(refuse(
            IpcNativeErrorCode::PeerChanged,
            "executable identity changed while hashing; rediscover and retry the original request",
        ));
    }
    Ok(())
}

/// Populate only an absent reusable key. An already-observed process-local
/// proof wins over a persisted hint, including a contradictory cache entry.
pub(super) fn remember(stamp: ImageKey, digest: Sha256) -> IpcNativeResult<()> {
    if !stamp.reusable() {
        return Ok(());
    }
    insert_cached(stamp, digest, false)
}

/// Record the current process's own continuously mapped Windows executable
/// image (whose running image section blocks in-place writes for the entire
/// lifetime of this process) without retaining any open file handle.
#[cfg(windows)]
pub(super) fn remember_self_mapped(stamp: ImageKey, digest: Sha256) -> IpcNativeResult<()> {
    insert_cached(stamp, digest, true)
}

fn insert_cached(stamp: ImageKey, digest: Sha256, self_mapped: bool) -> IpcNativeResult<()> {
    let mut cache = cache().lock().map_err(|_| {
        refuse(
            IpcNativeErrorCode::Unreadable,
            "executable cache poisoned; restart the host",
        )
    })?;
    if cache
        .iter()
        .any(|(stored, _, stored_self)| *stored == stamp && *stored_self == self_mapped)
    {
        return Ok(());
    }
    if cache.len() == 64 {
        cache.pop_front();
    }
    cache.push_back((stamp, digest, self_mapped));
    Ok(())
}

#[cfg(all(test, unix))]
mod open_tests {
    use super::*;
    use std::{
        ffi::CString,
        os::unix::ffi::{OsStrExt, OsStringExt},
        sync::mpsc,
        time::Duration,
    };

    /// Base behavior blocked in open(2) until a writer appeared, so a FIFO at
    /// a selected image path hung the peer check before its file-type test.
    #[test]
    fn a_fifo_at_an_image_path_is_refused_without_blocking() -> std::io::Result<()> {
        struct PrivateDir(Option<std::path::PathBuf>);
        impl PrivateDir {
            fn remove(mut self) -> std::io::Result<()> {
                if let Some(dir) = self.0.take() {
                    std::fs::remove_dir_all(dir)?;
                }
                Ok(())
            }
        }
        impl Drop for PrivateDir {
            fn drop(&mut self) {
                if let Some(dir) = self.0.take()
                    && let Err(err) = std::fs::remove_dir_all(&dir)
                {
                    eprintln!("warning: failed to clean test dir {}: {err}", dir.display());
                }
            }
        }
        let mut template = std::env::temp_dir()
            .join("se-image-fifo-XXXXXX")
            .into_os_string()
            .into_vec();
        template.push(0);
        // SAFETY: `template` is a NUL-terminated mutable buffer owned for this call;
        // `mkdtemp` creates an exclusive 0700 directory in place and returns NULL on failure.
        let created = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        if created.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        template.pop();
        let dir = std::path::PathBuf::from(std::ffi::OsString::from_vec(template));
        let fifo = dir.join("peer");
        let root = PrivateDir(Some(dir));
        let name = CString::new(fifo.as_os_str().as_bytes())?;
        // SAFETY: a NUL-terminated path owned for the call; mkfifo only reads it.
        if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let (sender, receiver) = mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let outcome = open_image(&path).map(|file| {
                let bound = proof_bound(Duration::from_secs(5));
                hash_image(file, &bound).map(|_| ()).map_err(|e| e.code)
            });
            sender.send(outcome).ok();
        });
        let outcome = receiver
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| std::io::Error::other("opening a FIFO image blocked"))?;
        root.remove()?;
        assert!(matches!(outcome, Ok(Err(IpcNativeErrorCode::Unreadable))));
        Ok(())
    }
}
