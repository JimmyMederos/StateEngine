//! The one custody boundary shared by every Atlas read path: the walker and
//! indexer, bounded live scans, and the dirty-file overlay.
//!
//! Each read applies [`crate::index::policy`] first, then opens the file relative to
//! retained no-follow directory handles (`O_NOFOLLOW` on Unix, reparse-point
//! opens on Windows), so a link anywhere below the registered root is refused
//! rather than followed. Nothing here opens a source file by an OS path, and
//! nothing outside this crate gets the raw root to try.
use crate::index::{decode, git::Repository, policy};
use se_proc::{
    NativeFileRevision, NativeRootFile, NativeSourceKind, NativeSourceRoot, NativeSourceScan,
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

/// Text up to this size is read whole. A longer file contributes this many
/// leading bytes, and the coverage report names it.
pub const FULL_READ_LIMIT: u64 = 32 << 20;
/// Data larger than this contributes only this many leading bytes: enough to
/// say what it is, since nothing in it can be searched as text.
pub const BINARY_READ_LIMIT: usize = 64 * 1024;

thread_local! {
    static OPENED: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Note which file this thread reads, so a failure can say it.
fn note_opened(path: &str) {
    OPENED.with_borrow_mut(|opened| {
        opened.clear();
        opened.push_str(path);
    });
}

pub(crate) fn forget_opened() {
    note_opened("");
}

/// The file this thread opened last since [`forget_opened`].
pub(crate) fn last_opened() -> Option<String> {
    OPENED.with_borrow(|opened| (!opened.is_empty()).then(|| opened.clone()))
}

/// Repositories by the folder their worktree starts in, empty for the root.
pub type Repositories = BTreeMap<String, Arc<Repository>>;

/// A registered physical source root. Construct it once per index and share it
/// across worker threads; each thread opens its own [`GuardedReads`].
pub struct IndexSourceRoot {
    root: NativeSourceRoot,
    physical: PathBuf,
    /// What Git said when the index was last held to it.
    repositories: Mutex<Repositories>,
    /// Grows whenever that changes.
    said: AtomicU64,
    ignore_list: fn() -> Option<PathBuf>,
}

/// The outcome of one guarded read. Denied, refused and absent are distinct
/// facts, and none of them is an error.
#[derive(Debug)]
pub enum GuardedRead {
    /// The private-file policy refused the name; nothing was opened.
    Denied,
    /// No regular file exists at the name.
    Absent,
    /// Custody refused what the name denotes: a link or reparse point, a
    /// device, a directory, or a Windows 8.3 short-name alias.
    Refused,
    /// The file's bytes as read through a retained handle.
    Source(SourceFile),
}

/// The outcome of one guarded open, for callers that stream the file.
pub enum GuardedOpen<'a> {
    Denied,
    Absent,
    Refused,
    /// A regular file opened through retained no-follow handles. Compare its
    /// `opened_revision()` with a fresh `revision()` after reading, and call
    /// `validate_name()` to confirm the name still denotes it.
    File(NativeRootFile<'a>),
}

/// Bytes and native facts of one regular file.
#[derive(Debug)]
pub struct SourceFile {
    pub bytes: Vec<u8>,
    /// Size reported by the opened handle, which may exceed `bytes.len()`.
    pub size: u64,
    pub mtime_ns: i64,
    /// Volume and file id of the opened object.
    pub ident: [u8; 32],
    /// The file is longer than `bytes`: text past [`FULL_READ_LIMIT`], or
    /// data past [`BINARY_READ_LIMIT`].
    pub prefix_only: bool,
}

/// A bounded run of reads that reuses verified directory handles across
/// sibling files. Read paths in sorted order for the best reuse.
pub struct GuardedReads<'a> {
    root: &'a NativeSourceRoot,
    scan: NativeSourceScan<'a>,
}

impl IndexSourceRoot {
    /// Pin an absolute physical root supplied by the authorized caller.
    pub fn open(physical_root: &Path) -> io::Result<Self> {
        Ok(Self {
            root: NativeSourceRoot::open(physical_root)?,
            physical: physical_root.to_path_buf(),
            repositories: Mutex::default(),
            said: AtomicU64::new(0),
            ignore_list: || None,
        })
    }

    /// Apply the user's own ignore list too; `list` says where it is now.
    pub fn with_ignore_list(mut self, list: fn() -> Option<PathBuf>) -> Self {
        self.ignore_list = list;
        self
    }

    /// A number that is another one once [`Self::judged_by`] changed.
    pub fn said(&self) -> u64 {
        self.said.load(Ordering::Acquire)
    }

    fn held(&self) -> MutexGuard<'_, Repositories> {
        let held = self.repositories.lock();
        held.unwrap_or_else(PoisonError::into_inner)
    }

    fn read_repository(&self, folder: &str) -> Option<Arc<Repository>> {
        let known = self.held().get(folder).cloned();
        let list = (self.ignore_list)();
        Repository::read(&self.root, &self.physical, folder, list, known)
    }

    /// The Git repository whose worktree is `folder`, or that holds the root
    /// (empty), as its files are now. They are parsed again only when Git has
    /// replaced them.
    pub fn repository(&self, folder: &str) -> Option<Arc<Repository>> {
        self.read_repository(folder).filter(|found| found.governs())
    }

    /// What the index is held to: Git's say as of the last walk or
    /// [`Self::look`], also when its files are newer. A look finds what they
    /// change by comparing the two, so nothing may be judged by a newer say
    /// before. Until a first walk there is only the newest.
    pub fn judged_by(&self, folder: &str) -> Option<Arc<Repository>> {
        if self.said() == 0 {
            return self.repository(folder);
        }
        let held = self.held().get(folder).cloned();
        held.filter(|found| found.governs())
    }

    /// Read `folder`'s repository again and judge by it from now on. Returns
    /// what was judged by before, and what is now.
    pub fn look(&self, folder: &str) -> [Option<Arc<Repository>>; 2] {
        let now = self.read_repository(folder);
        let mut held = self.held();
        let before = held.remove(folder);
        held.extend(now.clone().map(|now| (folder.to_owned(), now)));
        if before.as_ref().map(Arc::as_ptr) != now.as_ref().map(Arc::as_ptr) {
            self.said.fetch_add(1, Ordering::AcqRel);
        }
        [before, now].map(|found| found.filter(|found| found.governs()))
    }

    /// Judge by what a walk of the whole root found, by worktree folder.
    pub fn judge_by(&self, found: &Repositories) {
        self.held().clone_from(found);
        self.said.fetch_add(1, Ordering::AcqRel);
    }

    /// The folders whose repositories are judged by, in order.
    pub fn judged_folders(&self) -> Vec<String> {
        self.held().keys().cloned().collect()
    }

    /// Whether `path` names a link, as its folder lists it. Nothing is
    /// followed or opened.
    pub fn is_link(&self, path: &str) -> io::Result<bool> {
        let (folder, leaf) = path.rsplit_once('/').unwrap_or(("", path));
        if policy::file_denied(path) || !path.split('/').all(portable_name) {
            return Ok(false);
        }
        // Most names are not links, which this tells at once; only a listing
        // through custody confirms one.
        let named = std::fs::symlink_metadata(self.physical.join(path));
        if !named.is_ok_and(|facts| facts.file_type().is_symlink()) {
            return Ok(false);
        }
        let Some(mut listing) = self.root.open_directory(folder)? else {
            return Ok(false);
        };
        loop {
            let batch = listing.next_batch()?;
            if batch.is_empty() {
                return Ok(false);
            }
            if let Some(entry) = batch.iter().find(|entry| entry.name == leaf) {
                return Ok(entry.kind == NativeSourceKind::Link);
            }
        }
    }

    /// Whether `path` exists under the root and is permitted by the private-file policy.
    /// Private paths are rejected before any OS open.
    pub fn holds_allowed(&self, path: &str) -> bool {
        !policy::file_denied(path) && self.holds("", path)
    }

    /// Whether `folder` holds a file or folder called `name`, for the marker
    /// and rule names the walk looks for.
    pub fn holds(&self, folder: &str, name: &str) -> bool {
        let path = if folder.is_empty() {
            name.to_owned()
        } else {
            format!("{folder}/{name}")
        };
        match self.root.open_relative(&path) {
            Ok(found) => found.is_some(),
            // Something is there; what it is, its own read will tell.
            Err(_) => true,
        }
    }

    /// The raw root, for this crate's own policy-checked walker only.
    pub(crate) fn native(&self) -> &NativeSourceRoot {
        &self.root
    }

    pub fn physical_root(&self) -> &Path {
        &self.physical
    }

    /// Confirm the registered root still denotes the pinned directory.
    pub fn check(&self) -> io::Result<()> {
        self.root.check()
    }

    pub fn begin_reads(&self) -> io::Result<GuardedReads<'_>> {
        Ok(GuardedReads {
            root: &self.root,
            scan: self.root.begin_scan()?,
        })
    }

    /// Open one file for streaming after the policy and alias checks.
    pub fn open_guarded_file(&self, path: &str) -> io::Result<GuardedOpen<'_>> {
        guarded_open(&self.root, path, || self.root.open_relative(path))
    }

    /// Read one file and confirm afterwards that the name still denotes the
    /// object that was read, for callers outside a scan.
    pub fn read_guarded_file(&self, path: &str) -> io::Result<GuardedRead> {
        let mut file = match self.open_guarded_file(path)? {
            GuardedOpen::Denied => return Ok(GuardedRead::Denied),
            GuardedOpen::Absent => return Ok(GuardedRead::Absent),
            GuardedOpen::Refused => return Ok(GuardedRead::Refused),
            GuardedOpen::File(file) => file,
        };
        let source = read_retained(&mut file)?;
        if !file.validate_name()? {
            return Err(changed());
        }
        Ok(GuardedRead::Source(source))
    }
}

impl<'a> GuardedReads<'a> {
    pub fn read(&mut self, path: &str) -> io::Result<GuardedRead> {
        self.read_holding(path, |_| None::<()>)
            .map(|(read, _)| read)
    }

    /// Open one file through the scan's cached directory handles.
    pub fn open(&mut self, path: &str) -> io::Result<GuardedOpen<'a>> {
        guarded_open(self.root, path, || self.scan.open_relative(path))
    }

    /// Read one file, first handing its size to `hold`, which may wait for
    /// room; what it returns comes back beside the bytes.
    pub(crate) fn read_holding<T>(
        &mut self,
        path: &str,
        hold: impl FnOnce(u64) -> Option<T>,
    ) -> io::Result<(GuardedRead, Option<T>)> {
        match self.open(path)? {
            GuardedOpen::Denied => Ok((GuardedRead::Denied, None)),
            GuardedOpen::Absent => Ok((GuardedRead::Absent, None)),
            GuardedOpen::Refused => Ok((GuardedRead::Refused, None)),
            GuardedOpen::File(mut file) => {
                let held = hold(file.opened_revision().size);
                Ok((GuardedRead::Source(read_retained(&mut file)?), held))
            }
        }
    }

    /// Re-verify every retained directory and the root. A scan whose finish
    /// fails must not publish what it read.
    pub fn finish(self) -> io::Result<()> {
        self.scan.finish()
    }
}

fn guarded_open<'a>(
    root: &'a NativeSourceRoot,
    path: &str,
    open: impl FnOnce() -> io::Result<Option<NativeRootFile<'a>>>,
) -> io::Result<GuardedOpen<'a>> {
    note_opened(path);
    if policy::file_denied(path) {
        return Ok(GuardedOpen::Denied);
    }
    if short_name_alias(path) || !path.split('/').all(portable_name) {
        return Ok(GuardedOpen::Refused);
    }
    Ok(match refusing(root, path, open())? {
        Opened::Absent => GuardedOpen::Absent,
        Opened::Refused => GuardedOpen::Refused,
        Opened::File(file) => GuardedOpen::File(file),
    })
}

enum Opened<'a> {
    Absent,
    Refused,
    File(NativeRootFile<'a>),
}

/// Split custody's refusals (a link, reparse point, device or directory where
/// a file was named, or an invalid name) from real failures. A changed root
/// stays an error.
fn refusing<'a>(
    root: &'a NativeSourceRoot,
    path: &str,
    opened: io::Result<Option<NativeRootFile<'a>>>,
) -> io::Result<Opened<'a>> {
    match opened {
        Ok(None) => Ok(Opened::Absent),
        Ok(Some(file)) => Ok(Opened::File(file)),
        Err(error) if refusal(&error) => Ok(Opened::Refused),
        // Windows reports a directory or directory reparse point opened as a
        // file as access denied; open_directory returns Ok(Some(_)) for a real
        // directory and InvalidInput for a reparse point / junction.
        Err(error)
            if cfg!(windows)
                && error.kind() == io::ErrorKind::PermissionDenied
                && match root.open_directory(path) {
                    Ok(Some(_)) => true,
                    Err(dir_err) => dir_err.kind() == io::ErrorKind::InvalidInput,
                    _ => false,
                } =>
        {
            Ok(Opened::Refused)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn refusal(error: &io::Error) -> bool {
    use io::ErrorKind::{InvalidInput, IsADirectory, NotADirectory};
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ELOOP) {
        return true;
    }
    matches!(error.kind(), InvalidInput | NotADirectory | IsADirectory)
}

/// Whether a path component can be named on every platform and on the
/// Atlas wire: no separator, colon or NUL, no dot or dot-dot, no trailing dot
/// or space, and no Windows device name (`aux.py`, `con.rs`, `nul.txt`). A
/// file with such a name is never indexed, even where the OS allows it, so
/// one file can never make an answer that names it unrepresentable.
pub(crate) fn portable_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
    let numbered = ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|n| {
            matches!(
                n,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    });
    let device = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    );
    !(part.is_empty()
        || part == "."
        || part == ".."
        || part.contains(['\\', ':', '\0'])
        || part.ends_with(['.', ' '])
        || device
        || numbered)
}

/// Windows resolves an 8.3 short name such as `SECRE~1.YAM` or `.SSH~1` to
/// its long name, which would let an alias reach a file the policy denies by
/// its long name. Any component with `~` and digits ending the stem is
/// refused there; other platforms have no aliases.
fn short_name_alias(path: &str) -> bool {
    cfg!(windows) && path.split('/').any(short_name_component)
}

fn short_name_component(part: &str) -> bool {
    part.match_indices('~').any(|(at, _)| {
        let rest = &part.as_bytes()[at + 1..];
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        digits > 0 && rest.get(digits).is_none_or(|b| *b == b'.')
    })
}

/// Read a file up to its limit, deciding from its leading bytes whether it is
/// text worth reading whole.
fn read_retained(file: &mut NativeRootFile<'_>) -> io::Result<SourceFile> {
    let opened = file.opened_revision();
    let mut bytes = Vec::new();
    file.take(decode::SNIFF_BYTES as u64)
        .read_to_end(&mut bytes)?;
    let limit = if decode::is_binary(&bytes) {
        BINARY_READ_LIMIT as u64
    } else {
        FULL_READ_LIMIT
    };
    let left = limit.saturating_sub(bytes.len() as u64);
    let expected = opened.size.saturating_sub(bytes.len() as u64);
    bytes.reserve_exact(expected.min(left) as usize);
    // One byte more shows a file that grew past the limit since it was opened.
    file.take(left + 1).read_to_end(&mut bytes)?;
    let prefix_only = bytes.len() as u64 > limit;
    bytes.truncate(limit as usize);
    let after = file.revision()?;
    if !same_content_facts(&opened, &after) {
        return Err(changed());
    }
    let mut ident = [0u8; 32];
    ident[..16].copy_from_slice(&opened.volume);
    ident[16..].copy_from_slice(&opened.file);
    Ok(SourceFile {
        bytes,
        size: opened.size,
        mtime_ns: i64::try_from(opened.mtime_unix_nanos).unwrap_or(i64::MAX),
        ident,
        prefix_only,
    })
}

fn same_content_facts(before: &NativeFileRevision, after: &NativeFileRevision) -> bool {
    before.same_object(after)
        && before.size == after.size
        && before.mtime_unix_nanos == after.mtime_unix_nanos
}

fn changed() -> io::Error {
    io::Error::other("source file changed during a guarded read; retry")
}
