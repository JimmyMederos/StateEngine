//! Protected native files for the store's StateFiles port. CLI/host wrappers
//! translate these native results into StoreResult; se-proc does not depend on
//! se-store or se-host. This object pins one already-authorized state directory.
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};
pub mod effects;
mod metadata;
mod permissions;
mod root_identity;
pub use metadata::NativeMetadataPin;
mod profile;
pub use profile::NativeProfileFiles;
pub mod source;
pub use permissions::{
    PermissionKind, PermissionProtection, PermissionRepairPin, PermissionRepairWitness,
    PermissionSnapshot,
};
#[cfg(unix)]
mod unix;
#[cfg(windows)]
pub mod user_path;
#[cfg(windows)]
pub mod windows;
#[cfg(unix)]
use unix as os;
#[cfg(windows)]
use windows as os;

/// Clear inheritance only on a newly created, held private directory. Existing
/// IPC directories remain read-only admission checks, never implicit repairs.
#[cfg(target_os = "macos")]
pub fn protect_created_ipc_directory(file: &File, path: &Path) -> Result<()> {
    unix::clear_created_acl(file, path, true)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateFileErrorCode {
    AlreadyExists,
    Unreadable,
    LocationUnsafe,
    SourceChanged,
    Unsupported,
}
#[derive(Debug)]
pub struct StateFileError {
    pub code: StateFileErrorCode,
    pub operation: &'static str,
    pub path: PathBuf,
    pub source: Option<io::Error>,
}
impl StateFileError {
    /// A measured nonblocking native lock refusal, distinct from access failure.
    pub fn is_contended(&self) -> bool {
        self.source.as_ref().is_some_and(|error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                return true;
            }
            #[cfg(windows)]
            if matches!(error.raw_os_error(), Some(32 | 33)) {
                return true;
            } // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION
            false
        })
    }
    /// The file's checks failed only because it had lost its last name: another
    /// process removed it, or was removing it, while it was opened here.
    pub fn is_unlinked(&self) -> bool {
        self.source
            .as_ref()
            .and_then(io::Error::get_ref)
            .is_some_and(|source| source.is::<Unlinked>())
    }
}
const NO_NAME_LEFT: &str = "0 hard links on one name";
/// What was observed behind [`StateFileError::is_unlinked`].
#[derive(Debug)]
struct Unlinked(&'static str);
impl std::fmt::Display for Unlinked {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.0)
    }
}
impl std::error::Error for Unlinked {}
fn unlinked(operation: &'static str, path: &Path, observed: &'static str) -> StateFileError {
    StateFileError {
        code: StateFileErrorCode::LocationUnsafe,
        operation,
        path: path.to_owned(),
        source: Some(io::Error::other(Unlinked(observed))),
    }
}
crate::native_error::native_error!(StateFileError, |error, out| {
    write!(out, "{} at {}: {:?}", error.operation, error.path.display(), error.code)?;
    if let Some(source) = &error.source {
        write!(out, ": {source}")?;
    }
    Ok(())
}; source error.source.as_ref().map(|e| e as _));
pub type Result<T> = std::result::Result<T, StateFileError>;
pub fn failure(code: StateFileErrorCode, operation: &'static str, path: &Path) -> StateFileError {
    StateFileError {
        code,
        operation,
        path: path.to_owned(),
        source: None,
    }
}
pub fn io_error(operation: &'static str, path: &Path, source: io::Error) -> StateFileError {
    #[cfg(unix)]
    if source.raw_os_error() == Some(libc::ELOOP) {
        return StateFileError {
            code: StateFileErrorCode::LocationUnsafe,
            operation,
            path: path.to_owned(),
            source: Some(source),
        };
    }
    StateFileError {
        code: if source.kind() == io::ErrorKind::AlreadyExists {
            StateFileErrorCode::AlreadyExists
        } else {
            StateFileErrorCode::Unreadable
        },
        operation,
        path: path.to_owned(),
        source: Some(source),
    }
}
pub fn unsafe_path(operation: &'static str, path: &Path) -> StateFileError {
    failure(StateFileErrorCode::LocationUnsafe, operation, path)
}
/// A refusal that names the observed facts behind the check, so the reader
/// sees what was actually seen, not only that it failed.
#[cfg(unix)]
pub(super) fn unsafe_path_observed(
    operation: &'static str,
    path: &Path,
    observed: String,
) -> StateFileError {
    StateFileError {
        code: StateFileErrorCode::LocationUnsafe,
        operation,
        path: path.to_owned(),
        source: Some(io::Error::other(observed)),
    }
}
pub struct ProtectedStateStaging {
    pub path: PathBuf,
    pub file: File,
}
// A retained parent spares repeated full walks; the next check after this age
// walks the full ancestry again and retains the parent that walk verified.
const RETAINED_ANCESTRY_AGE: std::time::Duration = std::time::Duration::from_secs(1);
/// The verified parent of a state root, refreshed by a full walk once stale.
pub(super) struct RetainedParent(std::sync::Mutex<(File, std::time::Instant)>);
impl RetainedParent {
    fn new(parent: File) -> Self {
        Self(std::sync::Mutex::new((parent, std::time::Instant::now())))
    }
    /// Runs `check` on the parent while it is fresh; `None` means a full walk is due.
    fn fresh<T>(&self, check: impl FnOnce(&File) -> T) -> Option<T> {
        let held = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (held.1.elapsed() <= RETAINED_ANCESTRY_AGE).then(|| check(&held.0))
    }
    fn refresh(&self, parent: File) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            (parent, std::time::Instant::now());
    }
}
pub struct NativeStateFiles {
    root: PathBuf,
    directory: os::Directory,
}
impl NativeStateFiles {
    /// Recognizes native unpublished/recovery siblings for inventory only.
    /// Their names grant no read, deletion, restoration or process authority.
    pub fn is_recovery_artifact(name: &std::ffi::OsStr) -> bool {
        Self::nonce_named(name, &[".se-stage-", ".se-edit-backup-", ".se-edit-"])
    }
    /// Recognizes the native directories a directory creation, or a private
    /// file write on macOS, keeps beside its target while it runs and leaves
    /// behind if interrupted. Like recovery artifacts, the names grant nothing.
    pub fn is_directory_artifact(name: &std::ffi::OsStr) -> bool {
        Self::nonce_named(
            name,
            &[".se-dir-stage-", ".se-dir-cleanup-", ".se-private-file-"],
        )
    }
    fn nonce_named(name: &std::ffi::OsStr, prefixes: &[&str]) -> bool {
        let Some(name) = name.to_str() else {
            return false;
        };
        prefixes.iter().any(|prefix| {
            name.strip_prefix(prefix).is_some_and(|suffix| {
                suffix.len() == 32
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        })
    }
    /// Opens an existing private state root without following its final name
    /// or any owned descendant. Trusted system-ancestor links may resolve. Missing,
    /// unreadable, unsafe and replaced roots are failures, never a new directory.
    pub fn open(root: &Path) -> Result<Self> {
        let directory = os::Directory::open(root)?;
        Ok(Self {
            root: root.to_owned(),
            directory,
        })
    }
    /// Retains the verified parent of the root. Each check revalidates the
    /// named root and its protection relative to that parent, and walks the
    /// full ancestry again once the parent is older than one second.
    pub fn open_retained(root: &Path) -> Result<Self> {
        let directory = os::Directory::open_retained(root)?;
        Ok(Self {
            root: root.to_owned(),
            directory,
        })
    }
    /// Opens the same root again, retaining its parent when this handle does.
    fn reopen(&self) -> Result<Self> {
        if self.directory.is_retained() {
            Self::open_retained(&self.root)
        } else {
            Self::open(&self.root)
        }
    }
    /// Explicit init only: creates absent directory components with native
    /// owner-only protection, and refuses an existing unsafe final directory.
    /// Existing ancestor permissions are never changed.
    pub fn create(root: &Path) -> Result<Self> {
        os::create_directories(root)?;
        Self::open(root)
    }
    /// Explicit `se init` home initialization only: like [`Self::create`], but
    /// on Windows may apply the protected DACL to an existing strictly empty,
    /// non-reparse directory owned by the exact current user.
    pub fn create_or_adopt_empty(root: &Path) -> Result<Self> {
        #[cfg(windows)]
        windows::create_directories_adopting_empty(root)?;
        #[cfg(not(windows))]
        os::create_directories(root)?;
        Self::open(root)
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    /// Refuses unless `file` is the exact directory object held as this root.
    #[cfg(windows)]
    pub fn verify_held_root(&self, file: &File) -> Result<()> {
        self.directory.verify_root(file, &self.root)
    }
    /// Space available to this OS user on the retained state-root volume.
    /// Failure is unmeasured, never zero; both sides revalidate root custody.
    pub fn available_bytes(&self) -> Result<u64> {
        self.directory.check_name(&self.root)?;
        let available = self.directory.available_bytes(&self.root)?;
        self.directory.check_name(&self.root)?;
        Ok(available)
    }
    pub fn create_staging(&self, directory: &Path) -> Result<ProtectedStateStaging> {
        self.check(directory)?;
        for _ in 0..8 {
            let random = os::random(directory)?;
            let suffix: String = se_types::hex_lower(&random);
            let path = directory.join(format!(".se-stage-{suffix}"));
            let file = match self.directory.create_staging_at(&path, &self.root) {
                Ok(file) => file,
                Err(e) if e.code == StateFileErrorCode::AlreadyExists => continue,
                Err(e) => return Err(e),
            };
            self.check(directory)?;
            return Ok(ProtectedStateStaging { path, file });
        }
        Err(failure(
            StateFileErrorCode::AlreadyExists,
            "native staging name collisions",
            directory,
        ))
    }
    /// Retire a fresh empty staging name while keeping its exact writable file.
    /// No user text may be written before this succeeds.
    pub fn retire_empty_staging(&self, staged: ProtectedStateStaging) -> Result<File> {
        self.check(&staged.path)?;
        if !staged
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(".se-stage-"))
            || staged
                .file
                .metadata()
                .map_err(|e| io_error("inspect empty staging", &staged.path, e))?
                .len()
                != 0
        {
            return Err(unsafe_path(
                "only a fresh empty native staging file may become anonymous",
                &staged.path,
            ));
        }
        #[cfg(unix)]
        {
            use sha2::Digest;
            let owned = effects::OwnedFile::open_staging(&staged.path)?
                .ok_or_else(|| unsafe_path("empty staging disappeared", &staged.path))?;
            // Removal keeps to the object pinned here, so prove it is the original.
            if self.directory.identity(owned.file(), &staged.path)?
                != self.directory.identity(&staged.file, &staged.path)?
            {
                return Err(unsafe_path("empty staging name changed", &staged.path));
            }
            owned.remove(sha2::Sha256::digest([]).into())?;
        }
        #[cfg(windows)]
        self.directory
            .retire_empty_staging(&staged.path, &staged.file, &self.root)?;
        Ok(staged.file)
    }
    /// Some is a verified regular, owner-only file. None is witnessed native
    /// absence. Every other read outcome remains a typed error with its cause.
    pub fn readback(&self, path: &Path) -> Result<Option<File>> {
        self.check(path)?;
        let result = self.directory.readback(path, &self.root)?;
        self.check(path)?;
        Ok(result)
    }
    /// Inspect a protected regular file without canceling SQLite's POSIX locks.
    pub fn inspect_metadata(&self, path: &Path) -> Result<Option<std::fs::Metadata>> {
        self.check(path)?;
        #[cfg(target_os = "macos")]
        let result = self.directory.inspect_metadata(path, &self.root)?;
        #[cfg(not(target_os = "macos"))]
        let result = {
            #[cfg(target_os = "linux")]
            let file = self.directory.pin_metadata(path, &self.root)?;
            #[cfg(windows)]
            let file = self.directory.readback(path, &self.root)?;
            file.map(|file| {
                file.metadata()
                    .map_err(|e| io_error("inspect native metadata", path, e))
            })
            .transpose()?
        };
        self.check(path)?;
        Ok(result)
    }
    /// Retain a metadata-only database identity, never a content-read descriptor.
    pub fn pin_metadata(&self, path: &Path) -> Result<Option<NativeMetadataPin>> {
        NativeMetadataPin::open(self, path)
    }
    /// Prepare one immediate protected child of this held root. Existing unsafe
    /// directories refuse and are never chmod/chowned to make them admissible.
    pub fn prepare_directory(&self, path: &Path) -> Result<()> {
        self.check(path)?;
        if path.parent() != Some(self.root.as_path()) {
            return Err(unsafe_path(
                "directory must be an immediate child of the held root",
                path,
            ));
        }
        self.directory.prepare_directory(path, &self.root)?;
        self.check(path)
    }

    /// Exclusively create one protected child. An incumbent directory, even an
    /// empty one, is preserved and refused; the caller must choose a fresh name.
    pub fn prepare_new_directory(&self, path: &Path) -> Result<()> {
        self.check(path)?;
        if path.parent() != Some(self.root.as_path()) {
            return Err(unsafe_path(
                "directory must be an immediate child of the held root",
                path,
            ));
        }
        self.directory.prepare_new_directory(path, &self.root)?;
        self.check(path)
    }

    /// Call after closing every SQLite/backup handle. The source must be a
    /// native staging name within this held root. A collision preserves both
    /// the winner and the staging file, returning AlreadyExists.
    /// Publication flushes the completed file before moving its name; callers
    /// do not need a separate data flush before closing their staging handle.
    pub fn publish_no_replace(&self, staged: &Path, destination: &Path) -> Result<()> {
        self.check(staged)?;
        self.check(destination)?;
        if staged == destination
            || !staged
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(".se-stage-"))
        {
            return Err(unsafe_path(
                "require a distinct native staging file",
                staged,
            ));
        }
        let source = self.directory.open_for_publication(staged, &self.root)?;
        source
            .sync_all()
            .map_err(|e| io_error("sync staged data", staged, e))?;
        let before = self.directory.identity(&source, staged)?;
        self.directory
            .publish(staged, destination, &self.root, &source)?;
        let published = self
            .directory
            .readback(destination, &self.root)?
            .ok_or_else(|| {
                failure(
                    StateFileErrorCode::SourceChanged,
                    "published file absent on readback",
                    destination,
                )
            })?;
        if self.directory.identity(&published, destination)? != before {
            return Err(failure(
                StateFileErrorCode::SourceChanged,
                "publication identity changed",
                destination,
            ));
        }
        if self.directory.readback(staged, &self.root)?.is_some() {
            return Err(failure(
                StateFileErrorCode::SourceChanged,
                "staging name remained after publication",
                staged,
            ));
        }
        self.check(destination)?;
        Ok(())
    }
    fn check(&self, path: &Path) -> Result<()> {
        let relative = path
            .strip_prefix(&self.root)
            .map_err(|_| unsafe_path("path outside held state directory", path))?;
        if relative
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
            || !self.root.is_absolute()
        {
            return Err(unsafe_path("require normalized absolute state path", path));
        }
        self.directory.check_name(&self.root)
    }
}

/// Shared owned-root traversal for native IPC: trusted system ancestors may
/// resolve links; the owned directory itself remains no-follow and owner-only.
#[cfg(unix)]
pub fn pin_owned_directory(path: &Path) -> Result<File> {
    os::pin_directory(path)
}

/// A root-owned sticky temporary parent may contain a private runtime leaf.
/// The caller must validate that leaf with the ordinary owned-root checks.
#[cfg(unix)]
pub fn pin_runtime_temporary_parent(path: &Path) -> Result<File> {
    os::walk_effect_parent_for_creation(path)
}

/// Existing ancestors use the same native account/group policy in every creator.
/// This never changes permissions and does not validate an owned state root.
#[cfg(unix)]
pub(crate) fn validate_existing_ancestor(file: &File, path: &Path) -> Result<()> {
    os::validate_ancestor(file, path)
}

/// On Windows, true when `path` is an existing, non-reparse, strictly empty
/// directory owned by the exact current user that only lacks the protected
/// StateEngine DACL (so `se init` may apply it). Always false on non-Windows.
pub fn is_empty_unprotected_user_home(path: &Path) -> bool {
    #[cfg(windows)]
    {
        windows::is_empty_unprotected_user_home(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}
