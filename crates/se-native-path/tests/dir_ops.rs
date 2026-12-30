//! Handle-anchored directory operations against a real throwaway filesystem:
//! confinement, identity stability, bounded reads, and every documented refusal.
use se_native_path::dir_ops::{ChildKind, DeleteChildError, DirHandle, DirOpError};
use std::{
    ffi::OsStr,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// The crate's directory errors are `Debug`-only, so this test-local failure
/// renders them instead of relying on `std::error::Error`.
#[derive(Debug)]
struct Failure(String);

impl std::fmt::Display for Failure {
    fn fmt(self: &Failure, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(&self.0)
    }
}

impl std::error::Error for Failure {}

impl From<DirOpError> for Failure {
    fn from(error: DirOpError) -> Self {
        Self(format!("{error:?}"))
    }
}

impl From<DeleteChildError> for Failure {
    fn from(error: DeleteChildError) -> Self {
        Self(format!("{error:?}"))
    }
}

impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        Self(error.to_string())
    }
}

impl From<String> for Failure {
    fn from(error: String) -> Self {
        Self(error)
    }
}

impl From<&str> for Failure {
    fn from(error: &str) -> Self {
        Self(error.to_owned())
    }
}

impl From<std::time::SystemTimeError> for Failure {
    fn from(error: std::time::SystemTimeError) -> Self {
        Self(error.to_string())
    }
}

type Check = Result<(), Failure>;

/// A throwaway directory removed on drop, named uniquely per run so concurrent
/// test binaries never share it.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Result<Self, Failure> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!(
            "se-native-path-{label}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn child(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn names(handle: &DirHandle) -> Result<Vec<String>, Failure> {
    let mut entries: Vec<String> = handle
        .read_entries()?
        .into_iter()
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    entries.sort();
    Ok(entries)
}

#[test]
fn open_root_enumerates_exactly_its_direct_children() -> Check {
    let scratch = Scratch::new("entries")?;
    fs::write(scratch.child("alpha.txt"), b"alpha")?;
    fs::create_dir(scratch.child("nested"))?;
    let root = DirHandle::open_root(scratch.path())?;
    assert_eq!(
        names(&root)?,
        ["alpha.txt".to_string(), "nested".to_string()]
    );
    // A second enumeration of the same retained handle must agree.
    assert_eq!(names(&root)?, ["alpha.txt", "nested"]);
    Ok(())
}

#[test]
fn open_root_refuses_a_missing_directory() -> Check {
    let scratch = Scratch::new("missing")?;
    let error = DirHandle::open_root(&scratch.child("absent"))
        .err()
        .ok_or("opening a missing directory succeeded")?;
    assert!(
        matches!(error, DirOpError::NotFound),
        "unexpected refusal: {error:?}"
    );
    Ok(())
}

#[test]
fn open_root_refuses_a_regular_file_as_a_directory() -> Check {
    let scratch = Scratch::new("not-a-directory")?;
    fs::write(scratch.child("plain.txt"), b"plain")?;
    let error = DirHandle::open_root(&scratch.child("plain.txt"))
        .err()
        .ok_or("opening a regular file as a directory succeeded")?;
    // Every platform names this refusal: Unix `open(O_DIRECTORY)` maps its
    // ENOTDIR to `NotDir`, and Windows opens the file with backup semantics
    // and classifies it as not a directory.
    assert!(
        matches!(error, DirOpError::NotDir),
        "unexpected refusal: {error:?}"
    );
    Ok(())
}

#[test]
fn inspect_child_classifies_files_and_directories_and_reports_absence() -> Check {
    let scratch = Scratch::new("classify")?;
    fs::write(scratch.child("plain.txt"), b"plain")?;
    fs::create_dir(scratch.child("nested"))?;
    let root = DirHandle::open_root(scratch.path())?;
    assert_eq!(
        root.inspect_child(OsStr::new("plain.txt"))?.kind,
        ChildKind::File
    );
    assert_eq!(
        root.inspect_child(OsStr::new("nested"))?.kind,
        ChildKind::Dir
    );
    let absent = root
        .inspect_child(OsStr::new("absent"))
        .err()
        .ok_or("an absent child was classified")?;
    assert!(
        matches!(absent, DirOpError::NotFound),
        "unexpected refusal: {absent:?}"
    );
    Ok(())
}

#[test]
fn child_identity_is_stable_and_separates_distinct_entries() -> Check {
    let scratch = Scratch::new("identity")?;
    fs::write(scratch.child("one.txt"), b"one")?;
    fs::write(scratch.child("two.txt"), b"two")?;
    let root = DirHandle::open_root(scratch.path())?;
    let one = root.inspect_child(OsStr::new("one.txt"))?;
    let again = root.inspect_child(OsStr::new("one.txt"))?;
    let two = root.inspect_child(OsStr::new("two.txt"))?;
    assert_eq!(one.id, again.id, "one entry gained two identities");
    assert_ne!(one.id, two.id, "two entries share one identity");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let observed = fs::symlink_metadata(scratch.child("one.txt"))?;
        assert_eq!(one.id.ino, observed.ino(), "inode disagrees with stat");
        assert_eq!(one.id.dev, observed.dev(), "device disagrees with stat");
    }
    Ok(())
}

#[test]
fn stat_self_reports_one_identity_for_one_directory() -> Check {
    let scratch = Scratch::new("stat-self")?;
    fs::create_dir(scratch.child("inner"))?;
    let root = DirHandle::open_root(scratch.path())?;
    let (id, _) = root.stat_self()?;
    assert_eq!(root.stat_self()?.0, id, "the same handle changed identity");
    let reopened = DirHandle::open_root(scratch.path())?;
    assert_eq!(
        reopened.stat_self()?.0,
        id,
        "two handles disagree about one directory"
    );
    let inner = DirHandle::open_child_dir(&root, OsStr::new("inner"))?;
    assert_ne!(
        inner.stat_self()?.0,
        id,
        "a child directory shares its parent's identity"
    );
    // A directory created moments ago cannot be a filesystem mount root.
    assert!(
        !root.inspect_child(OsStr::new("inner"))?.is_mount_root,
        "a fresh child was reported as a mount root"
    );
    Ok(())
}

#[test]
fn exclusive_create_writes_once_and_refuses_every_collision() -> Check {
    let scratch = Scratch::new("exclusive")?;
    fs::create_dir(scratch.child("a-dir"))?;
    let root = DirHandle::open_root(scratch.path())?;
    let created = root.create_child_file_exclusive(OsStr::new("created.txt"), b"first")?;
    assert_eq!(
        created,
        root.inspect_child(OsStr::new("created.txt"))?.id,
        "the reported identity is not the created file's"
    );
    only_this_user_opens(&scratch.child("created.txt"))?;
    assert_eq!(
        root.read_child_file(OsStr::new("created.txt"), 64)?,
        b"first"
    );
    let collision = root
        .create_child_file_exclusive(OsStr::new("created.txt"), b"second")
        .err()
        .ok_or("exclusive create overwrote an existing file")?;
    assert_eq!(collision.kind(), ErrorKind::AlreadyExists);
    assert_eq!(
        root.read_child_file(OsStr::new("created.txt"), 64)?,
        b"first",
        "the refused create modified the incumbent file"
    );
    let against_directory = root
        .create_child_file_exclusive(OsStr::new("a-dir"), b"payload")
        .err()
        .ok_or("exclusive create replaced an existing directory")?;
    // NTFS answers a FILE_NON_DIRECTORY_FILE create against an existing
    // directory with STATUS_FILE_IS_A_DIRECTORY, which Win32 maps to
    // ERROR_ACCESS_DENIED, so either refusal witnesses the collision.
    #[cfg(windows)]
    assert!(
        matches!(
            against_directory.kind(),
            ErrorKind::AlreadyExists | ErrorKind::PermissionDenied
        ),
        "unexpected refusal for an existing directory: {against_directory:?}"
    );
    #[cfg(not(windows))]
    assert_eq!(against_directory.kind(), ErrorKind::AlreadyExists);
    assert!(scratch.child("a-dir").is_dir(), "the directory vanished");
    Ok(())
}

#[test]
fn bounded_read_returns_exact_bytes_and_refuses_a_longer_file() -> Check {
    let scratch = Scratch::new("read-bound")?;
    fs::write(scratch.child("payload.bin"), b"0123456789")?;
    fs::write(scratch.child("empty.bin"), b"")?;
    let root = DirHandle::open_root(scratch.path())?;
    assert_eq!(
        root.read_child_file(OsStr::new("payload.bin"), 10)?,
        b"0123456789"
    );
    assert_eq!(
        root.read_child_file(OsStr::new("payload.bin"), 11)?,
        b"0123456789"
    );
    let over = root
        .read_child_file(OsStr::new("payload.bin"), 9)
        .err()
        .ok_or("a nine-byte bound returned ten bytes")?;
    assert!(
        matches!(over, DirOpError::Io(_)),
        "unexpected refusal: {over:?}"
    );
    // An empty child is a witnessed empty read, never a failure.
    assert!(root.read_child_file(OsStr::new("empty.bin"), 0)?.is_empty());
    Ok(())
}

/// A FIFO planted where a regular file is expected must be refused at once:
/// opening it for reading without `O_NONBLOCK` would wait for a writer forever.
#[cfg(unix)]
#[test]
fn bounded_read_refuses_a_fifo_without_waiting_for_a_writer() -> Check {
    use std::os::unix::ffi::OsStrExt;
    let scratch = Scratch::new("read-fifo")?;
    let fifo = std::ffi::CString::new(scratch.child("planted").as_os_str().as_bytes())
        .map_err(|error| error.to_string())?;
    // SAFETY: NUL-terminated path inside the private scratch directory.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let path = scratch.path().to_path_buf();
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let outcome = DirHandle::open_root(&path)
            .and_then(|root| root.read_child_file(OsStr::new("planted"), 64));
        let _ = done.send(outcome.map_err(|error| format!("{error:?}")));
    });
    let outcome = finished
        .recv_timeout(std::time::Duration::from_secs(5))
        .map_err(|_| "reading a planted FIFO blocked waiting for a writer")?;
    assert!(outcome.is_err(), "a FIFO was read as a regular file");
    Ok(())
}

#[test]
fn bounded_read_refuses_a_directory() -> Check {
    let scratch = Scratch::new("read-directory")?;
    fs::create_dir(scratch.child("nested"))?;
    let root = DirHandle::open_root(scratch.path())?;
    let error = root
        .read_child_file(OsStr::new("nested"), 64)
        .err()
        .ok_or("reading a directory as a regular file succeeded")?;
    assert!(
        matches!(error, DirOpError::Io(_)),
        "unexpected refusal: {error:?}"
    );
    Ok(())
}

#[test]
fn unlink_verifies_identity_before_removing() -> Check {
    let scratch = Scratch::new("unlink")?;
    fs::write(scratch.child("target.txt"), b"target")?;
    fs::write(scratch.child("other.txt"), b"other")?;
    let root = DirHandle::open_root(scratch.path())?;
    let target = root.inspect_child(OsStr::new("target.txt"))?.id;
    let other = root.inspect_child(OsStr::new("other.txt"))?.id;
    let mismatch = root
        .unlink_child_file(OsStr::new("target.txt"), Some(other))
        .err()
        .ok_or("unlink accepted a foreign identity")?;
    assert!(
        matches!(mismatch, DeleteChildError::IdentityMismatch),
        "unexpected refusal: {mismatch:?}"
    );
    assert!(
        scratch.child("target.txt").exists(),
        "the refused unlink removed the file anyway"
    );
    root.unlink_child_file(OsStr::new("target.txt"), Some(target))?;
    assert!(
        !scratch.child("target.txt").exists(),
        "the unlink left the file"
    );
    let absent = root
        .unlink_child_file(OsStr::new("target.txt"), None)
        .err()
        .ok_or("unlinking an absent child succeeded")?;
    assert!(
        matches!(absent, DeleteChildError::Io(_)),
        "unexpected refusal: {absent:?}"
    );
    Ok(())
}

#[test]
fn directory_removal_refuses_a_populated_directory() -> Check {
    let scratch = Scratch::new("remove-dir")?;
    fs::create_dir(scratch.child("occupied"))?;
    fs::write(scratch.child("occupied/inner.txt"), b"inner")?;
    fs::create_dir(scratch.child("empty"))?;
    let root = DirHandle::open_root(scratch.path())?;
    let refused = root
        .remove_child_dir(OsStr::new("occupied"), None)
        .err()
        .ok_or("a populated directory was removed")?;
    assert!(
        matches!(refused, DeleteChildError::Io(_)),
        "unexpected refusal: {refused:?}"
    );
    assert!(
        scratch.child("occupied/inner.txt").exists(),
        "the refused removal destroyed its contents"
    );
    let empty = root.inspect_child(OsStr::new("empty"))?.id;
    root.remove_child_dir(OsStr::new("empty"), Some(empty))?;
    assert!(
        !scratch.child("empty").exists(),
        "the empty directory remains"
    );
    Ok(())
}

#[test]
fn literal_child_names_cannot_escape_the_held_directory() -> Check {
    let scratch = Scratch::new("confinement")?;
    fs::create_dir(scratch.child("inner"))?;
    fs::write(scratch.child("marker.txt"), b"marker")?;
    let root = DirHandle::open_root(scratch.path())?;
    let mut rejected: Vec<&str> = Vec::new();
    rejected.extend(["", ".", "..", "inner/inner", "../marker.txt"]);
    #[cfg(windows)]
    rejected.extend(["inner\\inner", "..\\marker.txt"]);
    for name in rejected {
        let error = match root.inspect_child(OsStr::new(name)) {
            Ok(info) => panic!("the literal name {name:?} was accepted as {info:?}"),
            Err(error) => error,
        };
        assert!(
            matches!(error, DirOpError::Io(_)),
            "the literal name {name:?} produced {error:?}"
        );
    }
    assert!(
        scratch.child("marker.txt").exists(),
        "a rejected name still reached outside the held directory"
    );
    Ok(())
}

#[test]
fn a_writable_directory_reports_that_it_can_be_modified() -> Check {
    let scratch = Scratch::new("writable")?;
    let root = DirHandle::open_root(scratch.path())?;
    assert!(root.can_modify_entries()?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_directory_without_write_access_reports_that_it_cannot() -> Check {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new("read-only")?;
    let locked = scratch.child("locked");
    fs::create_dir(&locked)?;
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o500))?;
    let root = DirHandle::open_root(scratch.path())?;
    let held = DirHandle::open_child_dir(&root, OsStr::new("locked"))?;
    assert!(!held.can_modify_entries()?);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700))?;
    assert!(held.can_modify_entries()?);
    Ok(())
}

#[test]
fn node_identity_compares_against_its_own_root() -> Check {
    let scratch = Scratch::new("mount")?;
    let root = DirHandle::open_root(scratch.path())?;
    let (id, _) = root.stat_self()?;
    assert!(!id.crosses_mount_from(id), "a directory left its own mount");
    #[cfg(unix)]
    {
        use se_native_path::dir_ops::NodeId;
        let other_device = NodeId {
            dev: id.dev + 1,
            ino: id.ino,
            mount_id: id.mount_id,
        };
        assert!(
            other_device.crosses_mount_from(id),
            "another device looked local"
        );
        // Only a root that carries a mount id can witness a differing one:
        // macOS never reports mount ids, so the case is asserted exactly
        // where the kernel supplies them.
        if let Some(mount_id) = id.mount_id {
            let other_mount = NodeId {
                dev: id.dev,
                ino: id.ino,
                mount_id: Some(mount_id + 1),
            };
            assert!(
                other_mount.crosses_mount_from(id),
                "another mount looked local"
            );
        }
    }
    #[cfg(not(unix))]
    {
        let mut other_volume = id;
        other_volume.volume ^= 1;
        assert!(
            other_volume.crosses_mount_from(id),
            "another volume looked local"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn open_root_refuses_a_final_symlink() -> Check {
    let scratch = Scratch::new("symlink-root")?;
    let real = scratch.child("real");
    fs::create_dir(&real)?;
    std::os::unix::fs::symlink(&real, scratch.child("linked"))?;
    let error = DirHandle::open_root(&scratch.child("linked"))
        .err()
        .ok_or("opening a symlinked directory followed the link")?;
    assert!(
        matches!(error, DirOpError::Link("symlink")),
        "unexpected refusal: {error:?}"
    );
    // The target stays reachable under its own name; only the link is refused.
    assert!(DirHandle::open_root(&real).is_ok());
    assert!(names(&DirHandle::open_root(scratch.path())?)?.contains(&"linked".to_string()));
    Ok(())
}

#[cfg(unix)]
#[test]
fn open_child_dir_refuses_a_symlinked_child_directory() -> Check {
    let scratch = Scratch::new("symlink-child")?;
    let real = scratch.child("real");
    fs::create_dir(&real)?;
    std::os::unix::fs::symlink(&real, scratch.child("linked"))?;
    let root = DirHandle::open_root(scratch.path())?;
    let error = DirHandle::open_child_dir(&root, OsStr::new("linked"))
        .err()
        .ok_or("opening a symlinked child directory followed the link")?;
    assert!(
        matches!(error, DirOpError::Link("symlink")),
        "unexpected refusal: {error:?}"
    );
    let opened = DirHandle::open_child_dir(&root, OsStr::new("real"))?;
    assert_eq!(
        opened.stat_self()?.0,
        root.inspect_child(OsStr::new("real"))?.id,
        "the real child directory is not the one the handle describes"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn every_child_operation_refuses_a_symlink_without_following_it() -> Check {
    let scratch = Scratch::new("symlink-operations")?;
    let real = scratch.child("real");
    fs::create_dir(&real)?;
    fs::write(scratch.child("plain.txt"), b"plain")?;
    std::os::unix::fs::symlink(&real, scratch.child("dir-link"))?;
    std::os::unix::fs::symlink(scratch.child("plain.txt"), scratch.child("file-link"))?;
    let root = DirHandle::open_root(scratch.path())?;

    assert!(
        matches!(
            root.inspect_child(OsStr::new("dir-link"))
                .map(|info| info.kind),
            Ok(ChildKind::Link("symlink"))
        ),
        "a directory symlink was not reported as a link"
    );
    assert!(
        matches!(
            root.inspect_child(OsStr::new("file-link"))
                .map(|info| info.kind),
            Ok(ChildKind::Link("symlink"))
        ),
        "a file symlink was not reported as a link"
    );
    let read = root
        .read_child_file(OsStr::new("file-link"), 64)
        .err()
        .ok_or("read_child_file followed the file symlink")?;
    assert!(
        matches!(read, DirOpError::Link("symlink")),
        "read_child_file refused the link without naming it: {read:?}"
    );
    let unlink = root
        .unlink_child_file(OsStr::new("dir-link"), None)
        .err()
        .ok_or("unlink_child_file followed the directory symlink")?;
    assert!(
        matches!(unlink, DeleteChildError::Link("symlink")),
        "unlink_child_file refused the link without naming it: {unlink:?}"
    );
    let remove = root
        .remove_child_dir(OsStr::new("dir-link"), None)
        .err()
        .ok_or("remove_child_dir followed the directory symlink")?;
    assert!(
        matches!(remove, DeleteChildError::Link("symlink")),
        "remove_child_dir refused the link without naming it: {remove:?}"
    );
    // The refused unlink left the link itself in place.
    assert!(scratch.child("dir-link").symlink_metadata().is_ok());
    assert!(
        real.is_dir(),
        "a refused operation reached through the link"
    );
    Ok(())
}

#[test]
fn concurrent_enumerations_have_independent_cursors() -> Check {
    let scratch = Scratch::new("concurrent-entries")?;
    let mut expected = Vec::new();
    for index in 0..512 {
        let name = format!("entry-{index:04}-{}", "a".repeat(48));
        fs::write(scratch.child(&name), [])?;
        expected.push(name);
    }
    let handle = DirHandle::open_root(scratch.path())?;
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| -> Check {
        let enumerate = || -> Check {
            start.wait();
            for _ in 0..8 {
                assert_eq!(names(&handle)?, expected);
            }
            Ok(())
        };
        let other = scope.spawn(enumerate);
        enumerate()?;
        other
            .join()
            .map_err(|_| Failure("enumerator panicked".into()))??;
        Ok(())
    })
}

#[cfg(windows)]
#[test]
fn directory_open_accepts_a_long_plain_path() -> Check {
    use std::os::windows::ffi::OsStrExt;

    let scratch = Scratch::new("long-directory")?;
    let path = scratch.child(&"a".repeat(120)).join("b".repeat(140));
    assert!(path.as_os_str().encode_wide().count() > 260);
    fs::create_dir_all(&path)?;
    fs::write(path.join("entry"), [])?;
    assert_eq!(names(&DirHandle::open_root(&path)?)?, ["entry"]);
    Ok(())
}

#[cfg(unix)]
fn only_this_user_opens(path: &Path) -> Check {
    let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(path)?.permissions());
    assert_eq!(mode & 0o777, 0o600);
    Ok(())
}

/// The file belongs to this user, who is its only reader, whatever its folder
/// would have handed down.
#[cfg(windows)]
fn only_this_user_opens(path: &Path) -> Check {
    use se_native_path::windows::{acl::SecurityDescriptor, sid::ProcessUser};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::{
        Authorization::SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    };
    const ASKED: u32 = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let file = fs::File::open(path)?;
    // SAFETY: `file` stays open, with read-control access, throughout the query.
    let descriptor =
        unsafe { SecurityDescriptor::query(file.as_raw_handle(), SE_FILE_OBJECT, ASKED) }?;
    let user = ProcessUser::current().map_err(|error| format!("{error:?}"))?;
    let sid = user.text();
    let actual = descriptor.sddl(ASKED)?;
    // Windows can render the built-in local Administrator as LA in both positions.
    let local_admin = sid.starts_with("S-1-5-21-") && sid.ends_with("-500");
    if !(local_admin && actual == "O:LAD:P(A;;FA;;;LA)") {
        assert_eq!(actual, format!("O:{sid}D:P(A;;FA;;;{sid})"));
    }
    Ok(())
}
