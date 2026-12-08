use super::*;
use crate::state_files::unix::followable_link;
use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};

pub(in crate::state_files) struct CreatedDirectory {
    path: PathBuf,
    parent: File,
    name: CString,
    file: File,
    identity: (u64, u64),
}
fn random_name(path: &Path, prefix: &str) -> Result<CString> {
    let nonce = super::super::random(path)?;
    let suffix: String = se_types::hex_lower(&nonce);
    name(std::ffi::OsStr::new(&format!("{prefix}{suffix}")), path)
}
impl CreatedDirectory {
    pub(in crate::state_files) fn path(&self) -> &Path {
        &self.path
    }
    pub(in crate::state_files) fn cleanup(&self) -> Result<DirectoryRemoval> {
        let (parent, _) = creation_parent(&self.path)?;
        if id(&parent, &self.path, true, false)? != id(&self.parent, &self.path, true, false)? {
            return Err(changed(
                "created directory parent was replaced; preserved",
                &self.path,
            ));
        }
        let named = match leaf(&self.parent, &self.name, &self.path, true) {
            Ok(file) => file,
            Err(error) if absent(&error) => return Ok(DirectoryRemoval::AlreadyAbsent),
            Err(error) => return Err(error),
        };
        if id(&named, &self.path, true, true)? != self.identity
            || id(&self.file, &self.path, true, true)? != self.identity
        {
            return Err(changed(
                "created directory identity differs; preserved",
                &self.path,
            ));
        }
        let quarantine = random_name(&self.path, ".se-dir-cleanup-")?;
        move_no_replace(&self.parent, &self.name, &quarantine, &self.path)?;
        let moved = leaf(&self.parent, &quarantine, &self.path, true)?;
        if id(&moved, &self.path, true, true)? != self.identity {
            move_no_replace(&self.parent, &quarantine, &self.name, &self.path)?;
            return Err(changed(
                "created directory changed at cleanup; restored",
                &self.path,
            ));
        }
        // SAFETY: retained trusted parent and exclusive random quarantine name,
        // verified against the exact created directory; no recursive deletion.
        if unsafe {
            libc::unlinkat(
                self.parent.as_raw_fd(),
                quarantine.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        } < 0
        {
            let cause = io::Error::last_os_error();
            move_no_replace(&self.parent, &quarantine, &self.name, &self.path)?;
            return if matches!(
                cause.raw_os_error(),
                Some(libc::ENOTEMPTY) | Some(libc::EEXIST)
            ) {
                Ok(DirectoryRemoval::NotEmpty)
            } else {
                Err(io_error(
                    "remove retained created directory",
                    &self.path,
                    cause,
                ))
            };
        }
        self.parent
            .sync_all()
            .map_err(|error| io_error("sync created-directory cleanup", &self.path, error))?;
        match leaf(&self.parent, &self.name, &self.path, true) {
            Err(error) if absent(&error) => Ok(DirectoryRemoval::Removed),
            Err(error) => Err(error),
            Ok(_) => Err(changed(
                "directory pathname reappeared after cleanup; preserved",
                &self.path,
            )),
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn handle_unreadable_staging_dir(
    parent: &File,
    staging: &CString,
    stage_path: &Path,
    err: crate::state_files::StateFileError,
) -> crate::state_files::StateFileError {
    if !err
        .source
        .as_ref()
        .is_some_and(|cause| cause.kind() == io::ErrorKind::PermissionDenied)
    {
        return err;
    }
    // SAFETY: zero-initialized stat struct populated by fstatat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: held parent fd, NUL-terminated staging name, no symlink follow.
    let stat_ok = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            staging.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0;
    // SAFETY: geteuid has no pointers or process-wide mutation.
    let euid = unsafe { libc::geteuid() };
    if !stat_ok
        || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || st.st_uid != euid
        || (st.st_mode & 0o400) != 0
    {
        return err;
    }
    // Never unlink by name without an FD/inode custody handle; preserve the
    // unreadable staging directory and report its exact pathname.
    unsafe_path(
        "process umask strips owner read permission and blocks private 0700 directory creation; preserved unreadable staging directory because custody could not be established; set a umask allowing owner read and remove it",
        stage_path,
    )
}

fn create_private_staging_dir(parent: &File, path: &Path) -> Result<(CString, File, (u64, u64))> {
    #[cfg(target_os = "linux")]
    check_private_dir_umask(path)?;
    let staging = random_name(path, ".se-dir-stage-")?;
    // SAFETY: exclusive random private directory beneath the retained trusted
    // parent. The final name is published only after opening this staging object.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), staging.as_ptr(), 0o700) } < 0 {
        return Err(io_error(
            "create unpublished directory staging",
            path,
            io::Error::last_os_error(),
        ));
    }
    let stage_path = path.with_file_name(std::ffi::OsStr::from_bytes(staging.to_bytes()));
    let file = match leaf(parent, &staging, &stage_path, true) {
        Ok(file) => file,
        #[cfg(not(target_os = "linux"))]
        Err(err) => {
            return Err(handle_unreadable_staging_dir(
                parent,
                &staging,
                &stage_path,
                err,
            ));
        }
        #[cfg(target_os = "linux")]
        Err(err) => return Err(err),
    };
    let identity = id(&file, &stage_path, true, true)?;
    // Creation mode is masked by the caller's umask. Publish only after an
    // explicit handle-based 0700 update and a native metadata readback.
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o700))
        .map_err(|error| io_error("protect created staging directory", &stage_path, error))?;
    #[cfg(target_os = "macos")]
    super::super::clear_created_acl(&file, &stage_path, true)?;
    let stat = file
        .metadata()
        .map_err(|error| io_error("inspect created staging directory", path, error))?;
    if stat.mode() & 0o777 != 0o700 {
        return Err(unsafe_path(
            "created directory staging is not private",
            path,
        ));
    }
    file.sync_all()
        .map_err(|error| io_error("flush private directory staging", path, error))?;
    Ok((staging, file, identity))
}
pub(in crate::state_files) fn prepare_created_directory(
    path: &Path,
    created: &mut Vec<CreatedDirectory>,
) -> Result<()> {
    let (parent, target) = creation_parent(path)?;
    // Inspect the actual named entry first: a trusted system-ancestor symlink
    // is the owning walk's to resolve under the same ownership rule, and it
    // must not be mistaken for an owned child. A foreign link refuses here with
    // the walk's own verdict instead of the leaf's.
    match followable_link(&parent, &target, false, path) {
        Ok(true) => return Ok(()),
        Err(error) if !absent(&error) => return Err(error),
        Ok(false) | Err(_) => (),
    }
    // Each preparation component is only an anchor. Its caller separately
    // requires a readable final root; new staging objects still use leaf().
    match super::super::open_component(parent.as_raw_fd(), &target, false, path, false) {
        Ok(file) => return trusted_directory(&file, path, false),
        Err(error) if absent(&error) => (),
        Err(error) => return Err(error),
    }
    let (staging, file, identity) = create_private_staging_dir(&parent, path)?;
    if let Err(error) = move_no_replace(&parent, &staging, &target, path) {
        let stage_path = path.with_file_name(std::ffi::OsStr::from_bytes(staging.to_bytes()));
        let custody = CreatedDirectory {
            path: stage_path,
            parent,
            name: staging,
            file,
            identity,
        };
        match custody.cleanup() {
            Ok(DirectoryRemoval::Removed | DirectoryRemoval::AlreadyAbsent) => (),
            Ok(DirectoryRemoval::NotEmpty) => {
                created.push(custody);
                return Err(error);
            }
            Err(cleanup) => {
                created.push(custody);
                return Err(cleanup);
            }
        }
        if error
            .source
            .as_ref()
            .is_some_and(|cause| cause.kind() == io::ErrorKind::AlreadyExists)
        {
            return Ok(());
        }
        return Err(error);
    }
    let custody = CreatedDirectory {
        path: path.into(),
        parent,
        name: target,
        file,
        identity,
    };
    created.push(custody);
    let held = created
        .last()
        .ok_or_else(|| changed("created directory custody unavailable", path))?;
    let outside = leaf(&held.parent, &held.name, path, true)?;
    if id(&outside, path, true, true)? != held.identity {
        return Err(changed(
            "created directory publication identity differs",
            path,
        ));
    }
    held.parent
        .sync_all()
        .map_err(|error| io_error("flush created directory publication", path, error))
}

fn creation_parent(path: &Path) -> Result<(File, CString)> {
    components(path)?;
    let directory = path
        .parent()
        .ok_or_else(|| unsafe_path("directory parent missing", path))?;
    let leaf_name = path
        .file_name()
        .ok_or_else(|| unsafe_path("directory leaf missing", path))?;
    Ok((
        super::super::walk_effect_parent_for_creation(directory)?,
        name(leaf_name, path)?,
    ))
}

pub(in crate::state_files) fn validate_creation_target(path: &Path) -> Result<()> {
    let (parent, name) = creation_parent(path)?;
    let file = leaf(&parent, &name, path, true)?;
    id(&file, path, true, true)?;
    trusted_directory(&file, path, true)
}

/// Ensure a user-owned external directory hierarchy exists without forcing
/// `0700` on shared user directories (such as provider config homes).
/// Walks from `/` by directory fd and verifies ownership/trust on intermediate
/// and final directories.
pub(in crate::state_files) fn ensure_user_directory(path: &Path) -> Result<()> {
    let parts = components(path)?;
    let mut current = owned(
        // SAFETY: literal root pathname with O_RDONLY | O_DIRECTORY | O_CLOEXEC.
        unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        },
        "open filesystem root",
        Path::new("/"),
    )?;
    let mut traversed = PathBuf::from("/");
    for (index, part) in parts.iter().enumerate() {
        traversed.push(part);
        let leaf = name(part, &traversed)?;
        let final_component = index + 1 == parts.len();
        // Follow only an inspected trusted ancestor link; all else is O_NOFOLLOW.
        let followable = !final_component
            && match followable_link(&current, &leaf, false, &traversed) {
                Ok(symlink) => symlink,
                Err(error) if absent(&error) => false,
                Err(error) => return Err(error),
            };
        let mut flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        if !followable {
            flags |= libc::O_NOFOLLOW;
        }
        // SAFETY: held parent directory fd and literal NUL-terminated component.
        let raw = unsafe { libc::openat(current.as_raw_fd(), leaf.as_ptr(), flags) };
        let next = if raw < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(io_error("open user directory component", &traversed, err));
            }
            // SAFETY: held parent directory fd and literal NUL-terminated component.
            if unsafe { libc::mkdirat(current.as_raw_fd(), leaf.as_ptr(), 0o755) } < 0 {
                let mk_err = io::Error::last_os_error();
                if mk_err.kind() != io::ErrorKind::AlreadyExists {
                    return Err(io_error("create user directory", &traversed, mk_err));
                }
            }
            owned(
                // SAFETY: reopen newly created component without following symlinks.
                unsafe {
                    libc::openat(
                        current.as_raw_fd(),
                        leaf.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                },
                "open created user directory",
                &traversed,
            )?
        } else {
            // SAFETY: successful openat transferred unique ownership of `raw`.
            owned(raw, "open user directory component", &traversed)?
        };
        trusted_directory(&next, &traversed, final_component)?;
        current = next;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn try_create_tmpfile_and_publish(
    parent_dir: &File,
    leaf: &std::ffi::CStr,
    path: &Path,
    dir: &Path,
    bytes: &[u8],
) -> Result<bool> {
    use std::{io::Write, os::unix::fs::PermissionsExt};
    let dot = c".";
    // SAFETY: held parent directory fd and literal "." with O_TMPFILE creates
    // an unlinked anonymous regular file that no other writer can swap by name.
    let raw = unsafe {
        libc::openat(
            parent_dir.as_raw_fd(),
            dot.as_ptr(),
            libc::O_WRONLY | libc::O_TMPFILE | libc::O_CLOEXEC,
            0o600,
        )
    };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::EISDIR | libc::EINVAL | libc::ENOSYS | libc::EACCES)
        ) {
            return Ok(false);
        }
        return Err(io_error("create anonymous staged user file", path, err));
    }
    let mut file = owned(raw, "create anonymous staged user file", path)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| io_error("write new user file", path, e))?;
    // Best-effort fchmod before linkat so mode is 0600 before publication even
    // under a restrictive umask; older Linux kernels (< 6.6) may return
    // EINVAL/EOPNOTSUPP on unlinked O_TMPFILE fds, so enforce after linkat too.
    let pre_chmod_ok = match file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
        Ok(()) => true,
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOENT)
            ) =>
        {
            false
        }
        Err(err) => return Err(io_error("protect staged user file", path, err)),
    };
    let proc_fd = std::ffi::CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|_| unsafe_path("invalid proc fd path", path))?;
    // SAFETY: links the exact held open inode into (parent_dir, leaf) without
    // replacement (fails with EEXIST if leaf exists).
    let linked = unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            proc_fd.as_ptr(),
            parent_dir.as_raw_fd(),
            leaf.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    };
    if linked < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::EXDEV)) {
            return Ok(false);
        }
        return Err(io_error("publish new user file", path, err));
    }
    if !pre_chmod_ok {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| io_error("protect published user file", path, e))?;
    }
    drop(file);
    parent_dir
        .sync_all()
        .map_err(|e| io_error("sync user file parent", dir, e))?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn check_private_dir_umask(path: &Path) -> Result<()> {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return Ok(());
    };
    let umask = status
        .lines()
        .find_map(|line| line.strip_prefix("Umask:"))
        .and_then(|v| u32::from_str_radix(v.trim(), 8).ok());
    if umask.is_some_and(|mask| mask & 0o400 != 0) {
        return Err(unsafe_path(
            "process umask strips owner read permission and blocks private 0700 directory creation; set a umask allowing owner read",
            path,
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_staged_exclusive(
    parent_dir: &File,
    leaf: &CString,
    path: &Path,
    dir: &Path,
    bytes: &[u8],
) -> Result<()> {
    use std::{io::Write, os::unix::fs::PermissionsExt};
    let stage_name = random_name(path, ".se-stage-")?;
    let stage_path = dir.join(stage_name.to_string_lossy().as_ref());
    let mut created = Vec::new();
    let source = c"file";
    let source_path = stage_path.join("file");
    let mut created_file = false;
    let publish = (|| -> Result<()> {
        prepare_created_directory(&stage_path, &mut created)?;
        let [custody] = created.as_slice() else {
            return Err(changed(
                "exclusive private file staging directory was not created; preserved",
                &stage_path,
            ));
        };
        let stage_dir = &custody.file;
        // SAFETY: exclusive literal name inside our retained private 0700 stage_dir.
        let raw = unsafe {
            libc::openat(
                stage_dir.as_raw_fd(),
                source.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        let mut file = owned(raw, "create staged user file", &source_path)?;
        created_file = true;
        let _ = id(&file, &source_path, false, true)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| io_error("protect staged user file", &source_path, e))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| io_error("write staged user file", &source_path, e))?;
        let proc_fd = std::ffi::CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .map_err(|_| unsafe_path("invalid proc fd path", path))?;
        // SAFETY: links the exact held open inode into (parent_dir, leaf) without
        // replacement (fails with EEXIST if leaf exists).
        let linked = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                proc_fd.as_ptr(),
                parent_dir.as_raw_fd(),
                leaf.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if linked < 0 {
            return Err(io_error(
                "publish new user file",
                path,
                io::Error::last_os_error(),
            ));
        }
        drop(file);
        parent_dir
            .sync_all()
            .map_err(|e| io_error("sync user file parent after publish", dir, e))
    })();
    let cleanup = (|| -> Result<()> {
        if created_file && let Some(custody) = created.first() {
            // SAFETY: retained private 0700 stage_dir owned by this call; drops nlink back to 1.
            if unsafe { libc::unlinkat(custody.file.as_raw_fd(), source.as_ptr(), 0) } < 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(io_error("remove staged user file", &source_path, err));
                }
            }
            custody
                .file
                .sync_all()
                .map_err(|e| io_error("sync private file staging directory", &stage_path, e))?;
        }
        for custody in created {
            match custody.cleanup()? {
                DirectoryRemoval::Removed | DirectoryRemoval::AlreadyAbsent => (),
                DirectoryRemoval::NotEmpty => {
                    return Err(changed(
                        "private file staging directory is not empty; preserved",
                        &stage_path,
                    ));
                }
            }
        }
        Ok(())
    })();
    match (publish, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(cleanup_err)) => Err(cleanup_err),
        (Err(pub_err), Ok(())) => Err(pub_err),
        (Err(pub_err), Err(cleanup_err)) => {
            let kind = pub_err
                .source
                .as_ref()
                .map_or(io::ErrorKind::Other, io::Error::kind);
            Err(io_error(
                "create new user file (staging cleanup also failed)",
                path,
                io::Error::new(kind, format!("{pub_err}; staging cleanup: {cleanup_err}")),
            ))
        }
    }
}

/// Exclusively create a new regular file in a user-owned external directory
/// without requiring `0700` on the parent directory. Validates the destination
/// before creating, uses `O_TMPFILE` + `linkat` on Linux (falling back to
/// staging inside a private `0700` sibling directory and publishing by held fd
/// via `/proc/self/fd/<fd>`), and uses `private_stage::create_exclusive` on macOS.
pub(in crate::state_files) fn create_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| unsafe_path("cannot create file at filesystem root", path))?;
    ensure_user_directory(dir)?;
    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        private_stage::create_exclusive(path, |file| {
            file.write_all(bytes)
                .map_err(|e| io_error("write staged user file", path, e))
        })
    }
    #[cfg(target_os = "linux")]
    {
        let (parent_dir, leaf) = parent(path)?;
        if try_create_tmpfile_and_publish(&parent_dir, &leaf, path, dir, bytes)? {
            return Ok(());
        }
        create_staged_exclusive(&parent_dir, &leaf, path, dir, bytes)
    }
}
