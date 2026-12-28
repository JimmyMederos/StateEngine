//! Compare-and-remove custody for a crashed owner's Unix socket pathname.
use super::*;
use std::{ffi::CString, os::fd::AsRawFd};

#[derive(Eq, PartialEq)]
struct EntryIdentity {
    device: libc::dev_t,
    inode: libc::ino_t,
    changed: (libc::time_t, libc::c_long),
}

fn held_leaf(path: &Path) -> IpcNativeResult<(&Path, File, CString)> {
    let bad = |reason| refuse(IpcNativeErrorCode::UnsafeEndpoint, reason);
    let parent = path
        .parent()
        .ok_or_else(|| bad("IPC socket parent required"))?;
    let leaf = path
        .file_name()
        .ok_or_else(|| bad("IPC socket name required"))?;
    let name = CString::new(leaf.as_bytes()).map_err(|_| bad("IPC socket name contains NUL"))?;
    Ok((parent, private_directory(parent)?, name))
}

fn verify_parent(parent: &Path, directory: &File) -> IpcNativeResult<()> {
    if stamp(&private_directory(parent)?)? != stamp(directory)? {
        return Err(refuse(
            IpcNativeErrorCode::PeerChanged,
            "IPC parent changed",
        ));
    }
    Ok(())
}

fn retry_eintr(mut op: impl FnMut() -> libc::c_int) -> Result<(), io::Error> {
    loop {
        if op() == 0 {
            return Ok(());
        }
        let cause = io::Error::last_os_error();
        if cause.kind() != io::ErrorKind::Interrupted {
            return Err(cause);
        }
    }
}

/// One entry of the held directory, never following a final link.
fn entry_identity(
    directory: &File,
    name: &CString,
    expect_link: bool,
) -> IpcNativeResult<Option<EntryIdentity>> {
    // SAFETY: zeroed stat is writable native output storage.
    let mut m: libc::stat = unsafe { zeroed() };
    // SAFETY: held directory, nul-terminated leaf, initialized stat, AT_SYMLINK_NOFOLLOW.
    let res = retry_eintr(|| unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            &mut m,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    });
    match res {
        Ok(()) => {}
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(cause) => return Err(error("observe stale IPC socket", cause)),
    }
    let valid = if expect_link {
        m.st_mode & libc::S_IFMT == libc::S_IFLNK && m.st_uid == current_uid()
    } else {
        m.st_mode & libc::S_IFMT == libc::S_IFSOCK
            && m.st_mode & 0o7777 == 0o600
            && m.st_uid == current_uid()
            && m.st_nlink == 1
    };
    if !valid {
        let msg = if expect_link {
            "only a current-owner symbolic link is removed in place of an IPC socket"
        } else {
            "stale IPC socket must be a single-link current-owner socket with mode 0600"
        };
        return Err(refuse(IpcNativeErrorCode::UnsafeEndpoint, msg));
    }
    Ok(Some(EntryIdentity {
        device: m.st_dev,
        inode: m.st_ino,
        changed: (m.st_ctime, m.st_ctime_nsec),
    }))
}

/// Nonblocking, deadline-bound probe proving nothing listens at `path`.
/// Follows a final symbolic link only to probe a Unix socket listener; timeout
/// or a full backlog fails closed so the entry is preserved.
pub fn probe_socket_dead(path: &Path, bound: &IpcIoBound) -> IpcNativeResult<()> {
    check(bound)?;
    let address = socket_address(path)?;
    let stream = client_socket()?;
    match connect_within(&stream, &address, bound) {
        Ok(()) => Err(refuse(
            IpcNativeErrorCode::AlreadyExists,
            "IPC socket has a live listener",
        )),
        Err(e)
            if matches!(e.operation, "connect native IPC" | "complete IPC connect")
                && (matches!(
                    e.source.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) || matches!(
                    e.source.raw_os_error(),
                    Some(libc::ENOTSOCK | libc::ENOTDIR | libc::EISDIR)
                )) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn check(bound: &IpcIoBound) -> IpcNativeResult<()> {
    bound
        .remaining()
        .map(|_| ())
        .map_err(|e| error("stale IPC socket cleanup deadline", e))
}

/// Unlink a dead symbolic link left where a local socket belongs, relative to
/// its held 0700 current-owner parent. The nonblocking liveness probe connects
/// through the path (preserving live or saturated listeners); unlink itself
/// operates on the held directory FD and never removes or modifies the target.
pub fn remove_socket_link(
    path: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    bound: &IpcIoBound,
) -> IpcNativeResult<bool> {
    remove_socket_link_in(path, expected_dev_ino, None, bound)
}

/// Retirement also proves the held parent is the directory the caller
/// observed before releasing the server record or endpoint journal.
pub fn remove_socket_link_in(
    path: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    expected_parent: Option<(u64, u64)>,
    bound: &IpcIoBound,
) -> IpcNativeResult<bool> {
    check(bound)?;
    let (parent, directory, name) = held_leaf(path)?;
    if let Some(expected) = expected_parent
        && stamp(&directory)? != expected
    {
        return Err(refuse(
            IpcNativeErrorCode::PeerChanged,
            "IPC socket link parent changed",
        ));
    }
    let Some(observed) = entry_identity(&directory, &name, true)? else {
        return Ok(false);
    };
    #[cfg(target_os = "macos")]
    let observed_dev = observed.device as u64;
    #[cfg(not(target_os = "macos"))]
    let observed_dev = observed.device;
    if let Some((dev, ino)) = expected_dev_ino
        && (observed_dev != dev || observed.inode != ino)
    {
        return Err(refuse(
            IpcNativeErrorCode::PeerChanged,
            "IPC socket link changed",
        ));
    }
    verify_parent(parent, &directory)?;
    probe_socket_dead(path, bound)?;
    verify_parent(parent, &directory)?;
    if entry_identity(&directory, &name, true)?.as_ref() != Some(&observed) {
        return Err(refuse(
            IpcNativeErrorCode::PeerChanged,
            "IPC socket link changed",
        ));
    }
    check(bound)?;
    // SAFETY: private directory and exact link identity rechecked above;
    // unlinkat without AT_REMOVEDIR removes only the leaf entry, never its target.
    match retry_eintr(|| unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) }) {
        Ok(()) => Ok(true),
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(cause) => Err(error("remove IPC socket link", cause)),
    }
}

/// Never inferred from an IPC request. The caller must retain the exclusive
/// runtime lease from before observation through removal, preventing another
/// cooperating host from publishing. The old endpoint is never adopted.
pub struct NativeUnixSocketCleanup {
    path: PathBuf,
    directory: File,
    name: CString,
    socket: EntryIdentity,
}

impl NativeUnixSocketCleanup {
    /// Absence is distinct from unreadable or unsafe. A bounded connection
    /// probe sends no bytes: only ECONNREFUSED proves the socket is not listening.
    pub fn observe(path: &Path, bound: &IpcIoBound) -> IpcNativeResult<Option<Self>> {
        check(bound)?;
        let (parent, directory, name) = held_leaf(path)?;
        let socket = entry_identity(&directory, &name, false)?;
        verify_parent(parent, &directory)?;
        check(bound)?;
        let Some(socket) = socket else {
            return Ok(None);
        };
        let observed = Self {
            path: path.to_owned(),
            directory,
            name,
            socket,
        };
        observed.not_listening(bound)?;
        observed.verify(bound)?;
        Ok(Some(observed))
    }

    fn verify(&self, bound: &IpcIoBound) -> IpcNativeResult<()> {
        check(bound)?;
        let parent = self.path.parent().ok_or_else(|| {
            refuse(
                IpcNativeErrorCode::UnsafeEndpoint,
                "IPC socket parent required",
            )
        })?;
        verify_parent(parent, &self.directory)?;
        if entry_identity(&self.directory, &self.name, false)?.as_ref() != Some(&self.socket) {
            return Err(refuse(
                IpcNativeErrorCode::PeerChanged,
                "stale IPC socket changed",
            ));
        }
        check(bound)
    }

    /// Rechecks protection, parent/socket identity and liveness before removing
    /// just the observed entry relative to the held parent.
    pub fn compare_remove(self, bound: &IpcIoBound) -> IpcNativeResult<()> {
        self.verify(bound)?;
        self.not_listening(bound)?;
        self.verify(bound)?;
        // SAFETY: private directory held, one-component name and socket identity rechecked.
        retry_eintr(|| unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0) })
            .map_err(|cause| error("remove observed stale IPC socket", cause))
    }

    fn not_listening(&self, bound: &IpcIoBound) -> IpcNativeResult<()> {
        check(bound)?;
        let result = NativeUnixStream::connect(&self.path, bound.clone());
        check(bound)?;
        match result {
            Ok(_) => Err(refuse(
                IpcNativeErrorCode::AlreadyExists,
                "IPC socket has a live listener",
            )),
            Err(error)
                if matches!(
                    error.operation,
                    "connect native IPC" | "complete IPC connect"
                ) && error.source.raw_os_error() == Some(libc::ECONNREFUSED) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}
