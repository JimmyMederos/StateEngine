#[cfg(target_os = "linux")]
use super::linux as process;
#[cfg(target_os = "macos")]
use super::macos as process;
use super::*;
mod cleanup;
pub use cleanup::{
    NativeUnixSocketCleanup, probe_socket_dead, remove_socket_link, remove_socket_link_in,
};
mod paths;
pub use paths::UnixSocketPaths;
#[cfg(target_os = "macos")]
mod macos_io {
    use super::IpcIoBound;
    use std::{
        io::{self, Read, Write},
        os::{fd::AsRawFd, unix::net::UnixStream},
    };

    pub(super) fn configure(stream: &UnixStream) -> io::Result<()> {
        let enabled: libc::c_int = 1;
        // SAFETY: fresh owned socket and correctly sized native integer input.
        if unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn ready_io(
        stream: &UnixStream,
        bound: &IpcIoBound,
        events: libc::c_short,
        mut operation: impl FnMut(&UnixStream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            let remaining = bound.remaining()?;
            let mut wait = libc::pollfd {
                fd: stream.as_raw_fd(),
                events,
                revents: 0,
            };
            // SAFETY: one retained socket descriptor and initialized stack output.
            let ready =
                unsafe { libc::poll(&mut wait, 1, remaining.as_millis().clamp(1, 10) as i32) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if ready == 0 {
                continue;
            }
            bound.remaining()?;
            // A hangup may still carry buffered bytes. Let the nonblocking native
            // read distinguish those bytes from EOF; never turn readiness into EOF.
            match operation(stream) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
    }

    pub(super) fn read(
        stream: &UnixStream,
        bound: &IpcIoBound,
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        ready_io(stream, bound, libc::POLLIN, |mut stream| {
            stream.read(buffer)
        })
    }

    pub(super) fn write(
        stream: &UnixStream,
        bound: &IpcIoBound,
        buffer: &[u8],
    ) -> io::Result<usize> {
        ready_io(stream, bound, libc::POLLOUT, |mut stream| {
            stream.write(buffer)
        })
    }
}
#[cfg(target_os = "linux")]
use std::time::Duration;
use std::{
    fs::{self, File},
    io::{Read, Write},
    mem::{size_of, zeroed},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::PathBuf,
};

fn private_directory(path: &Path) -> IpcNativeResult<File> {
    let pin = se_state_files::state_files::pin_owned_directory(path)
        .map_err(|e| error("pin protected IPC directory", io::Error::other(e)))?;
    let meta = pin
        .metadata()
        .map_err(|e| error("read IPC directory mode", e))?;
    if meta.mode() & 0o777 != 0o700 {
        return Err(refuse(
            IpcNativeErrorCode::UnsafeEndpoint,
            "IPC directory must be mode 0700",
        ));
    }
    Ok(pin)
}

fn stamp(file: &File) -> IpcNativeResult<(u64, u64)> {
    let m = file
        .metadata()
        .map_err(|e| error("read IPC directory identity", e))?;
    Ok((m.dev(), m.ino()))
}
fn socket_stamp(path: &Path) -> IpcNativeResult<(u64, u64)> {
    let m = fs::symlink_metadata(path).map_err(|e| error("read IPC socket identity", e))?;
    if !m.file_type().is_socket() || m.mode() & 0o777 != 0o600 || m.uid() != current_uid() {
        return Err(refuse(
            IpcNativeErrorCode::UnsafeEndpoint,
            "IPC socket must be current-owner mode 0600",
        ));
    }
    Ok((m.dev(), m.ino()))
}
pub struct NativeUnixEndpoint {
    listener: UnixListener,
    path: PathBuf,
    directory: File,
    socket: (u64, u64),
}
impl NativeUnixEndpoint {
    /// The existing parent must be protected. A collision is never unlinked or
    /// treated as a stale listener; the runtime lease owner resolves it.
    pub fn bind(path: &Path) -> IpcNativeResult<Self> {
        let parent = path.parent().ok_or_else(|| {
            refuse(
                IpcNativeErrorCode::UnsafeEndpoint,
                "IPC socket parent required",
            )
        })?;
        let directory = private_directory(parent)?;
        let listener =
            UnixListener::bind(path).map_err(|e| error("bind owner-only IPC socket", e))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| error("protect IPC socket", e))?;
        let socket = socket_stamp(path)?;
        if stamp(&private_directory(parent)?)? != stamp(&directory)? {
            return Err(refuse(
                IpcNativeErrorCode::PeerChanged,
                "IPC directory changed during bind",
            ));
        }
        listener
            .set_nonblocking(true)
            .map_err(|e| error("make IPC listener nonblocking", e))?;
        Ok(Self {
            listener,
            path: path.to_owned(),
            directory,
            socket,
        })
    }
    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }
    /// Clone only a descriptor for registration in the supplied host reactor;
    /// this endpoint retains the directory/socket custody until close.
    pub fn reactor_listener(&self) -> IpcNativeResult<UnixListener> {
        self.listener
            .try_clone()
            .map_err(|e| error("duplicate IPC listener for reactor", e))
    }
    /// Caller first joins every reactor clone/connection. A replaced socket or
    /// directory refuses removal, preserving the replacement and its cause.
    pub fn close(self) -> IpcNativeResult<()> {
        let parent = self.path.parent().ok_or_else(|| {
            refuse(
                IpcNativeErrorCode::UnsafeEndpoint,
                "IPC socket parent required",
            )
        })?;
        if stamp(&private_directory(parent)?)? != stamp(&self.directory)?
            || socket_stamp(&self.path)? != self.socket
        {
            return Err(refuse(
                IpcNativeErrorCode::PeerChanged,
                "IPC socket or parent changed before removal",
            ));
        }
        fs::remove_file(&self.path).map_err(|e| error("remove exact owned IPC socket", e))
    }
}
pub struct NativeUnixStream {
    stream: UnixStream,
    bound: IpcIoBound,
}
impl NativeUnixStream {
    pub fn connect(path: &Path, bound: IpcIoBound) -> IpcNativeResult<Self> {
        let parent = path.parent().ok_or_else(|| {
            refuse(
                IpcNativeErrorCode::UnsafeEndpoint,
                "IPC socket parent required",
            )
        })?;
        let directory = private_directory(parent)?;
        let before = socket_stamp(path)?;
        let address = socket_address(path)?;
        let stream = client_socket()?;
        bound
            .remaining()
            .map_err(|e| error("connect IPC deadline", e))?;
        connect_within(&stream, &address, &bound)?;
        if stamp(&private_directory(parent)?)? != stamp(&directory)?
            || socket_stamp(path)? != before
        {
            return Err(refuse(
                IpcNativeErrorCode::PeerChanged,
                "IPC endpoint changed during connection",
            ));
        }
        let (uid, _) = process::credentials(stream.as_fd())?;
        if uid != current_uid() {
            return Err(refuse(
                IpcNativeErrorCode::UnsafeEndpoint,
                "IPC server is a different native user",
            ));
        }
        #[cfg(target_os = "linux")]
        stream
            .set_nonblocking(false)
            .map_err(|e| error("configure IPC stream", e))?;
        Ok(Self { stream, bound })
    }
    /// Consume a dedicated witness after its final reply. The host closes
    /// the channel on retirement. No further protocol traffic is permitted.
    pub fn wait_for_close(mut self, timeout: std::time::Duration) -> io::Result<usize> {
        self.bound.deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(io::ErrorKind::InvalidInput)?;
        // macOS leaves the socket nonblocking and can reject SO_RCVTIMEO
        // after peer close. Wait in the kernel and let read distinguish
        // buffered data from EOF, including on hangup.
        #[cfg(target_os = "linux")]
        self.stream.set_nonblocking(true)?;
        let events = libc::POLLIN | libc::POLLHUP | libc::POLLERR;
        loop {
            if !poll_socket(&self.stream, events, self.bound.remaining()?)? {
                continue;
            }
            self.bound.remaining()?;
            match self.stream.read(&mut [0]) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }

    pub fn set_bound(&mut self, bound: IpcIoBound) {
        self.bound = bound;
    }
    pub fn channel(&self) -> BorrowedIpc<'_> {
        self.stream.as_fd()
    }
}
/// The exact bounded pathname address; abstract or oversized names are refused.
fn socket_address(path: &Path) -> IpcNativeResult<libc::sockaddr_un> {
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: zeroed sockaddr_un is valid storage; AF_UNIX and the exact
    // bounded pathname are initialized before connect sees the pointer.
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    if bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err(refuse(
            IpcNativeErrorCode::UnsafeEndpoint,
            "bounded pathname socket required",
        ));
    }
    address.sun_family = libc::AF_UNIX as _;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as _;
    }
    #[cfg(target_os = "macos")]
    {
        address.sun_len = size_of::<libc::sockaddr_un>() as u8;
    }
    Ok(address)
}

/// A fresh nonblocking client socket that is close-on-exec before any caller sees it.
fn client_socket() -> IpcNativeResult<UnixStream> {
    #[cfg(target_os = "linux")]
    let flags = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::SOCK_STREAM;
    // SAFETY: AF_UNIX and these flags request one fresh socket; no borrowed pointer is passed.
    let raw = unsafe { libc::socket(libc::AF_UNIX, flags, 0) };
    if raw < 0 {
        return Err(last("create IPC client socket"));
    }
    // SAFETY: successful socket allocation transfers unique FD ownership.
    let stream = unsafe { UnixStream::from_raw_fd(raw) };
    // CLOEXEC is set before publication to a caller and never inherited.
    // SAFETY: this newly owned live socket FD is configured with the documented close-on-exec flag.
    if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(last("protect IPC client descriptor"));
    }
    #[cfg(target_os = "macos")]
    macos_io::configure(&stream).map_err(|e| error("configure native IPC socket", e))?;
    stream
        .set_nonblocking(true)
        .map_err(|e| error("set IPC connect nonblocking", e))?;
    Ok(stream)
}

/// Connect within `bound`. `EINPROGRESS` (and `EINTR`) leave a connect in
/// flight to await. Linux `AF_UNIX` instead reports a full listen backlog as
/// `EAGAIN` with nothing started: the socket stays unconnected and would poll
/// writable at once, so the connect is retried until the deadline instead.
fn connect_within(
    stream: &UnixStream,
    address: &libc::sockaddr_un,
    bound: &IpcIoBound,
) -> IpcNativeResult<()> {
    loop {
        // SAFETY: the exact initialized sockaddr_un and live socket outlive this synchronous call.
        let rc = unsafe {
            libc::connect(
                stream.as_raw_fd(),
                (address as *const libc::sockaddr_un).cast(),
                size_of::<libc::sockaddr_un>() as _,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let cause = io::Error::last_os_error();
        match cause.raw_os_error() {
            Some(libc::EINPROGRESS | libc::EINTR) => return await_connect(stream, bound),
            Some(libc::EAGAIN) => {
                let remaining = bound
                    .remaining()
                    .map_err(|e| error("connect IPC deadline: listen backlog stayed full", e))?;
                std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
            }
            _ => return Err(error("connect native IPC", cause)),
        }
    }
}

/// Timeout and interruption both return control to the absolute deadline.
fn poll_socket(
    stream: &UnixStream,
    events: libc::c_short,
    timeout: std::time::Duration,
) -> io::Result<bool> {
    let mut wait = libc::pollfd {
        fd: stream.as_raw_fd(),
        events,
        revents: 0,
    };
    let millis = timeout.as_millis().clamp(1, i32::MAX as u128);
    // SAFETY: one live descriptor and stack pollfd for this call.
    let ready = unsafe { libc::poll(&mut wait, 1, millis as i32) };
    if ready < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(ready > 0)
}

/// Wait within `bound` for an in-progress connect, then report its native result.
fn await_connect(stream: &UnixStream, bound: &IpcIoBound) -> IpcNativeResult<()> {
    loop {
        let remaining = bound
            .remaining()
            .map_err(|e| error("connect IPC deadline", e))?;
        let slice = remaining.min(std::time::Duration::from_millis(10));
        if poll_socket(stream, libc::POLLOUT, slice).map_err(|e| error("poll IPC connect", e))? {
            if let Some(e) = stream
                .take_error()
                .map_err(|e| error("read IPC connect result", e))?
            {
                return Err(error("complete IPC connect", e));
            }
            return Ok(());
        }
    }
}
impl Read for NativeUnixStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        #[cfg(target_os = "macos")]
        {
            macos_io::read(&self.stream, &self.bound, buffer)
        }
        #[cfg(target_os = "linux")]
        loop {
            let remaining = self.bound.remaining()?;
            self.stream
                .set_read_timeout(Some(remaining.min(Duration::from_millis(10))))?;
            match self.stream.read(buffer) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }
}
impl Write for NativeUnixStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        #[cfg(target_os = "macos")]
        {
            macos_io::write(&self.stream, &self.bound, buffer)
        }
        #[cfg(target_os = "linux")]
        loop {
            let remaining = self.bound.remaining()?;
            self.stream
                .set_write_timeout(Some(remaining.min(Duration::from_millis(10))))?;
            match self.stream.write(buffer) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        self.bound.remaining()?;
        self.stream.flush()
    }
}
pub(super) fn peer(channel: BorrowedIpc<'_>, bound: &IpcIoBound) -> IpcNativeResult<NativeIpcPeer> {
    let (uid, pid) = process::credentials(channel)?;
    if uid != current_uid() {
        return Err(refuse(
            IpcNativeErrorCode::UnsafeEndpoint,
            "IPC peer is a different native user",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        process::observe_connected(channel, pid, uid, bound)
    }
    #[cfg(target_os = "macos")]
    process::observe(pid, uid, bound)
}
pub(super) fn self_peer(bound: &IpcIoBound) -> IpcNativeResult<NativeIpcPeer> {
    process::observe(std::process::id(), current_uid(), bound)
}

pub(super) fn stop_server(
    channel: BorrowedIpc<'_>,
    expected: &ProcessInstance,
) -> IpcNativeResult<()> {
    let (uid, pid) = process::credentials(channel)?;
    if uid != current_uid() || pid != expected.fields().pid.get() {
        return Err(refuse(
            IpcNativeErrorCode::PeerChanged,
            "stop target PID or OS user differs; rediscover the current endpoint and retry the original stop key",
        ));
    }
    process::verify_stop_start(pid, uid, &expected.fields().started)
}
