//! Safe Unix PTY, peer-UID, poll, termios, signal, and framed codec primitives
//! for the contained desktop terminal PTY bridge. All `unsafe` FFI stays
//! isolated here so `se-proc` and `se-host` remain `#![forbid(unsafe_code)]`.
#![cfg(unix)]

use std::{
    ffi::{CStr, CString, OsStr},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    time::Instant,
};

mod signal_pipe;
pub use signal_pipe::SignalPipe;

pub const PTY_BRIDGE_TAG_DATA: u8 = 0x01;
pub const PTY_BRIDGE_TAG_RESIZE: u8 = 0x02;
pub const PTY_BRIDGE_TAG_EOF: u8 = 0x03;
pub const PTY_BRIDGE_HANDSHAKE_LEN: usize = 36;
pub const PTY_BRIDGE_MAX_CHUNK: usize = 16 * 1024;

pub struct PtyPair {
    pub master: File,
    pub slave: File,
    pub slave_path: PathBuf,
}

/// Allocate one private close-on-exec PTY `(master, slave)` pair without
/// acquiring a controlling terminal in the host process.
pub fn open_pty_pair() -> io::Result<PtyPair> {
    // Linux accepts O_CLOEXEC atomically. macOS posix_openpt refuses any flag
    // beyond O_RDWR | O_NOCTTY with EINVAL, so there the master is opened
    // without it and marked close-on-exec immediately below, before use.
    #[cfg(target_os = "linux")]
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::O_RDWR | libc::O_NOCTTY;
    // SAFETY: posix_openpt allocates a fresh private master FD.
    let master_fd = unsafe { libc::posix_openpt(flags) };
    if master_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: newly allocated owned descriptor; dropping `master` closes it
    // on every error path below.
    let master = unsafe { File::from_raw_fd(master_fd) };
    // SAFETY: F_SETFD on the live master owned above (a no-op where
    // posix_openpt already applied O_CLOEXEC).
    if unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: master is a valid live PTY master FD.
    if unsafe { libc::grantpt(master.as_raw_fd()) < 0 || libc::unlockpt(master.as_raw_fd()) < 0 } {
        return Err(io::Error::last_os_error());
    }
    let slave_cstr = pty_slave_name(master.as_raw_fd())?;
    let slave_path = PathBuf::from(OsStr::from_bytes(slave_cstr.as_bytes()));
    // SAFETY: NUL-terminated slave path opened without acquiring ctty in host.
    let slave_fd = unsafe {
        libc::open(
            slave_cstr.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: newly allocated owned descriptor.
    let slave = unsafe { File::from_raw_fd(slave_fd) };
    Ok(PtyPair {
        master,
        slave,
        slave_path,
    })
}

fn pty_slave_name(master_fd: RawFd) -> io::Result<CString> {
    #[cfg(target_os = "linux")]
    {
        let mut buf = [0 as libc::c_char; 256];
        // SAFETY: bounded buffer with exact length passed to ptsname_r.
        let rc = unsafe { libc::ptsname_r(master_fd, buf.as_mut_ptr(), buf.len()) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        // SAFETY: ptsname_r NUL-terminates buf on success.
        Ok(unsafe { CStr::from_ptr(buf.as_ptr()) }.to_owned())
    }
    #[cfg(not(target_os = "linux"))]
    {
        static PTSNAME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = PTSNAME_LOCK
            .lock()
            .map_err(|_| io::Error::other("ptsname lock poisoned"))?;
        // SAFETY: serialized via PTSNAME_LOCK; ptr copied immediately before release.
        let ptr = unsafe { libc::ptsname(master_fd) };
        if ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: non-null NUL-terminated string returned by ptsname.
        Ok(unsafe { CStr::from_ptr(ptr) }.to_owned())
    }
}

/// Verify that the connected Unix socket peer has the same effective UID as us.
pub fn peer_uid_matches(stream: &UnixStream) -> bool {
    // SAFETY: geteuid is infallible.
    let expected = unsafe { libc::geteuid() };
    #[cfg(target_os = "linux")]
    {
        // SAFETY: libc::ucred is POD and filled by getsockopt(SO_PEERCRED) below.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: live Unix socket FD and exact ucred output buffer.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        rc == 0 && cred.uid == expected
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: live Unix socket FD and valid uid/gid outputs.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
        rc == 0 && uid == expected
    }
}

pub fn current_euid() -> u32 {
    // SAFETY: geteuid is infallible.
    unsafe { libc::geteuid() }
}

pub fn open_nofollow_readonly(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: live FD, read then set O_NONBLOCK.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: live FD and preserved flags with O_NONBLOCK added.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn set_winsize(master_fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: live PTY master FD and initialized winsize struct.
    if unsafe { libc::ioctl(master_fd, libc::TIOCSWINSZ, &ws) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn read_winsize(fd: RawFd) -> io::Result<(u16, u16)> {
    // SAFETY: winsize is POD; ioctl initializes it.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: live FD and initialized winsize output.
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((ws.ws_col, ws.ws_row))
}

/// Require a real TTY on `fd` with nonzero dimensions before claiming readiness.
pub fn require_tty_winsize(fd: RawFd) -> io::Result<(u16, u16)> {
    // SAFETY: isatty is safe on any FD.
    if unsafe { libc::isatty(fd) } != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PTY attach requires a real controlling TTY on stdin",
        ));
    }
    let (cols, rows) = read_winsize(fd)?;
    if cols == 0 || rows == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "controlling TTY reported zero window dimensions",
        ));
    }
    Ok((cols, rows))
}

pub fn poll_fd(fd: RawFd, events: i16, timeout_ms: i32) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    // SAFETY: valid single pollfd and bounded timeout.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(rc > 0)
}

pub fn poll_readable(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    poll_fd(fd, libc::POLLIN, timeout_ms)
}

pub fn poll_writable(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    poll_fd(fd, libc::POLLOUT, timeout_ms)
}

/// Poll two descriptors with independent read/write interest.
/// Returns `(fd0_in, fd0_out, fd1_in, fd1_out)` where `*_in` includes HUP/ERR.
pub fn poll_two_events(
    fd0: RawFd,
    fd0_want_in: bool,
    fd0_want_out: bool,
    fd1: RawFd,
    fd1_want_in: bool,
    fd1_want_out: bool,
    timeout_ms: i32,
) -> io::Result<(bool, bool, bool, bool)> {
    let ev = |r, w| (if r { libc::POLLIN } else { 0 }) | (if w { libc::POLLOUT } else { 0 });
    let mut fds = [
        libc::pollfd {
            fd: fd0,
            events: ev(fd0_want_in, fd0_want_out),
            revents: 0,
        },
        libc::pollfd {
            fd: fd1,
            events: ev(fd1_want_in, fd1_want_out),
            revents: 0,
        },
    ];
    // SAFETY: fds holds two initialized pollfd entries for the call.
    let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return if err.kind() == io::ErrorKind::Interrupted {
            Ok((false, false, false, false))
        } else {
            Err(err)
        };
    }
    if fds.iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    let in_mask = libc::POLLIN | libc::POLLHUP | libc::POLLERR;
    let out_mask = libc::POLLOUT | libc::POLLHUP | libc::POLLERR;
    Ok((
        (fds[0].revents & in_mask) != 0,
        (fds[0].revents & out_mask) != 0,
        (fds[1].revents & in_mask) != 0,
        (fds[1].revents & out_mask) != 0,
    ))
}

/// Read exact bytes from a nonblocking `UnixStream` before `deadline`.
/// Enforces `deadline` strictly before reading and before returning success so
/// already-queued bytes are never accepted after the deadline has elapsed.
pub fn read_exact_until(
    stream: &mut UnixStream,
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "handshake deadline elapsed");
    let fd = stream.as_raw_fd();
    let mut pos = 0;
    while pos < buf.len() {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        match stream.read(&mut buf[pos..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed during handshake",
                ));
            }
            Ok(n) => {
                pos += n;
                if Instant::now() > deadline {
                    return Err(timed_out());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(timed_out());
                }
                let ms = rem.as_millis().clamp(1, 50) as i32;
                let _ = poll_readable(fd, ms)?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// RAII raw-mode guard for a real controlling TTY; always restores saved termios on drop.
pub struct RawTerminal {
    fd: RawFd,
    saved: libc::termios,
}

impl RawTerminal {
    pub fn enter(fd: RawFd) -> io::Result<Self> {
        // SAFETY: isatty is safe on any FD.
        if unsafe { libc::isatty(fd) } != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot enter raw mode on non-TTY stdin",
            ));
        }
        // SAFETY: termios is POD; tcgetattr initializes it.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: live tty FD and valid output buffer.
        if unsafe { libc::tcgetattr(fd, &mut saved) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = saved;
        // SAFETY: cfmakeraw mutates our local termios copy.
        unsafe {
            libc::cfmakeraw(&mut raw);
        }
        // SAFETY: live tty FD and initialized raw termios.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, saved })
    }
}

impl Drop for RawTerminal {
    fn drop(&mut self) {
        // SAFETY: restore saved original termios cleanly on normal exit or signal teardown.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
        }
    }
}

struct NonblockGuard {
    fd: RawFd,
    saved_flags: i32,
}

impl NonblockGuard {
    fn enable(fd: RawFd) -> io::Result<Self> {
        // SAFETY: live FD, read current status flags.
        let saved_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if saved_flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if (saved_flags & libc::O_NONBLOCK) == 0 {
            // SAFETY: live FD, add O_NONBLOCK.
            if unsafe { libc::fcntl(fd, libc::F_SETFL, saved_flags | libc::O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self { fd, saved_flags })
    }
}

impl Drop for NonblockGuard {
    fn drop(&mut self) {
        if (self.saved_flags & libc::O_NONBLOCK) == 0 {
            // SAFETY: restore original blocking flags on exit.
            unsafe {
                let _ = libc::fcntl(self.fd, libc::F_SETFL, self.saved_flags);
            }
        }
    }
}

pub fn push_frame(out: &mut Vec<u8>, tag: u8, payload: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Decode all complete framed messages from `sock_in`, invoking `on_frame(tag, payload)`
/// for each non-EOF frame. Returns `Ok(true)` if `PTY_BRIDGE_TAG_EOF` was received.
pub fn decode_frames(
    sock_in: &mut Vec<u8>,
    mut on_frame: impl FnMut(u8, &[u8]),
) -> io::Result<bool> {
    let mut consumed = 0;
    let mut saw_eof = false;
    while sock_in.len().saturating_sub(consumed) >= 5 {
        let tag = sock_in[consumed];
        let len = u32::from_be_bytes([
            sock_in[consumed + 1],
            sock_in[consumed + 2],
            sock_in[consumed + 3],
            sock_in[consumed + 4],
        ]) as usize;
        if len > PTY_BRIDGE_MAX_CHUNK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized PTY bridge frame",
            ));
        }
        let total = 5 + len;
        if sock_in.len().saturating_sub(consumed) < total {
            break;
        }
        let payload = &sock_in[consumed + 5..consumed + total];
        if tag == PTY_BRIDGE_TAG_EOF {
            saw_eof = true;
            consumed += total;
            break;
        }
        on_frame(tag, payload);
        consumed += total;
    }
    if consumed > 0 {
        sock_in.drain(..consumed);
    }
    Ok(saw_eof)
}

/// Pump framed stdin/stdout/resize over `stream` until EOF or SIGTERM/SIGHUP/SIGINT.
/// Uses fully nonblocking poll-integrated I/O so termination signals always
/// interrupt promptly even under stdout or socket backpressure.
pub fn run_tty_attach_loop(stream: &mut UnixStream, signals: &SignalPipe) -> io::Result<()> {
    run_tty_attach_loop_fds(libc::STDIN_FILENO, libc::STDOUT_FILENO, stream, signals)
}

fn flush_nonblocking_fd(fd: RawFd, buf: &mut Vec<u8>) -> bool {
    // SAFETY: nonblocking write from initialized `buf` slice.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n > 0 {
        buf.drain(..n as usize);
        true
    } else if n < 0 {
        matches!(
            io::Error::last_os_error().kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        )
    } else {
        false
    }
}

fn flush_nonblocking_sock(stream: &mut UnixStream, buf: &mut Vec<u8>) -> bool {
    match stream.write(buf) {
        Ok(0) => false,
        Ok(n) => {
            buf.drain(..n);
            true
        }
        Err(e) => matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ),
    }
}

fn queue_and_flush_eof(stream: &mut UnixStream, sock_out: &mut Vec<u8>) {
    push_frame(sock_out, PTY_BRIDGE_TAG_EOF, &[]);
    let _ = flush_nonblocking_sock(stream, sock_out);
}

fn build_attach_pollfds(
    stdin_fd: RawFd,
    sock_fd: RawFd,
    stdout_fd: RawFd,
    sig_fd: RawFd,
    remote_eof: bool,
    sock_out_len: usize,
    tty_out_len: usize,
) -> [libc::pollfd; 4] {
    const HIGH_WATER: usize = 64 * 1024;
    let p = |fd, events| libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    let mut sock_ev = if !remote_eof && tty_out_len < HIGH_WATER {
        libc::POLLIN
    } else {
        0
    };
    if sock_out_len > 0 {
        sock_ev |= libc::POLLOUT;
    }
    [
        // Disable the descriptor entirely under backpressure: poll reports HUP
        // even with zero interest. Resume reading once queued input drains.
        p(
            if sock_out_len < HIGH_WATER {
                stdin_fd
            } else {
                -1
            },
            libc::POLLIN,
        ),
        p(if sock_ev != 0 { sock_fd } else { -1 }, sock_ev),
        p(stdout_fd, if tty_out_len > 0 { libc::POLLOUT } else { 0 }),
        p(sig_fd, libc::POLLIN),
    ]
}

/// Read available host socket bytes into `tty_out`. Returns `Ok(true)` on EOF,
/// `Ok(false)` to keep reading, or `Err(())` on fatal I/O or framing error.
fn read_attach_socket(
    stream: &mut UnixStream,
    in_buf: &mut [u8],
    sock_in: &mut Vec<u8>,
    tty_out: &mut Vec<u8>,
) -> std::result::Result<bool, ()> {
    match stream.read(in_buf) {
        Ok(0) => Ok(true),
        Ok(n) => {
            sock_in.extend_from_slice(&in_buf[..n]);
            decode_frames(sock_in, |tag, payload| {
                if tag == PTY_BRIDGE_TAG_DATA {
                    tty_out.extend_from_slice(payload);
                }
            })
            .map_err(|_| ())
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(false)
        }
        Err(_) => Err(()),
    }
}

fn run_tty_attach_loop_fds(
    stdin_fd: RawFd,
    stdout_fd: RawFd,
    stream: &mut UnixStream,
    signals: &SignalPipe,
) -> io::Result<()> {
    let _in_nb = NonblockGuard::enable(stdin_fd)?;
    let _out_nb = NonblockGuard::enable(stdout_fd)?;
    stream.set_nonblocking(true)?;

    let sock_fd = stream.as_raw_fd();
    let mut in_buf = vec![0u8; PTY_BRIDGE_MAX_CHUNK];
    let mut sock_in = Vec::with_capacity(4096);
    let mut sock_out = Vec::with_capacity(4096);
    let mut tty_out = Vec::with_capacity(4096);
    let mut remote_eof = false;
    let mut stdin_eof = false;
    let mut sock_write_closed = false;
    // poll reports these even for unrequested events; leaving one unhandled
    // makes every later poll return at once, a 100% CPU spin.
    const GONE: i16 = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;

    while !(remote_eof && tty_out.is_empty()) {
        let mut fds = build_attach_pollfds(
            if sock_write_closed || stdin_eof {
                -1
            } else {
                stdin_fd
            },
            sock_fd,
            stdout_fd,
            signals.read_fd(),
            remote_eof,
            sock_out.len(),
            tty_out.len(),
        );
        // SAFETY: four live FDs; -1 blocks until any I/O readiness or signal pipe wakeup.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 4, -1) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        // The signal pipe or viewer output is gone: nothing can be shown or
        // interrupted any more, so end the attach.
        let idle = tty_out.is_empty();
        let output_gone = fds[2].revents & if idle { GONE } else { libc::POLLNVAL } != 0;
        if fds[3].revents & GONE != 0 || output_gone {
            if !sock_write_closed {
                queue_and_flush_eof(stream, &mut sock_out);
            }
            break;
        }
        if fds[3].revents & libc::POLLIN != 0 {
            let (resize, terminate) = signals.drain();
            if terminate {
                if !sock_write_closed {
                    queue_and_flush_eof(stream, &mut sock_out);
                }
                break;
            }
            if resize
                && !stdin_eof
                && !sock_write_closed
                && let Ok((cols, rows)) = require_tty_winsize(stdin_fd)
            {
                let mut payload = [0u8; 4];
                payload[0..2].copy_from_slice(&cols.to_be_bytes());
                payload[2..4].copy_from_slice(&rows.to_be_bytes());
                push_frame(&mut sock_out, PTY_BRIDGE_TAG_RESIZE, &payload);
            }
        }
        if !tty_out.is_empty()
            && fds[2].revents & (libc::POLLOUT | GONE) != 0
            && !flush_nonblocking_fd(stdout_fd, &mut tty_out)
        {
            break;
        }
        // An input-paused socket hang-up lands here: write progress or EPIPE.
        if !sock_out.is_empty()
            && fds[1].revents & (libc::POLLOUT | GONE) != 0
            && !flush_nonblocking_sock(stream, &mut sock_out)
        {
            sock_write_closed = true;
            sock_out.clear();
        }
        if !sock_write_closed && fds[0].revents & (libc::POLLIN | GONE) != 0 {
            // SAFETY: nonblocking read from stdin into initialized buffer.
            let n = unsafe { libc::read(stdin_fd, in_buf.as_mut_ptr().cast(), in_buf.len()) };
            if n > 0 {
                push_frame(&mut sock_out, PTY_BRIDGE_TAG_DATA, &in_buf[..n as usize]);
            } else if n == 0
                || !matches!(
                    io::Error::last_os_error().kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                )
            {
                stdin_eof = true;
                push_frame(&mut sock_out, PTY_BRIDGE_TAG_EOF, &[]);
            }
        }
        if (fds[1].events & libc::POLLIN) != 0 && fds[1].revents & (libc::POLLIN | GONE) != 0 {
            match read_attach_socket(stream, &mut in_buf, &mut sock_in, &mut tty_out) {
                Ok(true) => remote_eof = true,
                Ok(false) => {}
                Err(()) => break,
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn signal_test_turn() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
#[path = "../tests/support/pty_bridge_tests.rs"]
mod tests;
