//! Contained Unix PTY bridge for modern desktop terminals (Linux Wayland/X11 & macOS).
//!
//! 100% safe Rust — all low-level PTY, `poll`, `SO_PEERCRED`/`getpeereid`,
//! `TIOCSWINSZ`, and framed codec primitives live in `se_proc::pty_bridge`.
#![cfg(unix)]

use super::window::TerminalViewer;
pub use se_proc::pty_bridge::{
    PTY_BRIDGE_HANDSHAKE_LEN, PTY_BRIDGE_MAX_CHUNK, PTY_BRIDGE_TAG_DATA, PTY_BRIDGE_TAG_EOF,
    PTY_BRIDGE_TAG_RESIZE, PtyPair,
};
use se_types::{Result, SeError};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

pub const PTY_BRIDGE_TOKEN_FILE: &str = "t";
pub const PTY_BRIDGE_SOCK_FILE: &str = "s";

pub(crate) struct PtyBridgeHandle {
    cancel: Arc<AtomicBool>,
    viewer_disconnected: Arc<AtomicBool>,
    task: Option<std::thread::JoinHandle<()>>,
}

impl PtyBridgeHandle {
    pub(crate) fn viewer_disconnected(&self) -> bool {
        self.viewer_disconnected.load(Ordering::Acquire)
    }
}

impl Drop for PtyBridgeHandle {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(handle) = self.task.take() {
            let _ = handle.join();
        }
    }
}

/// RAII owner for the viewer launcher child process; guarantees reaping or
/// detached reaping across every early return or error path.
struct LauncherGuard(Option<Child>);

impl LauncherGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn poll_reap(&mut self) {
        poll_reap_launcher(&mut self.0);
    }

    fn take(&mut self) -> Option<Child> {
        self.0.take()
    }
}

impl Drop for LauncherGuard {
    fn drop(&mut self) {
        reap_or_detach_launcher(self.0.take());
    }
}

struct PtyBridgeDir {
    path: PathBuf,
}

impl PtyBridgeDir {
    fn create() -> Result<Self> {
        let mut nonce = [0u8; 8];
        se_proc::fill_entropy(&mut nonce)
            .map_err(|e| se_core::scope::unreadable("PTY bridge entropy", &e.to_string()))?;
        let name = format!("se-pty-{}", se_types::hex_lower(&nonce));
        let path = short_socket_base().join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| se_core::scope::unreadable("PTY bridge directory", &e.to_string()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn cleanup(&self) {
        let _ = fs::remove_file(self.path.join(PTY_BRIDGE_TOKEN_FILE));
        let _ = fs::remove_file(self.path.join(PTY_BRIDGE_SOCK_FILE));
        let _ = fs::remove_file(self.path.join("run.command"));
        let _ = fs::remove_dir(&self.path);
    }
}

impl Drop for PtyBridgeDir {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn short_socket_base() -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let candidate = PathBuf::from(dir);
        if candidate.is_dir() && candidate.as_os_str().len() <= 64 {
            return candidate;
        }
    }
    let tmp = std::env::temp_dir();
    if tmp.as_os_str().len() <= 64 {
        return tmp;
    }
    PathBuf::from("/tmp")
}

pub(crate) fn open_pty_pair() -> Result<PtyPair> {
    se_proc::pty_bridge::open_pty_pair()
        .map_err(|e| se_core::scope::unreadable("private PTY", &e.to_string()))
}

struct PreparedBridge {
    dir: PtyBridgeDir,
    listener: UnixListener,
    token: [u8; 32],
}

fn prepare_bridge_listener() -> Result<PreparedBridge> {
    let dir = PtyBridgeDir::create()?;
    let mut token = [0u8; 32];
    se_proc::fill_entropy(&mut token)
        .map_err(|e| se_core::scope::unreadable("PTY bridge token", &e.to_string()))?;
    let token_path = dir.path().join(PTY_BRIDGE_TOKEN_FILE);
    let mut token_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&token_path)
        .map_err(|e| se_core::scope::unreadable("PTY bridge token file", &e.to_string()))?;
    token_file
        .write_all(se_types::hex_lower(&token).as_bytes())
        .map_err(|e| se_core::scope::unreadable("PTY bridge token write", &e.to_string()))?;
    drop(token_file);

    let sock_path = dir.path().join(PTY_BRIDGE_SOCK_FILE);
    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| se_core::scope::unreadable("PTY bridge socket", &e.to_string()))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| se_core::scope::unreadable("PTY bridge socket mode", &e.to_string()))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| se_core::scope::unreadable("PTY bridge socket flags", &e.to_string()))?;
    Ok(PreparedBridge {
        dir,
        listener,
        token,
    })
}

pub(crate) fn start_bridge(
    master: File,
    viewers: &[TerminalViewer],
    title: &str,
    se_exe: &Path,
    wake: Arc<super::events::Wake>,
    deadline: Instant,
) -> Result<PtyBridgeHandle> {
    const FALLBACK_SLICE: std::time::Duration = std::time::Duration::from_secs(3);
    let mut tried = Vec::new();
    let mut accepted = None;
    for (idx, viewer) in viewers.iter().enumerate() {
        let is_last = idx + 1 == viewers.len();
        let attempt_deadline = if is_last {
            deadline
        } else {
            deadline.min(Instant::now() + FALLBACK_SLICE)
        };
        let prepared = prepare_bridge_listener()?;
        let mut launcher = match spawn_viewer(viewer, se_exe, prepared.dir.path(), title) {
            Ok(child) => LauncherGuard::new(child),
            Err(err) => {
                tried.push(err.to_string());
                continue;
            }
        };
        match accept_verified(
            &prepared,
            &mut launcher,
            attempt_deadline,
            viewer.display_name(),
        ) {
            Ok((stream, cols, rows)) => {
                accepted = Some((prepared, launcher, stream, cols, rows));
                break;
            }
            Err(err) => {
                tried.push(err.to_string());
                drop(launcher);
                if Instant::now() >= deadline {
                    break;
                }
            }
        }
    }
    let Some((prepared, mut launcher, stream, cols, rows)) = accepted else {
        return Err(SeError::new(se_types::Detail::WindowUnavailable(
            se_types::details::WindowUnavailable { tried },
        )));
    };
    let _ = fs::remove_file(prepared.dir.path().join(PTY_BRIDGE_TOKEN_FILE));
    let _ = fs::remove_file(prepared.dir.path().join(PTY_BRIDGE_SOCK_FILE));
    se_proc::pty_bridge::set_winsize(master.as_raw_fd(), cols, rows)
        .map_err(|e| se_core::scope::unreadable("PTY initial winsize", &e.to_string()))?;
    se_proc::pty_bridge::set_nonblocking(master.as_raw_fd())
        .map_err(|e| se_core::scope::unreadable("PTY master flags", &e.to_string()))?;
    stream
        .set_nonblocking(true)
        .map_err(|e| se_core::scope::unreadable("PTY bridge stream flags", &e.to_string()))?;

    let cancel = Arc::new(AtomicBool::new(false));
    let viewer_disconnected = Arc::new(AtomicBool::new(false));
    let pump_cancel = Arc::clone(&cancel);
    let pump_disconnected = Arc::clone(&viewer_disconnected);
    let dir = prepared.dir;
    let moved_launcher = LauncherGuard(launcher.take());
    let task = std::thread::Builder::new()
        .name("se-pty-bridge".into())
        .spawn(move || {
            pump_loop(
                master,
                stream,
                moved_launcher,
                &pump_cancel,
                &pump_disconnected,
                Some(&wake),
            );
            drop(dir);
        })
        .map_err(|e| se_core::scope::unreadable("PTY bridge pump thread", &e.to_string()))?;
    Ok(PtyBridgeHandle {
        cancel,
        viewer_disconnected,
        task: Some(task),
    })
}

/// Filter host environment to an explicit desktop allowlist so host/provider
/// credentials never leak into spawned user terminal windows.
fn desktop_env_allowlist(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    const EXACT: &[&str] = &[
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
        "XDG_DATA_DIRS",
        "XAUTHORITY",
        "HOME",
        "USER",
        "PATH",
        "LANG",
        "TERM",
    ];
    vars.into_iter()
        .filter(|(key, _)| {
            key.to_str()
                .is_some_and(|k| EXACT.contains(&k) || k.starts_with("LC_"))
        })
        .collect()
}

fn spawn_viewer(
    viewer: &TerminalViewer,
    se_exe: &Path,
    bridge_dir: &Path,
    title: &str,
) -> Result<Child> {
    let (program, args) = viewer.build_command(se_exe, bridge_dir, title)?;
    let mut cmd = Command::new(&program);
    cmd.env_clear()
        .envs(desktop_env_allowlist(std::env::vars_os()))
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn().map_err(|e| {
        SeError::new(se_types::Detail::WindowUnavailable(
            se_types::details::WindowUnavailable {
                tried: vec![format!("{} failed to spawn: {e}", program.display())],
            },
        ))
    })
}

fn poll_reap_launcher(launcher: &mut Option<Child>) {
    if let Some(child) = launcher.as_mut()
        && matches!(child.try_wait(), Ok(Some(_)) | Err(_))
    {
        *launcher = None;
    }
}

fn reap_or_detach_launcher(mut launcher: Option<Child>) {
    poll_reap_launcher(&mut launcher);
    if let Some(mut child) = launcher {
        let _ = std::thread::Builder::new()
            .name("se-pty-reaper".into())
            .spawn(move || {
                let _ = child.wait();
            });
    }
}

fn accept_verified(
    prepared: &PreparedBridge,
    launcher: &mut LauncherGuard,
    deadline: Instant,
    viewer_name: &str,
) -> Result<(UnixStream, u16, u16)> {
    let listen_fd = prepared.listener.as_raw_fd();
    loop {
        launcher.poll_reap();
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(SeError::new(se_types::Detail::WindowUnavailable(
                se_types::details::WindowUnavailable {
                    tried: vec![format!(
                        "{viewer_name} did not connect to the PTY bridge before the launch deadline"
                    )],
                },
            )));
        }
        let timeout_ms = remaining.as_millis().clamp(1, 50) as i32;
        let ready = se_proc::pty_bridge::poll_readable(listen_fd, timeout_ms)
            .map_err(|e| se_core::scope::unreadable("PTY bridge poll", &e.to_string()))?;
        if !ready {
            continue;
        }
        let Ok((mut stream, _)) = prepared.listener.accept() else {
            continue;
        };
        if !se_proc::pty_bridge::peer_uid_matches(&stream) {
            continue;
        }
        if stream.set_nonblocking(true).is_err() {
            continue;
        }
        let mut hs = [0u8; PTY_BRIDGE_HANDSHAKE_LEN];
        if se_proc::pty_bridge::read_exact_until(&mut stream, &mut hs, deadline).is_err() {
            continue;
        }
        if !constant_time_eq(&hs[..32], &prepared.token) {
            continue;
        }
        let cols = u16::from_be_bytes([hs[32], hs[33]]);
        let rows = u16::from_be_bytes([hs[34], hs[35]]);
        if cols == 0 || rows == 0 {
            continue;
        }
        if Instant::now() >= deadline {
            return Err(SeError::new(se_types::Detail::WindowUnavailable(
                se_types::details::WindowUnavailable {
                    tried: vec![format!(
                        "{viewer_name} completed handshake after the launch deadline"
                    )],
                },
            )));
        }
        return Ok((stream, cols, rows));
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn flush_nonblocking(writer: &mut impl Write, buf: &mut Vec<u8>) -> bool {
    match writer.write(buf) {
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

/// Drain queued `sock_out` bytes (including final PTY output + EOF frame) under
/// a bounded deadline before closing the bridge socket.
fn drain_sock_out_bounded(
    stream: &mut UnixStream,
    sock_out: &mut Vec<u8>,
    cancel: &AtomicBool,
    timeout: std::time::Duration,
) -> std::result::Result<(), (usize, &'static str)> {
    let stream_fd = stream.as_raw_fd();
    let deadline = Instant::now() + timeout;
    while !sock_out.is_empty() {
        if cancel.load(Ordering::Acquire) {
            return Err((sock_out.len(), "bridge cancelled"));
        }
        if !flush_nonblocking(stream, sock_out) {
            return Err((sock_out.len(), "viewer socket write failed"));
        }
        if sock_out.is_empty() {
            return Ok(());
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err((sock_out.len(), "drain deadline elapsed"));
        }
        let wait_ms = rem.as_millis().clamp(1, 50) as i32;
        if se_proc::pty_bridge::poll_writable(stream_fd, wait_ms).is_err() {
            return Err((sock_out.len(), "viewer socket poll failed"));
        }
    }
    Ok(())
}

fn finish_pty_eof(
    stream: &mut UnixStream,
    sock_out: &mut Vec<u8>,
    cancel: &AtomicBool,
    timeout: std::time::Duration,
) {
    se_proc::pty_bridge::push_frame(sock_out, PTY_BRIDGE_TAG_EOF, &[]);
    if let Err((remaining, reason)) = drain_sock_out_bounded(stream, sock_out, cancel, timeout) {
        diagnostic!(
            "se-pty-bridge: incomplete output drain ({reason}); {remaining} bytes undrained"
        );
    }
}

/// Read available viewer socket bytes and decode framed data/resize/EOF.
/// Returns `false` when the viewer disconnected or sent an invalid/EOF frame.
fn read_viewer_frames(
    stream: &mut UnixStream,
    read_buf: &mut [u8],
    sock_in: &mut Vec<u8>,
    pty_in: &mut Vec<u8>,
    master_fd: i32,
) -> bool {
    match stream.read(read_buf) {
        Ok(0) => false,
        Ok(n) => {
            sock_in.extend_from_slice(&read_buf[..n]);
            let decoded = se_proc::pty_bridge::decode_frames(sock_in, |tag, payload| match tag {
                PTY_BRIDGE_TAG_DATA => pty_in.extend_from_slice(payload),
                PTY_BRIDGE_TAG_RESIZE if payload.len() == 4 => {
                    let cols = u16::from_be_bytes([payload[0], payload[1]]).max(1);
                    let rows = u16::from_be_bytes([payload[2], payload[3]]).max(1);
                    let _ = se_proc::pty_bridge::set_winsize(master_fd, cols, rows);
                }
                _ => {}
            });
            matches!(decoded, Ok(false))
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) =>
        {
            true
        }
        Err(_) => false,
    }
}

fn pump_loop(
    mut master: File,
    mut stream: UnixStream,
    mut launcher: LauncherGuard,
    cancel: &AtomicBool,
    viewer_disconnected: &AtomicBool,
    wake: Option<&Arc<super::events::Wake>>,
) {
    const HIGH_WATER: usize = 64 * 1024;
    const EOF_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(750);
    let master_fd = master.as_raw_fd();
    let stream_fd = stream.as_raw_fd();
    let mut read_buf = vec![0u8; PTY_BRIDGE_MAX_CHUNK];
    let mut pty_in = Vec::with_capacity(4096);
    let mut sock_in = Vec::with_capacity(4096);
    let mut sock_out = Vec::with_capacity(4096);
    let mut disconnected = false;
    let mut pty_write_closed = false;

    while !cancel.load(Ordering::Acquire) {
        launcher.poll_reap();
        // Gate `stream_fd` POLLIN on `pty_in.len() < HIGH_WATER` to prevent
        // unbounded host memory growth when the provider stops reading stdin.
        // POSIX `poll` still delivers POLLHUP/POLLERR when events == 0, so
        // viewer close is detected immediately even under PTY write stall.
        let want_sock_in = pty_in.len() < HIGH_WATER;
        let Ok((pty_in_ready, pty_out_ready, sock_in_ready, sock_out_ready)) =
            se_proc::pty_bridge::poll_two_events(
                master_fd,
                sock_out.len() < HIGH_WATER,
                !pty_write_closed && !pty_in.is_empty(),
                stream_fd,
                want_sock_in,
                !sock_out.is_empty(),
                50,
            )
        else {
            break;
        };
        if pty_out_ready
            && !pty_write_closed
            && !pty_in.is_empty()
            && !flush_nonblocking(&mut master, &mut pty_in)
        {
            // A closed slave can still have queued output on its master.
            pty_write_closed = true;
            pty_in.clear();
        }
        if sock_out_ready && !sock_out.is_empty() && !flush_nonblocking(&mut stream, &mut sock_out)
        {
            disconnected = true;
            break;
        }
        if pty_in_ready {
            match master.read(&mut read_buf) {
                Ok(0) => {
                    finish_pty_eof(&mut stream, &mut sock_out, cancel, EOF_DRAIN_TIMEOUT);
                    break;
                }
                Ok(n) => {
                    se_proc::pty_bridge::push_frame(
                        &mut sock_out,
                        PTY_BRIDGE_TAG_DATA,
                        &read_buf[..n],
                    );
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                Err(_) => {
                    finish_pty_eof(&mut stream, &mut sock_out, cancel, EOF_DRAIN_TIMEOUT);
                    break;
                }
            }
        }
        if sock_in_ready
            && (!want_sock_in
                || !read_viewer_frames(
                    &mut stream,
                    &mut read_buf,
                    &mut sock_in,
                    &mut pty_in,
                    master_fd,
                ))
        {
            disconnected = true;
            break;
        }
        if pty_write_closed {
            pty_in.clear();
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    drop(master);
    drop(launcher);
    if disconnected && !cancel.load(Ordering::Acquire) {
        viewer_disconnected.store(true, Ordering::Release);
        if let Some(wake) = wake {
            wake.event.notify_one();
        }
    }
}

#[cfg(test)]
#[path = "../../tests/support/pty_bridge_tests.rs"]
mod tests;
