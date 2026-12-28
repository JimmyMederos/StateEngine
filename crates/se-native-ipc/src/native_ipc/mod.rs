//! Owner-only local endpoints and native peer observations. No host/store
//! dependency, authority admission, writer, runtime or Tokio lives here.
use se_types::{NativePath, ProcessInstance, Sha256, StartIdentity};
use std::{
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

mod image;
use image::hash_image;
mod ancestor;
pub use ancestor::{provider_ancestor, provider_is_live};
mod executable;
pub use executable::ExecutableStamp;
mod adoption_cache;
mod image_cache;
pub use adoption_cache::{prepare_adoption_image_cache, restore_adoption_provider_cache};
pub use image_cache::{
    ImageCacheRead, publish_image_cache, publish_remote_image_cache, restore_image_cache,
    restore_image_hint, restore_image_hint_at, restore_remote_image_cache,
};
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_peer;
#[cfg(windows)]
mod windows_security;
#[cfg(unix)]
pub use unix::{
    NativeUnixEndpoint, NativeUnixSocketCleanup, NativeUnixStream, UnixSocketPaths,
    probe_socket_dead, remove_socket_link, remove_socket_link_in,
};
#[cfg(windows)]
pub use windows::{NativePipeReservation, NativePipeStream};
/// Only Unix provider sockets are cleared through a final symbolic link.
#[cfg(windows)]
pub fn remove_socket_link(
    _: &Path,
    _: Option<(u64, u64)>,
    _: &IpcIoBound,
) -> IpcNativeResult<bool> {
    Err(refuse(
        IpcNativeErrorCode::Unsupported,
        "a symbolic link in place of an IPC socket is not removed on Windows",
    ))
}
#[cfg(unix)]
pub type BorrowedIpc<'a> = std::os::fd::BorrowedFd<'a>;
#[cfg(windows)]
pub type BorrowedIpc<'a> = std::os::windows::io::BorrowedHandle<'a>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpcNativeErrorCode {
    AlreadyExists,
    Unreadable,
    UnsafeEndpoint,
    PeerChanged,
    TimedOut,
    Cancelled,
    Unsupported,
}
#[derive(Debug)]
pub struct IpcNativeError {
    pub code: IpcNativeErrorCode,
    pub operation: &'static str,
    pub source: io::Error,
}
se_state_files::native_error::native_error!(IpcNativeError, |error, out| {
    write!(out, "{}: {:?}: {}", error.operation, error.code, error.source)
}; source Some(&error.source));
pub type IpcNativeResult<T> = std::result::Result<T, IpcNativeError>;
fn error(operation: &'static str, source: io::Error) -> IpcNativeError {
    let code = match source.kind() {
        io::ErrorKind::AlreadyExists | io::ErrorKind::AddrInUse => {
            IpcNativeErrorCode::AlreadyExists
        }
        io::ErrorKind::TimedOut => IpcNativeErrorCode::TimedOut,
        io::ErrorKind::Interrupted => IpcNativeErrorCode::Cancelled,
        _ => IpcNativeErrorCode::Unreadable,
    };
    IpcNativeError {
        code,
        operation,
        source,
    }
}
fn refuse(code: IpcNativeErrorCode, operation: &'static str) -> IpcNativeError {
    IpcNativeError {
        code,
        operation,
        source: io::Error::other(operation),
    }
}
fn last(operation: &'static str) -> IpcNativeError {
    error(operation, io::Error::last_os_error())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IpcPrincipal {
    Unix { uid: u32 },
    Windows { sid: String },
}
/// Constructed only from the connected channel's kernel peer and a checked
/// process observation. This proves native facts, never application authority.
#[derive(Debug)]
pub struct NativeIpcPeer {
    principal: IpcPrincipal,
    pid: u32,
    started: StartIdentity,
    image: NativePath,
    image_sha256: Sha256,
    #[cfg(windows)]
    _process: std::os::windows::io::OwnedHandle,
    #[cfg(target_os = "linux")]
    _peer_pidfd: Option<std::os::fd::OwnedFd>,
}
impl NativeIpcPeer {
    pub fn principal(&self) -> &IpcPrincipal {
        &self.principal
    }
    pub fn pid(&self) -> u32 {
        self.pid
    }
    pub fn started(&self) -> &StartIdentity {
        &self.started
    }
    pub fn image(&self) -> &NativePath {
        &self.image
    }
    pub fn image_sha256(&self) -> Sha256 {
        self.image_sha256
    }
    /// Same canonical tuple on the client self observation and server peer
    /// observation; callers cannot insert an identity claimed in wire JSON.
    pub fn binding(&self) -> Vec<u8> {
        let mut bytes = b"se.native.peer/v1".to_vec();
        let mut field = |value: &[u8]| {
            bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
            bytes.extend_from_slice(value);
        };
        match &self.principal {
            IpcPrincipal::Unix { uid } => {
                field(b"unix");
                field(&uid.to_be_bytes());
            }
            IpcPrincipal::Windows { sid } => {
                field(b"windows");
                field(sid.as_bytes());
            }
        }
        field(&self.pid.to_be_bytes());
        match self.started {
            StartIdentity::Linux { start_ticks } => {
                field(b"linux");
                field(&start_ticks.to_be_bytes());
            }
            StartIdentity::Windows { creation_filetime } => {
                field(b"windows");
                field(&creation_filetime.get().to_be_bytes());
            }
            StartIdentity::Macos {
                start_seconds,
                start_micros,
            } => {
                field(b"macos");
                field(&start_seconds.to_be_bytes());
                field(&start_micros.to_be_bytes());
            }
        }
        field(self.image_sha256.as_bytes());
        bytes
    }
    pub fn verify_instance(
        &self,
        expected: &ProcessInstance,
        image: Sha256,
    ) -> IpcNativeResult<()> {
        let expected = expected.fields();
        if self.pid != expected.pid.get()
            || self.started != expected.started
            || self.image != expected.executable
            || self.image_sha256 != image
        {
            return Err(refuse(
                IpcNativeErrorCode::PeerChanged,
                "native IPC peer differs from the exact expected server",
            ));
        }
        Ok(())
    }
}
#[derive(Clone, Copy)]
pub enum IpcPeerSide {
    Client,
    Server,
}
/// Default finite peer executable proof budget. Covers cold-disk SHA-256
/// hashing of large (~250 MB) native binaries before they enter the OS page
/// cache while preserving a finite handshake DoS bound.
pub const DEFAULT_PEER_PROOF_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Compatibility entry using `DEFAULT_PEER_PROOF_TIMEOUT`. Handshakes use the
/// bounded entry below so native work retains their original absolute clock.
pub fn observe_ipc_peer(
    channel: BorrowedIpc<'_>,
    side: IpcPeerSide,
) -> IpcNativeResult<NativeIpcPeer> {
    observe_ipc_peer_bounded(channel, side, &proof_bound(DEFAULT_PEER_PROOF_TIMEOUT))
}
pub fn observe_ipc_peer_bounded(
    channel: BorrowedIpc<'_>,
    side: IpcPeerSide,
    bound: &IpcIoBound,
) -> IpcNativeResult<NativeIpcPeer> {
    bound
        .remaining()
        .map_err(|e| error("begin native peer proof", e))?;
    #[cfg(unix)]
    {
        let _ = side;
        unix::peer(channel, bound)
    }
    #[cfg(windows)]
    {
        windows::peer(channel, side, bound)
    }
}
/// Fixed stop control validates the live recorded process instance and OS owner,
/// independently of executable path/hash changes caused by an in-place upgrade.
pub fn verify_ipc_stop_server(
    channel: BorrowedIpc<'_>,
    expected: &ProcessInstance,
    bound: &IpcIoBound,
) -> IpcNativeResult<()> {
    bound
        .remaining()
        .map_err(|e| error("begin stop server verification", e))?;
    #[cfg(unix)]
    unix::stop_server(channel, expected)?;
    #[cfg(windows)]
    windows::stop_server(channel, expected)?;
    bound
        .remaining()
        .map(|_| ())
        .map_err(|e| error("finish stop server verification", e))
}
pub fn observe_ipc_self() -> IpcNativeResult<NativeIpcPeer> {
    // A cold local image may need disk I/O before its file-identity cache is warm.
    // This is not an unauthenticated handshake; keep the separate finite peer
    // proof bound above. Explicit bounded callers still own their original deadline.
    observe_ipc_self_bounded(&proof_bound(std::time::Duration::from_secs(30)))
}
pub fn observe_ipc_self_bounded(bound: &IpcIoBound) -> IpcNativeResult<NativeIpcPeer> {
    bound
        .remaining()
        .map_err(|e| error("begin native self proof", e))?;
    #[cfg(unix)]
    {
        unix::self_peer(bound)
    }
    #[cfg(windows)]
    {
        windows::self_peer(bound)
    }
}
fn proof_bound(timeout: std::time::Duration) -> IpcIoBound {
    IpcIoBound {
        deadline: Instant::now() + timeout,
        cancelled: Arc::new(AtomicBool::new(false)),
    }
}
/// Shared native I/O bound; polling never extends the original absolute clock.
#[derive(Clone)]
pub struct IpcIoBound {
    pub deadline: Instant,
    pub cancelled: Arc<AtomicBool>,
}
impl IpcIoBound {
    pub fn remaining(&self) -> io::Result<std::time::Duration> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    }
}
fn native_path(path: &Path) -> IpcNativeResult<NativePath> {
    NativePath::from_local(path.to_owned()).map_err(|_| {
        refuse(
            IpcNativeErrorCode::Unreadable,
            "peer executable is not an absolute native path",
        )
    })
}

#[cfg(unix)]
fn current_uid() -> u32 {
    // SAFETY: geteuid reads the current native credential without pointers or mutation.
    unsafe { libc::geteuid() }
}

/// Native local-socket credentials only; callers separately validate birth and image.
#[cfg(target_os = "macos")]
pub fn local_socket_credentials(channel: BorrowedIpc<'_>) -> IpcNativeResult<(u32, u32)> {
    macos::credentials(channel)
}
