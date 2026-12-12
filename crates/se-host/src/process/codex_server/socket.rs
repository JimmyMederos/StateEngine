//! Control-socket path limits, peer-PID binding, and readiness probing for the
//! shared Codex server.
use super::READY;
use super::{ReadyServer, Record};
use crate::client::lease::Deadline;
use se_types::Result;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

/// A local socket address holds a short path: 104 bytes with its terminator on
/// macOS, 108 elsewhere. The stock server refuses a longer one too.
pub(super) fn socket_fits(control: &Path) -> Result<()> {
    const LIMIT: usize = if cfg!(target_os = "macos") { 103 } else { 107 };
    let length = control.as_os_str().as_encoded_bytes().len();
    if length > LIMIT {
        return Err(crate::codex_rpc::incompatible(
            &format!(
                "the Codex control socket path is {length} bytes, longer than the {LIMIT} a local socket allows ({})",
                control.display()
            ),
            "Move the StateEngine data home to a shorter folder and relaunch.",
        ));
    }
    Ok(())
}

/// Remove a verified dead local socket leaf at `control`, refusing non-sockets.
fn remove_stale_socket(control: &Path) -> Result<()> {
    match std::fs::symlink_metadata(control) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(se_core::scope::unreadable(
                "Codex control socket",
                &e.to_string(),
            ));
        }
        Ok(_) => {}
    }
    let id = se_harness::LocalSocketId::local_socket(control).map_err(|e| {
        se_core::scope::unreadable(
            "Codex control socket",
            &format!("{} is not a local socket: {e}", control.display()),
        )
    })?;
    id.remove_local_socket(control).map_err(|e| {
        se_core::scope::unreadable(
            "Codex control socket",
            &format!("stale socket {} was not removed: {e}", control.display()),
        )
    })?;
    Ok(())
}

/// Prepare the private directory for this home's scoped Codex control socket
/// and clear any verified stale local socket leaf left by a crashed server.
///
/// On Windows, `codex app-server --listen unix://<path>` requires the immediate
/// socket directory to have a current-user-only DACL (no SYSTEM ACE) and creates
/// it with that DACL when absent; we therefore protect the parent `cs` root with
/// `NativeStateFiles::create` and only validate/clean an already-present leaf dir.
pub(super) fn prepare_control_socket(control: &Path) -> Result<()> {
    let parent = control
        .parent()
        .ok_or_else(|| se_types::SeError::invalid("Codex control socket", "a parent directory"))?;
    #[cfg(unix)]
    {
        let short_root = se_proc::native_ipc::UnixSocketPaths::short_provider_root();
        let _held = if parent.parent() == Some(short_root.as_path()) {
            Some(
                se_proc::NativeStateFiles::create(&short_root)
                    .map_err(|e| super::error("Codex server socket root", e))?,
            )
        } else {
            None
        };
        let _dir = se_proc::NativeStateFiles::create(parent)
            .map_err(|e| super::error("Codex server socket directory", e))?;
        remove_stale_socket(control)?;
    }
    #[cfg(windows)]
    {
        let root = parent.parent().ok_or_else(|| {
            se_types::SeError::invalid("Codex control socket", "a socket root directory")
        })?;
        let _held = se_proc::NativeStateFiles::create(root)
            .map_err(|e| super::error("Codex server socket root", e))?;
        match std::fs::symlink_metadata(parent) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(se_core::scope::unreadable(
                    "Codex control socket directory",
                    &e.to_string(),
                ));
            }
            Ok(_) => {
                se_harness::LocalSocketId::directory(parent).map_err(|e| {
                    se_core::scope::unreadable(
                        "Codex control socket directory",
                        &format!("{} is not a plain directory: {e}", parent.display()),
                    )
                })?;
                remove_stale_socket(control)?;
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = parent;
    Ok(())
}

/// Best-effort cleanup of a home-scoped control socket leaf and its empty
/// private subdirectory after the server's exit has been witnessed.
pub(super) fn retire_control_socket(control: &Path) {
    if let Err(err) = remove_stale_socket(control) {
        diagnostic!(
            "Codex control socket {} was not removed on retirement: {}",
            control.display(),
            err.body
        );
        return;
    }
    if let Some(parent) = control.parent()
        && let Ok(id) = se_harness::LocalSocketId::directory(parent)
    {
        let _ = id.remove_directory(parent);
    }
}

pub(super) fn recorded_control(record: &Record) -> Option<PathBuf> {
    record
        .control_socket
        .as_ref()
        .and_then(|p| p.to_local().ok())
}

pub(super) fn resolve_control_socket(
    state_home: &Path,
    socket_root: &Path,
    login: &Path,
    record: Option<&Record>,
) -> Result<PathBuf> {
    match record {
        Some(rec) => match &rec.control_socket {
            Some(path) => path.to_local(),
            None => Ok(crate::harness::codex_input::control_socket(login)),
        },
        None => Ok(crate::harness::codex_input::scoped_control_socket(
            state_home,
            socket_root,
            login,
        )),
    }
}

pub(super) fn unrecorded_server(
    control: PathBuf,
    windows_sandbox: Option<&str>,
) -> Result<ReadyServer> {
    if let Some(wanted) = windows_sandbox {
        return Err(crate::codex_rpc::incompatible(
            &format!(
                "an unrecorded Codex app-server is already serving {} with an unknown Windows sandbox mode (launch requires {:?})",
                control.display(),
                wanted,
            ),
            "Stop that Codex app-server and retry so StateEngine can start one with the configured windows.sandbox.",
        ));
    }
    Ok(ReadyServer {
        control,
        verified: None,
    })
}

/// Probe whether the login's control socket accepts a connection right now.
/// Returns `Ok(None)` when not listening, or `Ok(Some(peer))` where `peer` is
/// the OS-reported identity of the accepting process when available.
pub(super) async fn probe_served(
    control: &Path,
) -> Result<Option<Option<se_harness::LocalSocketPeer>>> {
    match std::fs::symlink_metadata(control) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(se_core::scope::unreadable(
                "Codex control socket",
                &e.to_string(),
            ));
        }
        Ok(_) => {}
    }
    #[cfg(unix)]
    if let Some(parent) = control.parent() {
        let short_root = se_proc::native_ipc::UnixSocketPaths::short_provider_root();
        if parent.parent() == Some(short_root.as_path()) {
            se_proc::NativeStateFiles::open(&short_root)
                .map_err(|e| super::error("Codex server socket root", e))?;
            se_proc::NativeStateFiles::open(parent)
                .map_err(|e| super::error("Codex server socket directory", e))?;
        }
    }
    se_harness::probe_local_socket_peer(control)
        .await
        .map_err(|e| se_core::scope::unreadable("Codex control socket", &e.to_string()))
}

/// Prove that the accepting socket peer matches our verified server identity
/// (PID and Windows process birth) when sandbox verification is required.
/// Non-sandbox / Unix alias launches are left independent of peer identity.
pub(super) fn verify_peer_identity(
    login: &Path,
    peer: Option<se_harness::LocalSocketPeer>,
    expected: &se_proc::ProcessIdentity,
    require_verified: bool,
) -> Result<()> {
    if !require_verified {
        return Ok(());
    }
    let expected_pid = expected.pid.0;
    let expected_birth = match expected.start {
        se_proc::StartIdentity::Windows { creation_filetime } => Some(creation_filetime),
        _ => None,
    };
    match peer {
        Some(actual)
            if actual.pid == expected_pid
                && expected_birth.is_none_or(|b| actual.birth == Some(b)) =>
        {
            Ok(())
        }
        Some(actual) => Err(crate::codex_rpc::incompatible(
            &format!(
                "the Codex control socket for {} is served by PID {} (birth {:?}), not StateEngine's verified server PID {expected_pid} (birth {expected_birth:?})",
                login.display(),
                actual.pid,
                actual.birth,
            ),
            "Stop the other Codex app-server listening on that socket and retry.",
        )),
        None => Err(crate::codex_rpc::incompatible(
            &format!(
                "could not verify that the Codex control socket for {} is served by StateEngine's server PID {expected_pid}",
                login.display()
            ),
            "Restart the Codex app-server for this login or run without windows.sandbox, then retry.",
        )),
    }
}

pub(super) async fn wait_served(
    login: &Path,
    control: &Path,
    expected: &se_proc::ProcessIdentity,
    require_verified: bool,
    deadline: &Deadline,
) -> Result<()> {
    let until = tokio::time::Instant::now() + READY.min(deadline.remaining()?);
    loop {
        if let Some(peer) = probe_served(control).await? {
            return verify_peer_identity(login, peer, expected, require_verified);
        }
        if tokio::time::Instant::now() >= until {
            return Err(crate::codex_rpc::incompatible(
                &format!("the login's app-server did not open {}", control.display()),
                "Check that `codex app-server --listen unix://` starts for this login, then relaunch.",
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
