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

/// A control-socket entry or folder refusal with preservation-safe guidance.
fn refusal(
    subject: &str,
    path: &Path,
    reason: impl std::fmt::Display,
    dir: bool,
) -> se_types::SeError {
    let remedy = if dir {
        format!(
            "Preserve any other active sockets; ensure {} is a plain owner-only directory without symbolic links, then relaunch.",
            path.display()
        )
    } else {
        format!(
            "Only StateEngine's private Codex control socket belongs at {}: stop any Codex app-server still using it, remove it so StateEngine recreates it, then relaunch.",
            path.display()
        )
    };
    se_core::scope::unreadable_with(subject, &reason.to_string(), &remedy)
}

/// The control-socket entry itself, never what a final link names.
fn leaf(control: &Path) -> Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(control) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(refusal("Codex control socket", control, e, false)),
        Ok(entry) => Ok(Some(entry)),
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Leaf {
    #[cfg(unix)]
    Link {
        dev: u64,
        ino: u64,
    },
    Socket(se_harness::LocalSocketId),
}

pub(super) struct ObservedControl {
    directory: se_harness::SocketDirectory,
    leaf: Leaf,
}

pub(super) fn observe_control(control: &Path) -> Result<Option<ObservedControl>> {
    let parent = control
        .parent()
        .ok_or_else(|| se_types::SeError::invalid("Codex control socket", "parent"))?;
    let directory = match se_harness::SocketDirectory::open(parent) {
        Ok(pin) => pin,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(refusal("Codex control directory", parent, e, true)),
    };
    let Some(_entry) = leaf(control)? else {
        return Ok(None);
    };
    let socket = || {
        se_harness::LocalSocketId::local_socket(control)
            .map(Leaf::Socket)
            .map_err(|e| refusal("Codex control socket", control, e, false))
    };
    #[cfg(unix)]
    let leaf = if _entry.file_type().is_symlink() {
        use std::os::unix::fs::MetadataExt;
        Leaf::Link {
            dev: _entry.dev(),
            ino: _entry.ino(),
        }
    } else {
        socket()?
    };
    #[cfg(windows)]
    let leaf = socket()?;
    directory
        .check()
        .map_err(|e| refusal("Codex control directory", parent, e, true))?;
    Ok(Some(ObservedControl { directory, leaf }))
}

/// Remove a verified dead control-socket entry. Both symlinks (Codex 0.177+)
/// and regular sockets are probed nonblocking and rechecked against `expected`
/// through the final removal step. Preparation and retirement both require
/// the directory pin taken with the observed leaf.
fn remove_stale_socket(
    control: &Path,
    expected: &ObservedControl,
    bound: &se_proc::native_ipc::IpcIoBound,
) -> Result<()> {
    expected
        .directory
        .check()
        .map_err(|e| refusal("Codex control directory", control, e, true))?;
    let Some(current) = leaf(control)? else {
        return Ok(());
    };
    match expected.leaf {
        #[cfg(unix)]
        Leaf::Link { dev, ino } => se_proc::native_ipc::remove_socket_link_in(
            control,
            Some((dev, ino)),
            Some(expected.directory.unix_identity()),
            bound,
        )
        .map(drop)
        .map_err(|e| refusal("Codex control socket", control, e, false)),
        Leaf::Socket(id) => {
            if current.file_type().is_symlink()
                || se_harness::LocalSocketId::local_socket(control)
                    .map_err(|e| refusal("Codex control socket", control, e, false))?
                    != id
            {
                return Err(refusal(
                    "Codex control socket",
                    control,
                    "socket replaced",
                    false,
                ));
            }
            #[cfg(unix)]
            se_proc::native_ipc::probe_socket_dead(control, bound)
                .map_err(|e| refusal("Codex control socket", control, e, false))?;
            expected
                .directory
                .remove_socket(control, id, || bound.remaining().map(|_| ()))
                .map(drop)
                .map_err(|e| refusal("Codex control socket", control, e, false))
        }
    }
}

fn require_home(home: &se_proc::NativeStateFiles) -> Result<()> {
    if home
        .root_displaced()
        .map_err(|e| refusal("Codex state home", home.root(), e, true))?
    {
        return Err(refusal(
            "Codex state home",
            home.root(),
            "state directory changed",
            true,
        ));
    }
    Ok(())
}

/// Prepare the private directory for this home's scoped Codex control socket
/// and clear any verified stale local socket leaf left by a crashed server.
///
/// On Windows, `codex app-server --listen unix://<path>` requires the immediate
/// socket directory to have a current-user-only DACL (no SYSTEM ACE) and creates
/// it with that DACL when absent; we therefore protect the parent `cs` root with
/// the retained home and only validate/clean an already-present leaf dir.
pub(super) fn prepare_control_socket(
    home: &se_proc::NativeStateFiles,
    control: &Path,
    bound: &se_proc::native_ipc::IpcIoBound,
) -> Result<()> {
    require_home(home)?;
    let parent = control
        .parent()
        .ok_or_else(|| se_types::SeError::invalid("Codex control socket", "a parent directory"))?;
    let root = parent.parent().ok_or_else(|| {
        se_types::SeError::invalid("Codex control socket", "a socket root directory")
    })?;
    let held = if root == home.root().join("cs") {
        home.prepare_directory(root)
            .map_err(|e| refusal("Codex server socket root", root, e, true))?;
        let cs = home
            .child_directory(root)
            .map_err(|e| refusal("Codex server socket root", root, e, true))?
            .ok_or_else(|| {
                refusal(
                    "Codex server socket root",
                    root,
                    "directory disappeared",
                    true,
                )
            })?;
        #[cfg(unix)]
        {
            cs.prepare_directory(parent)
                .map_err(|e| refusal("Codex server socket directory", parent, e, true))?;
            cs.child_directory(parent)
                .map_err(|e| refusal("Codex server socket directory", parent, e, true))?
                .ok_or_else(|| {
                    refusal(
                        "Codex server socket directory",
                        parent,
                        "directory disappeared",
                        true,
                    )
                })?
        }
        #[cfg(windows)]
        {
            cs
        }
    } else {
        #[cfg(unix)]
        {
            // A system temporary root is shared. Only the per-login child
            // and the optional short provider root are private directories.
            let short = se_proc::native_ipc::UnixSocketPaths::short_provider_root();
            let _held = (root == short)
                .then(|| se_proc::NativeStateFiles::create(root))
                .transpose()
                .map_err(|e| refusal("Codex server socket root", root, e, true))?;
            se_proc::NativeStateFiles::create(parent)
                .map_err(|e| refusal("Codex server socket directory", parent, e, true))?
        }
        #[cfg(windows)]
        {
            return Err(refusal(
                "Codex server socket root",
                root,
                "outside this state home",
                true,
            ));
        }
    };
    let observed = observe_control(control)?;
    require_home(home)?;
    require_home(&held)?;
    if let Some(pin) = observed {
        remove_stale_socket(control, &pin, bound)?;
    }
    Ok(())
}

/// Best-effort cleanup of a home-scoped control socket leaf and its empty
/// private subdirectory after the server's exit has been witnessed.
pub(super) async fn check_retirement(
    control: PathBuf,
    observed: Result<Option<ObservedControl>>,
) -> Option<(PathBuf, ObservedControl)> {
    match observed {
        Ok(Some(id)) => match probe_served(&control).await {
            Ok(None) => Some((control, id)),
            Ok(Some(_)) => {
                diagnostic!(
                    "Codex control socket {} has a live listener on retirement; keeping it",
                    control.display()
                );
                None
            }
            Err(err) => {
                diagnostic!(
                    "Codex control socket {} probe failed on retirement: {}; keeping it",
                    control.display(),
                    err.body
                );
                None
            }
        },
        Ok(None) => None,
        Err(err) => {
            diagnostic!(
                "Codex control socket {} unreadable on retirement: {}",
                control.display(),
                err.body
            );
            None
        }
    }
}

pub(super) fn retire_control_socket(
    control: &Path,
    expected: ObservedControl,
    bound: &se_proc::native_ipc::IpcIoBound,
) {
    if let Err(err) = remove_stale_socket(control, &expected, bound) {
        diagnostic!(
            "Codex control socket {} not removed on retirement: {}",
            control.display(),
            err.body
        );
        return;
    }
    if let Some(parent) = control.parent()
        && let Err(e) = expected.directory.remove_empty()
        && e.kind() != std::io::ErrorKind::NotFound
    {
        diagnostic!(
            "Codex control socket folder {} was not removed on retirement: {e}",
            parent.display()
        );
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
    let check_path = control.to_path_buf();
    let present = tokio::task::spawn_blocking(move || -> Result<bool> {
        if leaf(&check_path)?.is_none() {
            return Ok(false);
        }
        #[cfg(unix)]
        if let Some(parent) = check_path.parent() {
            let short_root = se_proc::native_ipc::UnixSocketPaths::short_provider_root();
            if parent.parent() == Some(short_root.as_path()) {
                se_proc::NativeStateFiles::open(&short_root)
                    .map_err(|e| refusal("Codex server socket root", &short_root, e, true))?;
                se_proc::NativeStateFiles::open(parent)
                    .map_err(|e| refusal("Codex server socket directory", parent, e, true))?;
            }
        }
        Ok(true)
    })
    .await
    .map_err(|e| refusal("Codex control socket", control, e, false))??;
    if !present {
        return Ok(None);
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

/// A server can exit without ever publishing its socket. Subscribe first,
/// then recheck native custody after each nudge, including an exit that
/// happened before the subscription. The coordinator keeps the owner.
async fn server_exit(
    coordinator: &super::LaunchCoordinator,
    owner: std::sync::Arc<se_proc::OwnedProcess>,
    deadline: &Deadline,
) -> Result<()> {
    use se_proc::{ProcessRuntime, StopObservation};
    let wake = std::sync::Arc::new(super::events::Wake::default());
    let (native, process, sink) = (coordinator.native.clone(), owner.clone(), wake.clone());
    let _watch = coordinator
        .on_pool(deadline, move || {
            native
                .watch_exit(&process, sink)
                .map_err(|e| super::error("Codex server exit subscription", e))
        })
        .await?;
    loop {
        let changed = wake.event.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let (native, process) = (coordinator.native.clone(), owner.clone());
        let observed = coordinator
            .on_pool(deadline, move || {
                native
                    .witness_exit(&process)
                    .map_err(|e| super::error("Codex server exit", e))
            })
            .await?;
        if matches!(observed, StopObservation::Complete(_)) {
            return Ok(());
        }
        changed.await;
    }
}

pub(super) async fn wait_served(
    coordinator: &super::LaunchCoordinator,
    owner: std::sync::Arc<se_proc::OwnedProcess>,
    login: &Path,
    control: &Path,
    expected: &se_proc::ProcessIdentity,
    require_verified: bool,
    deadline: &Deadline,
) -> Result<()> {
    coordinator
        .preflight
        .readiness(socket_or_exit(
            wait_socket(login, control, expected, require_verified, deadline),
            server_exit(coordinator, owner, deadline),
        ))
        .await
}

pub(super) fn exited_before_socket() -> se_types::SeError {
    crate::codex_rpc::incompatible(
        "the Codex app-server exited before opening its control socket",
        "Check that the configured Codex app-server can start, then retry.",
    )
}

async fn socket_or_exit(
    socket: impl Future<Output = Result<()>>,
    exit: impl Future<Output = Result<()>>,
) -> Result<()> {
    tokio::pin!(socket);
    tokio::select! {
        biased;
        ready = &mut socket => ready,
        observed = exit => match observed {
            Ok(()) => Err(exited_before_socket()),
            Err(failure) => {
                // Losing the early-exit witness proves nothing about liveness.
                // Continue the original socket wait without renewing its clock.
                diagnostic!("Codex server exit watch unavailable ({}). Waiting for the control socket.", failure.code().as_str());
                socket.await
            }
        },
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn socket_wins_ties_and_survives_an_unavailable_exit_watch() -> Result<()> {
    use std::future::ready;
    for _ in 0..32 {
        socket_or_exit(ready(Ok(())), ready(Ok(()))).await?;
    }
    let later = async {
        tokio::task::yield_now().await;
        Ok(())
    };
    socket_or_exit(later, ready(Err(super::error("test watch", "unavailable")))).await
}

async fn wait_socket(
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

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::{fs::symlink, net::UnixListener};
    #[test]
    fn empty_control_directory_in_a_replaced_home_survives_retirement()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = crate::test_directory::private_directory()?;
        let home = root.join("state");
        let control = home.join("cs/key/s");
        let bound = se_proc::native_ipc::IpcIoBound {
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
            cancelled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let state = se_proc::NativeStateFiles::create(&home)?;
        super::prepare_control_socket(&state, &control, &bound)?;
        drop(UnixListener::bind(&control)?);
        let observed = super::observe_control(&control)?.ok_or("socket absent")?;
        std::fs::rename(&home, root.join("original"))?;
        let replacement = home.join("cs/key");
        se_proc::NativeStateFiles::create(&replacement)?;
        super::retire_control_socket(&control, observed, &bound);
        assert!(replacement.is_dir());
        assert!(root.join("original/cs/key/s").try_exists()?);
        Ok(())
    }

    #[test]
    fn a_stale_codex_control_link_goes_and_live_or_plain_entries_stay()
    -> Result<(), Box<dyn std::error::Error>> {
        let home = crate::test_directory::private_directory()?;
        let control = home.join("cs").join("0123456789abcdef").join("s");
        let target = home.join("daemon-socket");
        let state = se_proc::NativeStateFiles::open(&home)?;
        std::fs::write(&target, b"daemon")?;
        let b = se_proc::native_ipc::IpcIoBound {
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(2),
            cancelled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        super::prepare_control_socket(&state, &control, &b)?;
        symlink(&target, &control)?;
        let obs = super::observe_control(&control)?.ok_or("missing link")?;
        super::retire_control_socket(&control, obs, &b);
        assert!(
            super::leaf(&control)?.is_none(),
            "retirement left the stale link"
        );
        super::prepare_control_socket(&state, &control, &b)?;
        symlink(&target, &control)?;
        let obs2 = super::observe_control(&control)?.ok_or("missing link")?;
        let replacement = control.with_extension("new");
        symlink(home.join("other-dead-target"), &replacement)?;
        std::fs::rename(&replacement, &control)?;
        assert!(
            super::remove_stale_socket(&control, &obs2, &b).is_err(),
            "remove_stale_socket itself must refuse a dead replacement link"
        );
        assert!(
            super::leaf(&control)?.is_some(),
            "dead replacement link was removed"
        );
        super::retire_control_socket(&control, obs2, &b);
        assert!(
            super::leaf(&control)?.is_some(),
            "dead replacement link was removed on retirement"
        );
        std::fs::remove_file(&control)?;
        let live = home.join("live.sock");
        let _listener = UnixListener::bind(&live)?;
        symlink(&live, &control)?;
        assert!(
            super::prepare_control_socket(&state, &control, &b).is_err()
                && super::leaf(&control)?.is_some()
        );
        std::fs::remove_file(&control)?;
        let _direct = UnixListener::bind(&control)?;
        assert!(
            super::prepare_control_socket(&state, &control, &b).is_err()
                && super::leaf(&control)?.is_some()
        );
        drop(_direct);
        let pinned = super::observe_control(&control)?.ok_or("missing socket")?;
        let expired = se_proc::native_ipc::IpcIoBound {
            deadline: std::time::Instant::now(),
            cancelled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        assert!(
            super::remove_stale_socket(&control, &pinned, &expired).is_err()
                && super::leaf(&control)?.is_some(),
            "expired bound must preserve dead regular socket"
        );
        let sock_id = se_harness::LocalSocketId::local_socket(&control)?;
        let post_cancel = sock_id.remove_local_socket_if(&control, || {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "expired after probe",
            ))
        });
        assert!(
            post_cancel.is_err() && super::leaf(&control)?.is_some(),
            "post-verification bound failure must preserve dead regular socket"
        );
        super::prepare_control_socket(&state, &control, &b)?;
        assert!(super::leaf(&control)?.is_none() && std::fs::read(&target)? == b"daemon");
        std::fs::write(&control, b"not a socket")?;
        assert!(
            format!("{:?}", super::prepare_control_socket(&state, &control, &b))
                .contains("stop any Codex app-server")
        );
        let dir_err = format!("{:?}", super::refusal("root", &home, "bad mode", true));
        assert!(
            dir_err.contains("Preserve any other active sockets") && !dir_err.contains("remove it")
        );
        Ok(())
    }
}
