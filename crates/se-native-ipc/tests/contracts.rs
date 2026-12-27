#![cfg(any(target_os = "linux", target_os = "macos"))]

use se_native_ipc::{
    IpcIoBound, IpcNativeErrorCode as Code, IpcPeerSide, NativeUnixEndpoint,
    NativeUnixSocketCleanup, NativeUnixStream, UnixSocketPaths, observe_ipc_peer, observe_ipc_self,
    remove_socket_link,
};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    os::{
        fd::AsFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
            net::UnixListener,
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

type Check = Result<(), Box<dyn std::error::Error>>;
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        // Keep the fixture independent of long TMPDIR overrides and sun_path.
        let root = fs::canonicalize("/tmp")?.join(format!(
            "se-ipc-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Self(root))
    }

    fn socket(&self) -> PathBuf {
        self.0.join("ipc.sock")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("failed to clean IPC fixture: {error}");
        }
    }
}

fn bound(timeout: Duration) -> IpcIoBound {
    IpcIoBound {
        deadline: Instant::now() + timeout,
        cancelled: Arc::new(AtomicBool::new(false)),
    }
}

fn generous() -> IpcIoBound {
    bound(Duration::from_secs(5))
}

#[test]
fn runtime_path_rejects_invalid_state_paths_before_touching_disk() {
    let paths = UnixSocketPaths::default();
    for value in ["relative", "/state/../other", "/with\0nul", ""] {
        let path = Path::new(value);
        assert_eq!(
            paths.expected_path(path).err().map(|e| e.code),
            Some(Code::UnsafeEndpoint)
        );
        assert_eq!(
            paths.prepare(path, &generous()).err().map(|e| e.code),
            Some(Code::UnsafeEndpoint)
        );
    }
}

#[test]
fn long_state_path_uses_a_short_stable_address_keyed_by_state() -> Check {
    let temp = Scratch::new()?;
    let paths = UnixSocketPaths {
        temporary_directory: Some(temp.0.clone()),
        ..UnixSocketPaths::default()
    };
    let state = temp.0.join("a".repeat(170));
    let other = temp.0.join("b".repeat(170));
    let short = paths.expected_path(&state)?;
    assert!(short.starts_with(&temp.0));
    assert_eq!(paths.expected_path(&state)?, short);
    assert_ne!(paths.expected_path(&other)?, short);
    assert!(!short.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn runtime_override_checks_exact_linux_socket_byte_limit() -> Check {
    let root = "/".to_owned() + &"a".repeat(56);
    let paths = UnixSocketPaths {
        runtime_directory: Some(PathBuf::from(&root)),
        ..UnixSocketPaths::default()
    };
    assert_eq!(
        paths.expected_path(Path::new("/state"))?.as_os_str().len(),
        108 - 1
    );
    let too_long = UnixSocketPaths {
        runtime_directory: Some(PathBuf::from(root + "a")),
        ..paths
    };
    assert_eq!(
        too_long
            .expected_path(Path::new("/state"))
            .err()
            .map(|e| e.code),
        Some(Code::UnsafeEndpoint)
    );
    Ok(())
}

#[test]
fn prepared_address_agrees_with_expected_and_enforces_private_parent() -> Check {
    let state = Scratch::new()?;
    let paths = UnixSocketPaths::default();
    let address = paths.prepare(&state.0, &generous())?;
    assert_eq!(address, paths.expected_path(&state.0)?);
    let parent = address.parent().ok_or("expected a parent")?;
    assert_eq!(fs::metadata(parent)?.permissions().mode() & 0o777, 0o700);

    fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
    assert!(paths.prepare(&state.0, &generous()).is_err());
    assert!(NativeUnixEndpoint::bind(&address).is_err());
    assert_eq!(fs::metadata(parent)?.permissions().mode() & 0o777, 0o755);
    assert!(!address.exists());
    Ok(())
}

#[test]
fn real_socket_peer_matches_native_self_on_both_ends() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.socket();
    let endpoint = NativeUnixEndpoint::bind(&path)?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    let expected = observe_ipc_self()?;
    let mut client = NativeUnixStream::connect(&path, generous())?;
    let (mut server, _) = endpoint.listener().accept()?;
    for (channel, side) in [
        (client.channel(), IpcPeerSide::Client),
        (server.as_fd(), IpcPeerSide::Server),
    ] {
        let checked = observe_ipc_peer(channel, side)?;
        assert_eq!(checked.pid(), std::process::id());
        assert_eq!(checked.binding(), expected.binding());
    }
    client.write_all(b"ping")?;
    let mut server_bytes = [0; 4];
    server.read_exact(&mut server_bytes)?;
    assert_eq!(&server_bytes, b"ping");
    server.write_all(b"pong")?;
    let mut client_bytes = [0; 4];
    client.read_exact(&mut client_bytes)?;
    assert_eq!(&client_bytes, b"pong");
    drop((client, server));
    endpoint.close()?;
    assert!(!path.exists());
    Ok(())
}

#[test]
fn connect_refuses_expired_and_cancelled_bounds() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.socket();
    let endpoint = NativeUnixEndpoint::bind(&path)?;
    let cancelled = generous();
    cancelled.cancelled.store(true, Ordering::Release);
    for (bound, expected) in [
        (bound(Duration::ZERO), Code::TimedOut),
        (cancelled, Code::Cancelled),
    ] {
        assert_eq!(
            NativeUnixStream::connect(&path, bound)
                .err()
                .map(|e| e.code),
            Some(expected)
        );
        assert_eq!(
            endpoint.listener().accept().err().map(|e| e.kind()),
            Some(ErrorKind::WouldBlock)
        );
    }
    endpoint.close()?;
    Ok(())
}

#[test]
fn idle_read_times_out_and_stream_can_take_a_new_bound() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.socket();
    let endpoint = NativeUnixEndpoint::bind(&path)?;
    let mut client = NativeUnixStream::connect(&path, generous())?;
    let (mut server, _) = endpoint.listener().accept()?;
    let start = Instant::now();
    let timeout = Duration::from_millis(40);
    client.set_bound(bound(timeout));
    let mut byte = [0; 1];
    assert_eq!(
        client.read(&mut byte).err().map(|e| e.kind()),
        Some(ErrorKind::TimedOut)
    );
    assert!(start.elapsed() >= timeout);
    assert!(start.elapsed() < Duration::from_secs(5));

    server.write_all(b"x")?;
    client.set_bound(generous());
    client.read_exact(&mut byte)?;
    assert_eq!(&byte, b"x");
    drop((client, server));
    endpoint.close()?;
    Ok(())
}

#[test]
fn backpressured_write_respects_original_deadline() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.socket();
    let endpoint = NativeUnixEndpoint::bind(&path)?;
    let mut client = NativeUnixStream::connect(&path, generous())?;
    let (server, _) = endpoint.listener().accept()?;
    let bytes = vec![7; 4 * 1024 * 1024];
    let start = Instant::now();
    let timeout = Duration::from_millis(60);
    client.set_bound(bound(timeout));
    assert_eq!(
        client.write_all(&bytes).err().map(|e| e.kind()),
        Some(ErrorKind::TimedOut)
    );
    assert!(start.elapsed() >= timeout);
    assert!(start.elapsed() < Duration::from_secs(5));
    drop((client, server));
    endpoint.close()?;
    Ok(())
}

#[test]
fn stale_cleanup_distinguishes_absence_live_and_stale() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.socket();
    let deadline = generous();
    assert!(NativeUnixSocketCleanup::observe(&path, &deadline)?.is_none());
    let endpoint = NativeUnixEndpoint::bind(&path)?;
    assert_eq!(
        NativeUnixSocketCleanup::observe(&path, &deadline)
            .err()
            .map(|e| e.code),
        Some(Code::AlreadyExists)
    );
    assert!(path.exists());
    drop(endpoint);

    let observed =
        NativeUnixSocketCleanup::observe(&path, &deadline)?.ok_or("missing stale socket")?;
    observed.compare_remove(&deadline)?;
    assert!(!path.exists());
    Ok(())
}

#[test]
fn stale_cleanup_keeps_replacement_socket_and_cancelled_entry() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.socket();
    let original = scratch.0.join("original.sock");
    drop(NativeUnixEndpoint::bind(&path)?);
    let observed =
        NativeUnixSocketCleanup::observe(&path, &generous())?.ok_or("missing stale socket")?;
    let cancelled = generous();
    cancelled.cancelled.store(true, Ordering::Release);
    assert_eq!(
        observed.compare_remove(&cancelled).err().map(|e| e.code),
        Some(Code::Cancelled)
    );

    let observed =
        NativeUnixSocketCleanup::observe(&path, &generous())?.ok_or("missing stale socket")?;
    fs::rename(&path, &original)?;
    let replacement = NativeUnixEndpoint::bind(&path)?;
    assert_eq!(
        observed.compare_remove(&generous()).err().map(|e| e.code),
        Some(Code::PeerChanged)
    );
    assert!(original.exists());
    assert!(NativeUnixStream::connect(&path, generous()).is_ok());
    replacement.close()?;
    Ok(())
}

#[test]
fn cleanup_and_bind_preserve_non_socket_entries() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.socket();
    fs::write(&path, b"keep")?;
    assert!(NativeUnixEndpoint::bind(&path).is_err());
    assert!(NativeUnixSocketCleanup::observe(&path, &generous()).is_err());
    assert_eq!(fs::read(&path)?, b"keep");
    fs::remove_file(&path)?;

    let target = scratch.0.join("target.sock");
    let listener = UnixListener::bind(&target)?;
    symlink(&target, &path)?;
    assert!(NativeUnixEndpoint::bind(&path).is_err());
    assert!(NativeUnixSocketCleanup::observe(&path, &generous()).is_err());
    assert!(fs::symlink_metadata(&path)?.is_symlink());
    assert!(target.exists());
    drop(listener);
    Ok(())
}

#[test]
fn cancelled_connect_does_not_consume_listener_capacity_and_can_retry() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.socket();
    let endpoint = NativeUnixEndpoint::bind(&path)?;
    let cancelled = generous();
    let signal = Arc::clone(&cancelled.cancelled);
    signal.store(true, Ordering::Release);
    let result = NativeUnixStream::connect(&path, cancelled);
    assert_eq!(result.err().map(|error| error.code), Some(Code::Cancelled));
    assert_eq!(
        endpoint.listener().accept().err().map(|e| e.kind()),
        Some(ErrorKind::WouldBlock)
    );

    let mut client = NativeUnixStream::connect(&path, generous())?;
    let (mut accepted, _) = endpoint.listener().accept()?;
    accepted.write_all(b"retry")?;
    let mut buf = [0; 5];
    client.read_exact(&mut buf)?;
    assert_eq!(&buf, b"retry");
    drop((client, accepted));
    endpoint.close()?;
    Ok(())
}

#[test]
fn cancelling_connected_io_does_not_consume_pending_bytes() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.socket();
    let endpoint = NativeUnixEndpoint::bind(&path)?;
    let mut client = NativeUnixStream::connect(&path, generous())?;
    let (mut server, _) = endpoint.listener().accept()?;
    server.write_all(b"pending")?;

    let cancelled = generous();
    cancelled.cancelled.store(true, Ordering::Release);
    client.set_bound(cancelled);
    let mut bytes = [0; 7];
    assert_eq!(
        client.read(&mut bytes).err().map(|e| e.kind()),
        Some(ErrorKind::Interrupted)
    );
    assert_eq!(
        client.write(b"refused").err().map(|e| e.kind()),
        Some(ErrorKind::Interrupted)
    );

    client.set_bound(generous());
    client.read_exact(&mut bytes)?;
    assert_eq!(&bytes, b"pending");
    client.write_all(b"allowed")?;
    server.read_exact(&mut bytes)?;
    assert_eq!(&bytes, b"allowed");
    drop((client, server));
    endpoint.close()?;
    Ok(())
}

#[test]
fn peer_observation_refuses_non_socket_descriptors_and_expired_proofs() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.socket();
    let endpoint = NativeUnixEndpoint::bind(&path)?;
    let file = fs::File::open(&scratch.0)?;
    assert!(observe_ipc_peer(file.as_fd(), IpcPeerSide::Client).is_err());

    let client = NativeUnixStream::connect(&path, generous())?;
    let (server, _) = endpoint.listener().accept()?;
    use se_native_ipc::observe_ipc_peer_bounded;
    let result =
        observe_ipc_peer_bounded(server.as_fd(), IpcPeerSide::Server, &bound(Duration::ZERO));
    assert_eq!(result.err().map(|error| error.code), Some(Code::TimedOut));
    drop((client, server));
    endpoint.close()?;
    Ok(())
}

#[test]
fn close_preserves_socket_in_a_replaced_parent_directory() -> Check {
    let scratch = Scratch::new()?;
    let parent = scratch.0.join("run");
    let previous = scratch.0.join("previous");
    fs::DirBuilder::new().mode(0o700).create(&parent)?;
    let path = parent.join("ipc.sock");
    let endpoint = NativeUnixEndpoint::bind(&path)?;

    fs::rename(&parent, &previous)?;
    fs::DirBuilder::new().mode(0o700).create(&parent)?;
    let replacement = NativeUnixEndpoint::bind(&path)?;
    assert_eq!(
        endpoint.close().err().map(|error| error.code),
        Some(Code::PeerChanged)
    );
    assert!(previous.join("ipc.sock").exists());
    assert!(NativeUnixStream::connect(&path, generous()).is_ok());
    replacement.close()?;
    Ok(())
}

#[test]
fn stale_socket_is_not_removed_after_custody_directory_is_replaced() -> Check {
    let scratch = Scratch::new()?;
    let parent = scratch.0.join("run");
    let previous = scratch.0.join("previous");
    fs::DirBuilder::new().mode(0o700).create(&parent)?;
    let path = parent.join("ipc.sock");
    drop(NativeUnixEndpoint::bind(&path)?);
    let observed = NativeUnixSocketCleanup::observe(&path, &generous())?
        .ok_or("expected original stale socket")?;

    fs::rename(&parent, &previous)?;
    fs::DirBuilder::new().mode(0o700).create(&parent)?;
    drop(NativeUnixEndpoint::bind(&path)?);
    assert_eq!(
        observed
            .compare_remove(&generous())
            .err()
            .map(|error| error.code),
        Some(Code::PeerChanged)
    );
    assert!(path.exists());
    assert!(previous.join("ipc.sock").exists());
    Ok(())
}

#[test]
fn a_socket_link_goes_in_place_and_what_it_names_is_never_touched() -> Check {
    let scratch = Scratch::new()?;
    let outside = Scratch::new()?;
    let target = outside.0.join("daemon.sock");
    fs::write(&target, b"daemon")?;
    let before = fs::metadata(&target)?;
    let link = scratch.socket();
    for named in [
        target.as_path(),
        outside.0.as_path(),
        &outside.0.join("gone"),
    ] {
        symlink(named, &link)?;
        assert!(
            remove_socket_link(&link, None, &generous())?,
            "the link was not reported removed"
        );
        assert_eq!(
            fs::symlink_metadata(&link).err().map(|e| e.kind()),
            Some(ErrorKind::NotFound)
        );
    }
    assert!(
        !remove_socket_link(&link, None, &generous())?,
        "absence was reported as a removal"
    );
    let after = fs::metadata(&target)?;
    assert_eq!(fs::read(&target)?, b"daemon");
    assert_eq!((after.ino(), after.mtime()), (before.ino(), before.mtime()));
    assert_eq!(fs::read_dir(&outside.0)?.count(), 1);
    Ok(())
}

#[test]
fn socket_link_removal_keeps_every_other_entry_and_unsafe_parent() -> Check {
    let scratch = Scratch::new()?;
    let entry = scratch.socket();
    fs::write(&entry, b"kept")?;
    let refused = remove_socket_link(&entry, None, &generous())
        .err()
        .map(|e| e.code);
    assert_eq!(refused, Some(Code::UnsafeEndpoint));
    assert_eq!(fs::read(&entry)?, b"kept");
    fs::remove_file(&entry)?;
    drop(UnixListener::bind(&entry)?);
    let refused = remove_socket_link(&entry, None, &generous())
        .err()
        .map(|e| e.code);
    assert_eq!(refused, Some(Code::UnsafeEndpoint));
    fs::remove_file(&entry)?;
    symlink("/nonexistent-socket-target", &entry)?;
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o755))?;
    let refused = remove_socket_link(&entry, None, &generous())
        .err()
        .map(|e| e.code);
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o700))?;
    assert!(refused.is_some(), "a link in a shared folder was removed");
    assert!(fs::symlink_metadata(&entry)?.file_type().is_symlink());
    let real = Scratch::new()?;
    let alias = scratch.0.join("alias");
    symlink(&real.0, &alias)?;
    symlink("/nonexistent-socket-target", real.0.join("s"))?;
    assert!(
        remove_socket_link(&alias.join("s"), None, &generous()).is_err(),
        "a linked parent was followed"
    );
    assert!(
        fs::symlink_metadata(real.0.join("s"))?
            .file_type()
            .is_symlink()
    );
    Ok(())
}

#[test]
fn socket_link_removal_refuses_a_live_listener() -> Check {
    let scratch = Scratch::new()?;
    let daemon = Scratch::new()?;
    let live_target = daemon.socket();
    let _listener = UnixListener::bind(&live_target)?;
    let link = scratch.socket();
    symlink(&live_target, &link)?;
    let refused = remove_socket_link(&link, None, &generous())
        .err()
        .map(|e| e.code);
    assert_eq!(refused, Some(Code::AlreadyExists));
    assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
    // Stale link with expired deadline must fail with TimedOut and stay intact.
    let stale_link = scratch.0.join("stale.sock");
    symlink(daemon.0.join("missing"), &stale_link)?;
    let expired = bound(Duration::ZERO);
    let err = match remove_socket_link(&stale_link, None, &expired) {
        Err(e) => e,
        Ok(_) => return Err("expired deadline passed".into()),
    };
    assert_eq!(err.source.kind(), ErrorKind::TimedOut);
    assert!(fs::symlink_metadata(&stale_link)?.file_type().is_symlink());
    // Mismatched expected (dev, ino) must refuse PeerChanged even for a dead link.
    let mismatch = match remove_socket_link(&stale_link, Some((0, 0)), &generous()) {
        Err(e) => e,
        Ok(_) => return Err("wrong id removed".into()),
    };
    assert_eq!(mismatch.code, Code::PeerChanged);
    assert!(fs::symlink_metadata(&stale_link)?.file_type().is_symlink());
    Ok(())
}

#[test]
fn default_peer_proof_timeout_covers_cold_disk_and_explicit_zero_bound_times_out() -> Check {
    use std::os::fd::AsFd;
    assert_eq!(
        se_native_ipc::DEFAULT_PEER_PROOF_TIMEOUT,
        Duration::from_secs(20)
    );
    let (client, server) = std::os::unix::net::UnixStream::pair()?;
    let err = se_native_ipc::observe_ipc_peer_bounded(
        server.as_fd(),
        IpcPeerSide::Server,
        &bound(Duration::ZERO),
    )
    .err()
    .ok_or("zero peer proof bound must time out")?;
    assert_eq!(err.code, Code::TimedOut);
    drop(client);
    Ok(())
}

#[test]
fn claim_witness_distinguishes_peer_eof_timeout_and_cancellation() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.socket();
    let endpoint = NativeUnixEndpoint::bind(&path)?;
    let pair = || -> Result<_, Box<dyn std::error::Error>> {
        let client = NativeUnixStream::connect(&path, generous())?;
        Ok((client, endpoint.listener().accept()?.0))
    };
    let (client, peer) = pair()?;
    drop(peer);
    assert_eq!(client.wait_for_close(Duration::from_secs(5))?, 0);

    let (client, _peer) = pair()?;
    let timeout = Duration::from_millis(40);
    let start = Instant::now();
    assert_eq!(
        client.wait_for_close(timeout).err().map(|e| e.kind()),
        Some(ErrorKind::TimedOut)
    );
    assert!(start.elapsed() >= timeout && start.elapsed() < Duration::from_secs(5));

    let (mut client, _other) = pair()?;
    let cancelled = generous();
    cancelled.cancelled.store(true, Ordering::Release);
    client.set_bound(cancelled);
    assert_eq!(
        client.wait_for_close(timeout).err().map(|e| e.kind()),
        Some(ErrorKind::Interrupted)
    );
    endpoint.close()?;
    Ok(())
}
