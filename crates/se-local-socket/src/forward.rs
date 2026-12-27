//! One agent's forwarder to its login's shared Codex app-server.
//!
//! The agent's native process is this forwarder, not a Codex process, so the
//! login keeps one app-server and one token owner however many agents run.
//!
//! On a private socket it is a byte pipe: every connection the host (or an
//! attended terminal) opens gets its own fresh connection to the login's control
//! socket, and the client's own protocol runs end to end. The stock server keeps
//! a running turn when a client connection closes, so a host that dies or
//! restarts loses only its connection; the next host connects again and resumes
//! the thread. A server that closes one connection (a clean WebSocket close)
//! still serves; the forwarder ends only once the control socket refuses a
//! fresh connection, as the server is then gone. AF_UNIX on Windows too.
use std::{
    ffi::OsString,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub const ENTRY: &str = "--stateengine-private-codex-forward";

#[cfg(unix)]
type Upstream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Upstream = uds_windows::UnixStream;
#[cfg(unix)]
type Listener = std::os::unix::net::UnixListener;
#[cfg(windows)]
type Listener = uds_windows::UnixListener;

#[derive(Clone, Copy)]
struct ExpectedPeer {
    pid: u32,
    birth: Option<u64>,
}

fn parse_expected_peer(flags: &[OsString]) -> io::Result<Option<ExpectedPeer>> {
    fn set<T: std::str::FromStr>(slot: &mut Option<T>, raw: &str, name: &str) -> io::Result<()> {
        if slot.is_some() {
            return Err(io::Error::other(format!("duplicate --{name} argument")));
        }
        let parsed = raw.parse().ok();
        *slot = Some(parsed.ok_or_else(|| io::Error::other(format!("invalid --{name} argument")))?);
        Ok(())
    }
    let (mut pid, mut birth) = (None::<u32>, None::<u64>);
    for flag in flags {
        let text = flag
            .to_str()
            .ok_or_else(|| io::Error::other("non-UTF-8 forwarder argument"))?;
        if let Some(raw) = text.strip_prefix("--expected-peer-pid=") {
            set(&mut pid, raw, "expected-peer-pid")?;
        } else if let Some(raw) = text.strip_prefix("--expected-peer-birth=") {
            set(&mut birth, raw, "expected-peer-birth")?;
        } else {
            return Err(io::Error::other(
                "the forwarder takes a downstream socket, a control socket, and optional expected peer flags",
            ));
        }
    }
    match (pid, birth) {
        (None, None) => Ok(None),
        (Some(0), _) => Err(io::Error::other("invalid --expected-peer-pid argument")),
        (Some(pid), birth) => Ok(Some(ExpectedPeer { pid, birth })),
        (None, Some(_)) => Err(io::Error::other(
            "--expected-peer-birth requires --expected-peer-pid",
        )),
    }
}

/// `se ENTRY <private socket> <control socket> [--expected-peer-pid=<pid>] [--expected-peer-birth=<filetime>]`.
/// Returns when the agent's provider has ended.
pub fn private_entry(args: &[OsString]) -> io::Result<()> {
    let (downstream, control, expected_peer) = match args {
        [_, _, downstream, control, rest @ ..] => (downstream, control, parse_expected_peer(rest)?),
        _ => {
            return Err(io::Error::other(
                "the forwarder takes a downstream socket and a control socket",
            ));
        }
    };
    let control = PathBuf::from(control);
    if !control.is_absolute() {
        return Err(io::Error::other("the control socket path must be absolute"));
    }
    // Refuse at once, rather than at the first host connection, when the
    // login's server is not there (or does not match the verified peer identity).
    let initial = Upstream::connect(&control)?;
    verify_upstream_peer(&initial, expected_peer)?;
    drop(initial);
    pipe_socket(Path::new(downstream), control, expected_peer)
}

fn verify_upstream_peer(stream: &Upstream, expected_peer: Option<ExpectedPeer>) -> io::Result<()> {
    let Some(expected) = expected_peer else {
        return Ok(());
    };
    #[cfg(windows)]
    let observed = {
        use std::os::windows::io::AsSocket;
        se_proc::native_ipc::local_socket::peer_identity(stream.as_socket())
    };
    #[cfg(not(windows))]
    let observed: Option<(u32, u64)> = {
        let _ = stream;
        None
    };
    match observed {
        Some((actual_pid, actual_birth))
            if actual_pid == expected.pid && expected.birth.is_none_or(|b| b == actual_birth) =>
        {
            Ok(())
        }
        Some((actual_pid, actual_birth)) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Codex control socket peer ({actual_pid}, birth {actual_birth}) does not match verified server ({}, birth {:?})",
                expected.pid, expected.birth
            ),
        )),
        None => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "could not verify Codex control socket peer identity against PID {}",
                expected.pid
            ),
        )),
    }
}

/// Which side ended a [`pump`]: the reader, at EOF (`None`) or with an error,
/// or the writer.
enum End {
    Read(Option<io::Error>),
    Write,
}

/// Copy `from` to `to` until either side stops.
fn pump(from: &mut impl Read, to: &mut impl Write) -> End {
    let mut buffer = [0; 8 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return End::Read(None),
            Ok(n) if to.write_all(&buffer[..n]).is_err() => return End::Write,
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(e) => return End::Read(Some(e)),
        }
    }
}

/// Only an absent or refusing control socket means the login's server is gone.
fn server_absent(e: &io::Error) -> bool {
    let refused = [io::ErrorKind::NotFound, io::ErrorKind::ConnectionRefused].contains(&e.kind());
    refused || (cfg!(windows) && e.raw_os_error() == Some(10050))
}

/// Serve the private socket until the server stops accepting connections.
fn pipe_socket(
    path: &Path,
    control: PathBuf,
    expected_peer: Option<ExpectedPeer>,
) -> io::Result<()> {
    use std::net::Shutdown;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let listener = Listener::bind(path)?;
    // The host accepts only an owner-only endpoint; the directory is private too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    // What this forwarder bound, so its exit removes only that endpoint.
    let bound = crate::identity::ObjectId::local_socket(path)?;
    let (ended, server_gone) = std::sync::mpsc::channel::<io::Error>();
    std::thread::Builder::new()
        .name("se-codex-forward-accept".into())
        .spawn(move || {
            for mut client in listener.incoming().flatten() {
                let control = control.clone();
                let ended = ended.clone();
                let _ = std::thread::Builder::new()
                    .name("se-codex-forward-connection".into())
                    .spawn(move || {
                        let mut server = match Upstream::connect(&control) {
                            Ok(server) => server,
                            // Any other failure ends only this one connection.
                            Err(e) if server_absent(&e) => {
                                let _ = ended.send(io::Error::other(
                                    "the login's app-server no longer accepts connections",
                                ));
                                return;
                            }
                            Err(_) => return,
                        };
                        if let Err(mismatch) = verify_upstream_peer(&server, expected_peer) {
                            let _ = ended.send(mismatch);
                            return;
                        }
                        let (Ok(mut client_in), Ok(mut server_out)) =
                            (client.try_clone(), server.try_clone())
                        else {
                            return;
                        };
                        // Only the client's own end marks it gone and shuts upstream;
                        // a failed upstream write is left for the server read to judge.
                        let client_left = Arc::new(AtomicBool::new(false));
                        let left = Arc::clone(&client_left);
                        let to_server = std::thread::spawn(move || {
                            if let End::Read(_) = pump(&mut client_in, &mut server_out) {
                                left.store(true, Ordering::Release);
                                let _ = server_out.shutdown(Shutdown::Both);
                            }
                        });
                        // Only upstream EOF or a read error indicates server loss.
                        let upstream_end = match pump(&mut server, &mut client) {
                            End::Read(None) => Some(io::Error::other("app-server closed")),
                            End::Read(failure) => failure,
                            End::Write => None,
                        };
                        // Attribute before our own shutdowns; then close both, as
                        // closing the client never wakes a blocked upstream write.
                        let client_finished = client_left.load(Ordering::Acquire);
                        let _ = client.shutdown(Shutdown::Both);
                        let _ = server.shutdown(Shutdown::Both);
                        // Probe whether the server still accepts; report before the
                        // join, which a blocked upstream write can delay.
                        if !client_finished && let Some(end) = upstream_end {
                            let gone = match Upstream::connect(&control) {
                                Ok(probe) => verify_upstream_peer(&probe, expected_peer).err(),
                                Err(e) => server_absent(&e).then_some(end),
                            };
                            if let Some(reason) = gone {
                                let _ = ended.send(reason);
                            }
                        }
                        let _ = to_server.join();
                    });
            }
        })?;
    let reason = server_gone
        .recv()
        .unwrap_or_else(|_| io::Error::other("the private socket stopped accepting"));
    // Remove only the endpoint this forwarder bound; anything else is kept.
    if let Err(error) = bound.remove_local_socket(path) {
        let _ = writeln!(
            io::stderr().lock(),
            "codex forwarder: {} was not removed: {error}",
            path.display()
        );
    }
    Err(reason)
}
