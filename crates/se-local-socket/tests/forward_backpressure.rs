//! Author sanity checks: a forwarded connection reports the server gone only
//! when the server ends it and then refuses new connections, even while its
//! upstream write is blocked; a server that closes one connection (as a clean
//! WebSocket close does) leaves the forwarder serving.
#![cfg(unix)]
use se_local_socket::forward::{ENTRY, private_entry};
use std::{
    ffi::OsString,
    fs, io,
    io::Write,
    net::Shutdown,
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
type Check = Result<(), Box<dyn std::error::Error>>;

/// A directory this test created itself; only it is removed.
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!(
            "se-fwd-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Start a forwarder between a private socket and a fake server, and accept
/// its startup probe. The receiver yields the reason the forwarder ended.
fn forward(dir: &Path) -> io::Result<(PathBuf, UnixListener, mpsc::Receiver<io::Error>)> {
    let control = dir.join("control.sock");
    let downstream = dir.join("private.sock");
    let server = UnixListener::bind(&control)?;
    let (done, ended) = mpsc::channel();
    let args: Vec<OsString> = vec![
        "se".into(),
        ENTRY.into(),
        downstream.clone().into(),
        control.into(),
    ];
    std::thread::spawn(move || {
        if let Err(reason) = private_entry(&args) {
            let _ = done.send(reason);
        }
    });
    drop(server.accept()?);
    for _ in 0..200 {
        if downstream.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok((downstream, server, ended))
}

#[test]
fn server_close_ends_the_forwarder_while_its_upstream_write_is_blocked() -> Check {
    let scratch = Scratch::new()?;
    let (downstream, server, ended) = forward(&scratch.0)?;
    let mut client = UnixStream::connect(&downstream)?;
    std::thread::spawn(move || {
        let chunk = vec![7_u8; 64 * 1024];
        while client.write_all(&chunk).is_ok() {}
    });
    let (upstream, _) = server.accept()?;
    // The server never reads, so the forwarder's upstream write fills the
    // socket buffers and blocks; then the server stops listening and ends its
    // side. Its socket path remains, so a fresh connect is refused.
    std::thread::sleep(Duration::from_millis(500));
    drop(server);
    upstream.shutdown(Shutdown::Write)?;
    let reason = ended.recv_timeout(Duration::from_secs(10))?;
    assert_eq!(reason.to_string(), "app-server closed");
    Ok(())
}

#[test]
fn client_disconnect_does_not_end_the_forwarder() -> Check {
    let scratch = Scratch::new()?;
    let (downstream, server, ended) = forward(&scratch.0)?;
    let client = UnixStream::connect(&downstream)?;
    let (_upstream, _) = server.accept()?;
    drop(client);
    assert!(ended.recv_timeout(Duration::from_secs(1)).is_err());
    Ok(())
}

#[test]
fn server_closing_one_connection_while_listening_keeps_the_forwarder() -> Check {
    let scratch = Scratch::new()?;
    let (downstream, server, ended) = forward(&scratch.0)?;
    // Accept the forwarder's liveness probe while the server is still up.
    let probe = std::thread::spawn(move || -> io::Result<UnixListener> {
        let (first, _) = server.accept()?;
        // The server closes this connection first, as after a clean WebSocket
        // close, while the client is still connected.
        drop(first);
        drop(server.accept()?);
        Ok(server)
    });
    let client = UnixStream::connect(&downstream)?;
    assert!(ended.recv_timeout(Duration::from_secs(1)).is_err());
    let server = probe.join().map_err(|_| "probe thread panicked")??;
    drop(client);
    // The forwarder still serves a fresh connection.
    let mut again = UnixStream::connect(&downstream)?;
    let (mut upstream, _) = server.accept()?;
    again.write_all(b"ping")?;
    let mut buffer = [0_u8; 4];
    io::Read::read_exact(&mut upstream, &mut buffer)?;
    assert_eq!(&buffer, b"ping");
    Ok(())
}
