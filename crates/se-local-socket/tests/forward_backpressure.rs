//! Author sanity checks: a forwarded connection ends, and reports the server
//! gone, only when the server ends it, even while its upstream write is blocked.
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
    // socket buffers and blocks; then the server ends its side.
    std::thread::sleep(Duration::from_millis(500));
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
