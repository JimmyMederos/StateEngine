//! A Windows AF_UNIX connection as a tokio stream.
use std::{io, path::Path, sync::Arc, time::Duration};

/// tokio has no Windows AF_UNIX stream, so a connection is bridged to an
/// in-process duplex by two worker threads over one nonblocking socket. They
/// wait on readiness, never a socket timeout, so an idle connection stays
/// valid. Dropping the bridge cancels both: each re-checks within one tick, and
/// the dropped duplex ends any wait on the host side.
pub struct Bridge {
    inner: tokio::io::DuplexStream,
    cancel: Arc<std::sync::atomic::AtomicBool>,
}

const BRIDGE_TICK: Duration = Duration::from_millis(250);

impl Drop for Bridge {
    fn drop(&mut self) {
        self.cancel
            .store(true, std::sync::atomic::Ordering::Release);
        // Dropping inner wakes any worker waiting on the duplex.
    }
}

impl Bridge {
    async fn finish_start(
        self,
        first: std::thread::JoinHandle<()>,
        second: io::Result<std::thread::JoinHandle<()>>,
    ) -> io::Result<Self> {
        if let Err(error) = second {
            drop(self);
            let joined = tokio::task::spawn_blocking(move || first.join().is_ok()).await;
            if !matches!(joined, Ok(true)) {
                return Err(io::Error::other(format!(
                    "{error}; inbound socket worker did not join"
                )));
            }
            return Err(error);
        }
        Ok(self)
    }
}

impl tokio::io::AsyncRead for Bridge {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Bridge {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) async fn open(path: &Path) -> io::Result<Bridge> {
    use std::os::windows::io::AsRawSocket;
    use std::sync::atomic::{AtomicBool, Ordering};
    let path = path.to_owned();
    let stream = tokio::task::spawn_blocking(move || uds_windows::UnixStream::connect(path))
        .await
        .map_err(io::Error::other)??;
    stream.set_nonblocking(true)?;
    let socket = Arc::new(stream);
    let raw = socket.as_raw_socket();
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let (mut from_host, mut to_host) = tokio::io::split(theirs);
    let cancel = Arc::new(AtomicBool::new(false));
    // Wait for readiness one tick at a time; false once cancelled or failed.
    let ready = move |stop: &AtomicBool, write: bool| loop {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        match super::ready::socket_ready(raw, write, BRIDGE_TICK) {
            Ok(true) => return true,
            Ok(false) => {}
            Err(_) => return false,
        }
    };
    let inbound = tokio::runtime::Handle::current();
    let outbound = inbound.clone();
    let (reader, stop_in) = (Arc::clone(&socket), Arc::clone(&cancel));
    let first = std::thread::Builder::new()
        .name("se-codex-socket-in".into())
        .spawn(move || {
            use std::io::Read;
            use tokio::io::AsyncWriteExt;
            let mut buffer = vec![0_u8; 64 * 1024];
            while ready(&stop_in, false) {
                match (&*reader).read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        if inbound
                            .block_on(to_host.write_all(&buffer[..read]))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => break,
                }
            }
            let _ = inbound.block_on(to_host.shutdown());
        })?;
    let (writer, stop_out) = (Arc::clone(&socket), Arc::clone(&cancel));
    let second = std::thread::Builder::new()
        .name("se-codex-socket-out".into())
        .spawn(move || {
            use std::io::Write;
            use tokio::io::AsyncReadExt;
            let mut buffer = vec![0_u8; 64 * 1024];
            'pump: while let Ok(read @ 1..) = outbound.block_on(from_host.read(&mut buffer)) {
                let mut sent = 0;
                while sent < read {
                    if !ready(&stop_out, true) {
                        break 'pump;
                    }
                    match (&*writer).write(&buffer[sent..read]) {
                        Ok(0) => break 'pump,
                        Ok(written) => sent += written,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => break 'pump,
                    }
                }
            }
            // Half-close: the server's last frames still reach the host.
            let _ = writer.shutdown(std::net::Shutdown::Write);
        });
    Bridge {
        inner: ours,
        cancel,
    }
    .finish_start(first, second)
    .await
}

#[cfg(test)]
#[test]
fn failed_start_releases_a_full_duplex_on_current_thread() -> io::Result<()> {
    use std::{sync::mpsc, thread};
    use tokio::io::AsyncWriteExt;

    let (sender, finished) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        let check = || -> io::Result<()> {
            tokio::runtime::Builder::new_current_thread()
                .build()?
                .block_on(async {
                    let (inner, mut writer) = tokio::io::duplex(64 * 1024);
                    writer.write_all(&vec![0; 64 * 1024]).await?;
                    let runtime = tokio::runtime::Handle::current();
                    let first = thread::Builder::new().spawn(move || {
                        assert!(runtime.block_on(writer.write_all(b"next")).is_err());
                    })?;
                    let bridge = Bridge {
                        inner,
                        cancel: Arc::default(),
                    };
                    let result = bridge
                        .finish_start(first, Err(io::Error::other("worker start failed")))
                        .await;
                    assert!(
                        matches!(result, Err(error) if error.to_string() == "worker start failed")
                    );
                    Ok(())
                })
        };
        if sender.send(check()).is_err() {
            eprintln!("socket teardown check exceeded its deadline");
        }
    })?;
    finished
        .recv_timeout(Duration::from_secs(5))
        .map_err(io::Error::other)?
}
