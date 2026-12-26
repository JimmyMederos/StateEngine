//! A Windows AF_UNIX connection as a tokio stream.
use se_proc::native_ipc::local_socket::{SocketTransfer, TransferCancel};
use std::{
    io::{self, Write},
    net::Shutdown,
    path::Path,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    thread::JoinHandle,
};
use tokio::{
    io::{
        AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf, duplex,
    },
    runtime::Handle,
    sync::Notify,
};
use uds_windows::UnixStream;

#[cfg(test)]
mod tests;

const BUFFER: usize = 64 * 1024;

type Transfer = SocketTransfer<Arc<UnixStream>, Arc<TransferCancel>>;

/// tokio has no Windows AF_UNIX stream, so a connection is bridged to the host
/// by two worker threads over one socket. Each blocks on its own transfer
/// without a timeout, so an idle connection stays valid and costs no wakes.
///
/// Each direction has its own in-process pipe, so a worker that ends always
/// wakes the host side of its direction. A clean end closes only that
/// direction. A failure ends both: the host reads what already arrived, and
/// then every call reports the failure. Dropping the bridge cancels both
/// transfers at once, and the dropped pipes end any wait on the host side.
pub struct Bridge {
    incoming: DuplexStream,
    outgoing: DuplexStream,
    ending: Arc<Ending>,
}

/// How a connection ended, shared by the host side and both workers.
struct Ending {
    cancel: Arc<TransferCancel>,
    /// The peer closed its direction cleanly.
    closed: AtomicBool,
    /// The first failure of either worker.
    failure: OnceLock<io::Error>,
    /// Wakes the outbound worker while it waits for the host.
    failed: Notify,
}

impl Ending {
    fn new() -> io::Result<Self> {
        Ok(Self {
            cancel: Arc::new(TransferCancel::new()?),
            closed: AtomicBool::new(false),
            failure: OnceLock::new(),
            failed: Notify::new(),
        })
    }

    /// Record a worker's failure before anything it wakes can look for it.
    fn fail(&self, error: io::Error) {
        self.failure.get_or_init(|| error);
        self.cancel();
        self.failed.notify_one();
    }

    fn cancel(&self) {
        if let Err(error) = self.cancel.cancel() {
            let _ = writeln!(
                io::stderr().lock(),
                "local socket bridge: its workers were not cancelled: {error}"
            );
        }
    }

    /// The recorded failure, repeated for each call that meets it.
    fn failure(&self) -> Option<io::Error> {
        let error = self.failure.get()?;
        let repeated = match error.raw_os_error() {
            Some(code) => io::Error::from_raw_os_error(code),
            None => io::Error::new(error.kind(), error.to_string()),
        };
        // Callers retry these kinds or wait for a wake, and an ended connection
        // has neither to offer, so the system error becomes the cause instead.
        Some(match repeated.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => io::Error::other(repeated),
            _ => repeated,
        })
    }

    fn check(&self) -> io::Result<()> {
        self.failure().map_or(Ok(()), Err)
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        // The dropped pipes then wake any worker waiting on the host.
        self.ending.cancel();
    }
}

impl Bridge {
    async fn finish_start(
        self,
        first: JoinHandle<()>,
        second: io::Result<JoinHandle<()>>,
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

impl AsyncRead for Bridge {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let (room, before) = (buf.remaining(), buf.filled().len());
        ready!(Pin::new(&mut self.incoming).poll_read(cx, buf))?;
        let drained = room > 0 && buf.filled().len() == before;
        if drained {
            // A failure outranks a close that the last receive may have seen.
            self.ending.check()?;
            if !self.ending.closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the inbound socket worker stopped before the peer closed",
                )));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Bridge {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.ending.check()?;
        let written = ready!(Pin::new(&mut self.outgoing).poll_write(cx, buf));
        // A worker that ended during the wait broke the pipe; report its cause.
        Poll::Ready(written.map_err(|broken| self.ending.failure().unwrap_or(broken)))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.ending.check()?;
        Pin::new(&mut self.outgoing).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.ending.check()?;
        Pin::new(&mut self.outgoing).poll_shutdown(cx)
    }
}

pub(crate) async fn open(path: &Path) -> io::Result<Bridge> {
    let path = path.to_owned();
    let stream = tokio::task::spawn_blocking(move || UnixStream::connect(path))
        .await
        .map_err(io::Error::other)??;
    start(stream).await
}

async fn start(stream: UnixStream) -> io::Result<Bridge> {
    let socket = Arc::new(stream);
    let (incoming, to_host) = duplex(BUFFER);
    let (outgoing, from_host) = duplex(BUFFER);
    let ending = Arc::new(Ending::new()?);
    let receiver = Transfer::new(Arc::clone(&socket), Arc::clone(&ending.cancel))?;
    let sender = Transfer::new(Arc::clone(&socket), Arc::clone(&ending.cancel))?;
    let runtime = Handle::current();
    let first = std::thread::Builder::new()
        .name("se-codex-socket-in".into())
        .spawn({
            let (runtime, ending) = (runtime.clone(), Arc::clone(&ending));
            move || pump_in(&runtime, receiver, to_host, &ending)
        })?;
    let second = std::thread::Builder::new()
        .name("se-codex-socket-out".into())
        .spawn({
            let ending = Arc::clone(&ending);
            move || pump_out(&runtime, from_host, sender, &socket, &ending)
        });
    Bridge {
        incoming,
        outgoing,
        ending,
    }
    .finish_start(first, second)
    .await
}

/// Move bytes from the peer to the host until the peer closes, the connection
/// fails or the host drops the bridge.
fn pump_in(runtime: &Handle, mut receiver: Transfer, mut to_host: DuplexStream, ending: &Ending) {
    let mut buffer = vec![0_u8; BUFFER];
    loop {
        match receiver.receive(&mut buffer) {
            // The host may still send, so this ends one direction only.
            Ok(Some(0)) => return ending.closed.store(true, Ordering::Release),
            Ok(Some(read)) => {
                // Refused only once the host has dropped the bridge.
                if runtime
                    .block_on(to_host.write_all(&buffer[..read]))
                    .is_err()
                {
                    return;
                }
            }
            Ok(None) => return,
            Err(error) => return ending.fail(error),
        }
    }
}

/// Move bytes from the host to the peer until the host closes its direction or
/// the connection fails.
fn pump_out(
    runtime: &Handle,
    mut from_host: DuplexStream,
    mut sender: Transfer,
    socket: &UnixStream,
    ending: &Ending,
) {
    let mut buffer = vec![0_u8; BUFFER];
    loop {
        let read = runtime.block_on(async {
            tokio::select! {
                read = from_host.read(&mut buffer) => Some(read),
                () = ending.failed.notified() => None,
            }
        });
        let moved = match read {
            None => return,
            // Half-close: the server's last frames still reach the host.
            Some(Ok(0)) => socket.shutdown(Shutdown::Write).map(|()| false),
            Some(Ok(read)) => send_all(&mut sender, &buffer[..read]),
            Some(Err(error)) => Err(error),
        };
        match moved {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => return ending.fail(error),
        }
    }
}

/// Whether every byte was sent; a cancelled connection stops early.
fn send_all(sender: &mut Transfer, mut bytes: &[u8]) -> io::Result<bool> {
    while !bytes.is_empty() {
        match sender.send(bytes)? {
            Some(0) => return Err(io::ErrorKind::WriteZero.into()),
            Some(sent) => bytes = &bytes[sent..],
            None => return Ok(false),
        }
    }
    Ok(true)
}
