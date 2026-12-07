//! Unix provider stdio (section 40 §3, H04). `open` creates three anonymous
//! pipes with the standard library: the child ends go to se-proc through
//! `bind_stdio` before exec, and the host keeps only its own ends, registered
//! with the supplied runtime's reactor. Because the host holds no child end,
//! EOF on output means the provider really closed it. No unsafe code.
//!
//! Closing the transport wakes any pending I/O before taking its pipe locks.
//! Every operation is bounded by its CallContext timeout. CallContext
//! cancellation is not observable yet (its state type is still opaque), so a
//! cancelled caller waits for that bound rather than being told it was heard.
use crate::{
    CallContext, HostFuture, ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport,
    SessionIdentity, StreamRead, StreamWrite,
};
use se_types::{Result, SeError};
use std::{num::NonZeroU32, os::fd::OwnedFd};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::unix::pipe,
    sync::{Mutex, watch},
};

/// The host's ends. Each stream allows one operation at a time; `None` means
/// closed by `finish_input` or `close`, never reopened.
pub struct Pipes {
    stdin: Mutex<Option<pipe::Sender>>,
    stdout: Mutex<Option<pipe::Receiver>>,
    stderr: Mutex<Option<pipe::Receiver>>,
    closed: watch::Sender<bool>,
}

impl Pipes {
    async fn closing(&self) {
        let mut closed = self.closed.subscribe();
        // This sender is borrowed for the duration of the wait.
        let _closed = closed.wait_for(|closed| *closed).await;
    }
}

/// Unix implementation of the provider I/O port. Construct inside the
/// supplied runtime: pipe registration needs its reactor.
pub struct UnixProviderIo;

impl UnixProviderIo {
    fn open_pipes() -> Result<ProviderIo> {
        let (stdin_child, stdin_host) = std::io::pipe().map_err(|e| io("stdin pipe", e))?;
        let (stdout_host, stdout_child) = std::io::pipe().map_err(|e| io("stdout pipe", e))?;
        let (stderr_host, stderr_child) = std::io::pipe().map_err(|e| io("stderr pipe", e))?;
        let pipes = Pipes {
            stdin: Mutex::new(Some(
                pipe::Sender::from_owned_fd(OwnedFd::from(stdin_host))
                    .map_err(|e| io("stdin registration", e))?,
            )),
            stdout: Mutex::new(Some(
                pipe::Receiver::from_owned_fd(OwnedFd::from(stdout_host))
                    .map_err(|e| io("stdout registration", e))?,
            )),
            stderr: Mutex::new(Some(
                pipe::Receiver::from_owned_fd(OwnedFd::from(stderr_host))
                    .map_err(|e| io("stderr registration", e))?,
            )),
            closed: watch::Sender::new(false),
        };
        Ok(ProviderIo {
            child: se_proc::StandardIo {
                stdin: Some(std::fs::File::from(OwnedFd::from(stdin_child))),
                stdout: Some(std::fs::File::from(OwnedFd::from(stdout_child))),
                stderr: Some(std::fs::File::from(OwnedFd::from(stderr_child))),
            },
            host: ProviderTransport {
                unix: Some(std::sync::Arc::new(pipes)),
                _private: (),
            },
        })
    }
}

impl ProviderIoPlatform for UnixProviderIo {
    fn open(
        &self,
        _owner: &se_proc::OwnedProcess,
        _identity: &SessionIdentity,
    ) -> Result<ProviderIo> {
        // Anonymous pipes reach only the child se-proc launches; the owner
        // reference proves the prepared scope exists, nothing to bind here.
        Self::open_pipes()
    }

    fn read<'a>(
        &'a self,
        transport: &'a ProviderTransport,
        stream: ProviderStream,
        maximum_bytes: NonZeroU32,
        cx: CallContext,
    ) -> HostFuture<'a, StreamRead> {
        Box::pin(async move {
            let pipes = pipes(transport)?;
            let receiver = match stream {
                ProviderStream::Output => &pipes.stdout,
                ProviderStream::Error => &pipes.stderr,
                ProviderStream::Input => {
                    return Err(SeError::invalid("provider read", "an output stream"));
                }
            };
            bounded(&cx, async {
                tokio::select! {
                    biased;
                    () = pipes.closing() => StreamRead::Eof,
                    read = async {
                        let mut guard = receiver.lock().await;
                        let Some(receiver) = guard.as_mut() else {
                            return StreamRead::Eof;
                        };
                        let mut buffer = vec![0; maximum_bytes.get() as usize];
                        match receiver.read(&mut buffer).await {
                            Ok(0) => StreamRead::Eof,
                            Ok(count) => {
                                buffer.truncate(count);
                                StreamRead::Bytes(buffer)
                            }
                            Err(error) => StreamRead::Failed {
                                bytes: Vec::new(),
                                error: io("provider output", error).body,
                            },
                        }
                    } => read,
                }
            })
            .await
        })
    }
    fn write<'a>(
        &'a self,
        transport: &'a ProviderTransport,
        bytes: Vec<u8>,
        cx: CallContext,
    ) -> HostFuture<'a, StreamWrite> {
        Box::pin(async move {
            let limit = crate::json_wire::MAX_FRAME_BYTES;
            if bytes.len() > limit {
                return Err(SeError::too_large("provider input", limit, bytes.len()));
            }
            let pipes = pipes(transport)?;
            let mut guard = bounded(&cx, pipes.stdin.lock()).await?;
            let Some(sender) = guard.as_mut().filter(|_| !*pipes.closed.borrow()) else {
                return Err(SeError::invalid("provider input", "an open stdin stream"));
            };
            // Report the bytes actually accepted, so a partial frame is never
            // mistaken for a written one. Each write gets only the time left.
            let until = tokio::time::Instant::now() + cx.timeout;
            let mut completed = 0usize;
            let mut failure = None;
            let closing = pipes.closing();
            tokio::pin!(closing);
            while completed < bytes.len() {
                let write = tokio::select! {
                    biased;
                    () = &mut closing => Ok(Err(std::io::ErrorKind::BrokenPipe.into())),
                    write = tokio::time::timeout_at(until, sender.write(&bytes[completed..])) => write,
                };
                match write {
                    Ok(Ok(0)) => {
                        failure =
                            Some(io("provider input", std::io::ErrorKind::WriteZero.into()).body);
                        break;
                    }
                    Ok(Ok(count)) => completed += count,
                    Ok(Err(error)) => {
                        failure = Some(io("provider input", error).body);
                        break;
                    }
                    Err(_) => {
                        failure = Some(deadline_exceeded(&cx).body);
                        break;
                    }
                }
            }
            // A stream left mid-frame can never carry another frame: retire it,
            // so the provider sees EOF instead of a spliced message.
            if failure.is_some() {
                guard.take();
            }
            // Bounded by the 1 MiB frame cap checked above.
            let completed_bytes = u32::try_from(completed)
                .map_err(|_| SeError::too_large("provider input", limit, completed))?;
            Ok(StreamWrite {
                completed_bytes,
                failure,
            })
        })
    }
    fn finish_input<'a>(
        &'a self,
        transport: &'a ProviderTransport,
        cx: CallContext,
    ) -> HostFuture<'a, ()> {
        Box::pin(async move {
            let pipes = pipes(transport)?;
            let mut guard = bounded(&cx, pipes.stdin.lock()).await?;
            if let Some(mut sender) = guard.take() {
                bounded(&cx, sender.flush())
                    .await?
                    .map_err(|e| io("provider input flush", e))?;
            }
            Ok(())
        })
    }
    fn close<'a>(
        &'a self,
        transport: &'a ProviderTransport,
        cx: CallContext,
    ) -> HostFuture<'a, ()> {
        Box::pin(async move {
            let pipes = pipes(transport)?;
            pipes.closed.send_replace(true);
            bounded(&cx, pipes.stdin.lock()).await?.take();
            bounded(&cx, pipes.stdout.lock()).await?.take();
            bounded(&cx, pipes.stderr.lock()).await?.take();
            Ok(())
        })
    }
}

fn pipes(transport: &ProviderTransport) -> Result<&Pipes> {
    transport
        .unix
        .as_deref()
        .ok_or_else(|| SeError::invalid("provider transport", "one opened by this platform"))
}

async fn bounded<T>(cx: &CallContext, work: impl std::future::Future<Output = T>) -> Result<T> {
    tokio::time::timeout(cx.timeout, work)
        .await
        .map_err(|_| deadline_exceeded(cx))
}

fn deadline_exceeded(cx: &CallContext) -> SeError {
    SeError::new(se_types::Detail::DeadlineExceeded(
        se_types::details::DeadlineExceeded {
            op: "provider stream".into(),
            deadline_ms: u64::try_from(cx.timeout.as_millis()).unwrap_or(u64::MAX),
        },
    ))
}

fn io(what: &str, error: std::io::Error) -> SeError {
    se_core::scope::unreadable(what, &error.to_string()).with_cause(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, task::Poll, time::Duration};

    #[tokio::test]
    async fn closing_provider_io_releases_pending_pipe_reads()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let ProviderIo { host, mut child } = UnixProviderIo::open_pipes()?;
        let generation = se_types::Generation::new(1)?;
        let timeout = Duration::from_secs(1);
        let mut stdout = UnixProviderIo.read(
            &host,
            ProviderStream::Output,
            NonZeroU32::MIN,
            CallContext::new(generation, Duration::from_secs(60)),
        );
        let mut stderr = UnixProviderIo.read(
            &host,
            ProviderStream::Error,
            NonZeroU32::MIN,
            CallContext::new(generation, Duration::from_secs(60)),
        );
        poll_fn(|cx| {
            assert!(stdout.as_mut().poll(cx).is_pending());
            assert!(stderr.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let pipes = pipes(&host)?;
        assert!(pipes.stdout.try_lock().is_err());
        assert!(pipes.stderr.try_lock().is_err());
        let (closed, output, error) = tokio::time::timeout(timeout, async {
            tokio::join!(
                UnixProviderIo.close(&host, CallContext::new(generation, timeout)),
                stdout,
                stderr,
            )
        })
        .await?;
        closed?;
        assert!(matches!(output?, StreamRead::Eof));
        assert!(matches!(error?, StreamRead::Eof));
        assert!(pipes.stdin.try_lock()?.is_none());
        assert!(pipes.stdout.try_lock()?.is_none());
        assert!(pipes.stderr.try_lock()?.is_none());
        assert_stdin_eof(&mut child).await?;

        let ProviderIo { host, mut child } = UnixProviderIo::open_pipes()?;
        drop(host);
        assert_stdin_eof(&mut child).await?;
        Ok(())
    }

    async fn assert_stdin_eof(
        child: &mut se_proc::StandardIo,
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let input = child.stdin.take().ok_or("missing child stdin")?;
        let mut receiver = pipe::Receiver::from_owned_fd(OwnedFd::from(input))?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), receiver.read(&mut [0])).await??,
            0
        );
        Ok(())
    }
}
