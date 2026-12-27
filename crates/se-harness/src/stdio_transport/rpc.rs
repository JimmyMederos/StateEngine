//! Request custody for line-framed provider protocols. The wire decoder owns
//! partial frames and the protocol decides which events may be skipped.
use super::{Diagnostics, StdioTransport};
use crate::{
    CallContext, ProviderIoPlatform, ProviderStream, ProviderTransport, acp::OfferFailure,
};
use se_types::{ErrorBody, Generation, Result, SeError};
use serde_json::Value;
use std::{
    borrow::Cow,
    collections::BTreeMap,
    future::Future,
    sync::{Arc, Mutex, MutexGuard, atomic::AtomicU64},
};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

/// Outbound frames include their newline. Both protocols release scratch
/// space above 64 KiB even though inbound frames may be much larger.
pub(crate) const MAX_FRAME: usize = 1024 * 1024;
pub(crate) const MAX_RETAINED_BUFFER: usize = 64 * 1024;

pub(crate) fn reset_buf(buf: &mut Vec<u8>) {
    if buf.capacity() > MAX_RETAINED_BUFFER {
        *buf = Vec::new();
    } else {
        buf.clear();
    }
}

pub(crate) fn encode(value: &Value, subject: &str) -> Result<Vec<u8>> {
    let error = |cause| se_core::scope::unreadable(subject, cause);
    let mut bytes = serde_json::to_vec(value).map_err(|_| error("JSON encoding failed"))?;
    if bytes.len() >= MAX_FRAME {
        return Err(error("one-MiB frame bound exceeded before write"));
    }
    bytes.push(b'\n');
    Ok(bytes)
}

pub struct Incoming<M> {
    pub sequence: u64,
    /// Raw length of the stdout frame this message was decoded from.
    pub bytes: usize,
    pub message: M,
}

pub trait Protocol: Sized + Send + Sync + 'static {
    type Message: Send;
    type Frames: Default + Send;
    const LABEL: &'static str;
    const PROVIDER: &'static str;
    const RECOVER_POISON: bool;

    fn channel() -> (Self, mpsc::Receiver<Incoming<Self::Message>>);
    fn sender(&self) -> Result<Cow<'_, mpsc::Sender<Incoming<Self::Message>>>>;
    fn close_events(&self) {}
    fn feed(
        connection: &StdioRpcConnection<Self>,
        frames: &mut Self::Frames,
        bytes: &[u8],
    ) -> impl Future<Output = Result<()>> + Send;
    fn eof(frames: &Self::Frames) -> Result<()>;
}

pub(crate) struct Pending {
    pub method: &'static str,
    reply: oneshot::Sender<Result<Value>>,
}

pub(crate) type Reply = (oneshot::Sender<Result<Value>>, Result<Value>);

impl Pending {
    pub(crate) fn reply(self, outcome: &Result<Value>) -> Reply {
        let copy = match outcome {
            Ok(value) => Ok(value.clone()),
            Err(error) => Err(SeError::from(error.body.clone())),
        };
        (self.reply, copy)
    }
}

pub struct StdioRpcConnection<P> {
    pub(crate) transport: Arc<StdioTransport>,
    pub(crate) next: AtomicU64,
    pub(crate) protocol: P,
    pending: Mutex<BTreeMap<u64, Pending>>,
}

impl<P: Protocol> StdioRpcConnection<P> {
    pub async fn open(
        io: Arc<dyn ProviderIoPlatform>,
        transport: ProviderTransport,
        generation: Generation,
    ) -> (Arc<Self>, mpsc::Receiver<Incoming<P::Message>>) {
        let (protocol, receiver) = P::channel();
        let connection = Arc::new(Self {
            transport: StdioTransport::new(io, transport, generation, P::LABEL),
            next: AtomicU64::new(1),
            pending: Mutex::new(BTreeMap::new()),
            protocol,
        });
        let reader = Arc::clone(&connection);
        let failure = Arc::clone(&connection);
        connection
            .transport
            .spawn_readers(
                move || async move { reader.drain_stdout().await },
                move |body| failure.fail(body),
            )
            .await;
        (connection, receiver)
    }

    pub fn generation(&self) -> Generation {
        self.transport.generation()
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.transport.subscribe()
    }

    pub fn diagnostics(&self) -> Result<Diagnostics> {
        self.transport.diagnostics()
    }

    pub(crate) fn clear_live_stderr(&self) {
        self.transport.clear_live_stderr();
    }

    fn pending(&self) -> Result<MutexGuard<'_, BTreeMap<u64, Pending>>> {
        self.pending
            .lock()
            .map_err(|_| self.transport.err("requests", "poisoned state"))
    }

    pub(crate) fn take_request(&self, id: u64, missing: &str) -> Result<Pending> {
        self.pending()?
            .remove(&id)
            .ok_or_else(|| self.transport.err("response", missing))
    }

    /// A timeout or cancelled waiter cannot revoke a write already in flight.
    /// Forget the request only on proof that the writer offered zero bytes.
    pub(crate) async fn track(
        self: &Arc<Self>,
        id: u64,
        method: &'static str,
        frame: Vec<u8>,
        deadline: Instant,
    ) -> std::result::Result<oneshot::Receiver<Result<Value>>, OfferFailure> {
        let (reply, response) = oneshot::channel();
        {
            let mut pending = self.pending()?;
            if pending.len() >= 64 {
                return Err(self
                    .transport
                    .err(
                        "requests",
                        "64 original requests remain unsettled; no new request offered",
                    )
                    .into());
            }
            self.transport.require_open()?;
            pending.insert(id, Pending { method, reply });
        }
        if let Err(error) = self.write_frame(frame, deadline).await {
            if error.completed_bytes == Some(0) {
                match self.pending() {
                    Ok(mut requests) => {
                        requests.remove(&id);
                    }
                    Err(poison) if !P::RECOVER_POISON => return Err(poison.into()),
                    Err(_) => return Err(error),
                }
            }
            return Err(error);
        }
        Ok(response)
    }

    pub(crate) async fn write_frame(
        self: &Arc<Self>,
        frame: Vec<u8>,
        deadline: Instant,
    ) -> std::result::Result<(), OfferFailure> {
        let owned = Arc::clone(self);
        self.transport
            .send_tracked(frame, deadline, move |body| owned.fail(body))
            .await
    }

    fn fail(&self, error: ErrorBody) {
        if self.transport.record_failure(error.clone()).is_err() && !P::RECOVER_POISON {
            return;
        }
        let pending = {
            let mut guard = match self.pending.lock() {
                Ok(guard) => guard,
                Err(poison) if P::RECOVER_POISON => poison.into_inner(),
                Err(_) => return,
            };
            std::mem::take(&mut *guard)
        };
        for waiter in pending.into_values() {
            // A timed-out caller may already have dropped its receiver.
            let _ = waiter.reply.send(Err(SeError::from(error.clone())));
        }
    }

    async fn drain_stdout(&self) -> Result<()> {
        let mut frames = P::Frames::default();
        loop {
            let (bytes, terminal) = self.transport.read_stream(ProviderStream::Output).await?;
            P::feed(self, &mut frames, &bytes).await?;
            if let Some(terminal) = terminal {
                P::eof(&frames)?;
                if let Some(error) = terminal {
                    return Err(SeError::from(error));
                }
                self.transport.mark_stdout_complete()?;
                if self.pending()?.is_empty() {
                    return Ok(());
                }
                self.transport.mark_unsettled_eof();
                return Err(self.unsettled_eof());
            }
        }
    }

    fn unsettled_eof(&self) -> SeError {
        let Some(category) = self.transport.stderr_failure_category() else {
            return self.transport.err(
                "connection",
                "protocol EOF; unsettled requests retain uncertain input",
            );
        };
        let mut error = self.transport.err(
            "connection",
            format!(
                "{} (provider exited before answering; original request is not replayed)",
                category.summary()
            ),
        );
        error.body = error.body.with_remedy(se_types::Remedy {
            text: category.next_step(P::PROVIDER),
            command: Some(se_types::Cmd::Manual),
        });
        error
    }

    /// Publish and account for the event before waking its request observer.
    pub(crate) async fn publish(
        &self,
        message: P::Message,
        bytes: usize,
        recovered: bool,
        reply: Option<Reply>,
    ) -> Result<()> {
        let sequence = self.transport.next_event_sequence()?;
        let sender = self.protocol.sender()?;
        sender
            .send(Incoming {
                sequence,
                bytes,
                message,
            })
            .await
            .map_err(|_| {
                self.transport.err(
                    "updates",
                    "consumer closed before pending protocol work settled",
                )
            })?;
        self.transport.record_event_queued(sequence, recovered)?;
        if let Some((sender, outcome)) = reply {
            let _ = sender.send(outcome);
        }
        Ok(())
    }

    pub async fn finish_input(&self, cx: CallContext) -> Result<()> {
        self.transport.finish_input(cx).await
    }

    /// Timed-out joins stay retained in the connection for the next close.
    pub async fn close(&self, cx: CallContext) -> Result<()> {
        self.protocol.close_events();
        self.transport.close(cx, |body| self.fail(body)).await
    }
}
