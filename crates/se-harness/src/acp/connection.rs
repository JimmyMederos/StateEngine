//! Owned ACP JSON-RPC connection backed by the shared `StdioTransport`.
//! A failed/partial write is never retried, and a timed-out request keeps its
//! identity until reply or failure.
use super::{
    OfferFailure, failure,
    wire::{self, Envelope, Frames},
};
pub use crate::stdio_transport::Diagnostics;
use crate::{
    CallContext, ProviderIoPlatform, ProviderStream, ProviderTransport,
    stdio_transport::{self, StdioTransport},
};
use se_types::{ErrorBody, Generation, Result, SeError};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

pub struct Incoming {
    pub sequence: u64,
    /// Raw length of the stdout frame this message was decoded from.
    pub bytes: usize,
    pub message: Message,
}
pub enum Message {
    Update(Value),
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    Response {
        id: u64,
        method: &'static str,
        outcome: Result<Value>,
    },
}
struct Pending {
    method: &'static str,
    reply: oneshot::Sender<Result<Value>>,
}
pub struct Connection {
    transport: Arc<StdioTransport>,
    next: AtomicU64,
    pending: Mutex<BTreeMap<u64, Pending>>,
    events: mpsc::Sender<Incoming>,
}
impl Connection {
    pub async fn open(
        io: Arc<dyn ProviderIoPlatform>,
        transport: ProviderTransport,
        generation: Generation,
    ) -> (Arc<Self>, mpsc::Receiver<Incoming>) {
        let (events, receiver) = mpsc::channel(4);
        let shared = StdioTransport::new(io, transport, generation, "ACP");
        let connection = Arc::new(Self {
            transport: shared,
            next: AtomicU64::new(1),
            pending: Mutex::new(BTreeMap::new()),
            events,
        });
        let out_conn = Arc::clone(&connection);
        let fail_conn = Arc::clone(&connection);
        connection
            .transport
            .spawn_readers(
                move || async move { out_conn.drain_stdout().await },
                move |body| {
                    let _ = fail_conn.fail(body);
                },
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

    /// Clear any live stderr warning once a turn completes cleanly.
    pub(super) fn clear_live_stderr(&self) {
        self.transport.clear_live_stderr();
    }

    pub fn diagnostics(&self) -> Result<Diagnostics> {
        self.transport.diagnostics()
    }

    pub async fn request(
        self: &Arc<Self>,
        method: &'static str,
        params: Value,
        cx: CallContext,
    ) -> Result<Value> {
        let until = until(&cx)?;
        let (_, response) = self
            .offer_until(method, params, until)
            .await
            .map_err(|e| e.error)?;
        tokio::time::timeout_at(until, response)
            .await
            .map_err(|_| {
                failure(
                    "ACP response",
                    "original request remains uncertain after its wait bound; do not replay",
                )
            })?
            .map_err(|_| {
                failure(
                    "ACP response",
                    "original reply observer closed; retain the uncertain request",
                )
            })?
    }

    /// Offer once and observe terminal completion through Message::Response.
    /// A successful write is not a provider acceptance or completion receipt.
    pub async fn offer(
        self: &Arc<Self>,
        method: &'static str,
        params: Value,
        cx: CallContext,
    ) -> Result<u64> {
        self.offer_tracked(method, params, cx)
            .await
            .map_err(|e| e.error)
    }
    /// Preserve whether this exact input crossed the native writer boundary.
    pub async fn offer_tracked(
        self: &Arc<Self>,
        method: &'static str,
        params: Value,
        cx: CallContext,
    ) -> std::result::Result<u64, OfferFailure> {
        let (id, _) = self.offer_until(method, params, until(&cx)?).await?;
        Ok(id)
    }
    async fn offer_until(
        self: &Arc<Self>,
        method: &'static str,
        params: Value,
        until: Instant,
    ) -> std::result::Result<(u64, oneshot::Receiver<Result<Value>>), OfferFailure> {
        self.transport.require_open()?;
        let id = self
            .next
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
            .map_err(|_| failure("ACP request identity", "identity space exhausted"))?;
        let bytes = request_frame(id, method, params)?;
        let (reply, response) = oneshot::channel();
        {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| failure("ACP requests", "poisoned state"))?;
            if pending.len() >= 64 {
                return Err(failure(
                    "ACP requests",
                    "64 original requests remain unsettled; no new request offered",
                )
                .into());
            }
            self.transport.require_open()?;
            pending.insert(id, Pending { method, reply });
        }
        if let Err(offer_error) = self.send_tracked(bytes, until).await {
            if offer_error.completed_bytes == Some(0) {
                self.pending
                    .lock()
                    .map_err(|_| failure("ACP requests", "poisoned state"))?
                    .remove(&id);
            }
            return Err(offer_error);
        }
        Ok((id, response))
    }

    pub async fn notify(
        self: &Arc<Self>,
        method: &'static str,
        params: Value,
        cx: CallContext,
    ) -> Result<()> {
        let bytes = wire::encode(&json!({"jsonrpc":"2.0","method":method,"params":params}))?;
        self.send(bytes, until(&cx)?).await
    }
    pub async fn respond(
        self: &Arc<Self>,
        id: Value,
        result: Value,
        cx: CallContext,
    ) -> Result<()> {
        self.send(
            wire::encode(&json!({"jsonrpc":"2.0","id":id,"result":result}))?,
            until(&cx)?,
        )
        .await
    }
    /// Answers a client call with its result or a JSON-RPC error. An error message
    /// is cut to a bounded length, and an answer too large for one message becomes
    /// a bounded error under the same request ID, so no answer fails the conversation.
    pub async fn answer(
        self: &Arc<Self>,
        id: Value,
        outcome: std::result::Result<Value, (i64, String)>,
        cx: CallContext,
    ) -> Result<()> {
        let error = |code: i64, message: &str| json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":bounded(message)}});
        let reply = match outcome {
            Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
            Err((code, message)) => error(code, &message),
        };
        let bytes = match wire::encode(&reply) {
            Ok(bytes) => bytes,
            Err(_) => wire::encode(&error(
                -32603,
                "the answer was larger than one protocol message, so StateEngine sent this error instead",
            ))?,
        };
        self.send(bytes, until(&cx)?).await
    }
    pub async fn unsupported(self: &Arc<Self>, id: Value, cx: CallContext) -> Result<()> {
        self.send(
            wire::encode(
                &json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Client capability unavailable"}}),
            )?,
            until(&cx)?,
        )
        .await
    }

    fn fail(&self, error: ErrorBody) -> Result<()> {
        self.transport.record_failure(error.clone())?;
        let pending = std::mem::take(
            &mut *self
                .pending
                .lock()
                .map_err(|_| failure("ACP requests", "poisoned state"))?,
        );
        for (_, pending) in pending {
            let _ = pending.reply.send(Err(SeError::from(error.clone())));
        }
        Ok(())
    }

    async fn send(self: &Arc<Self>, bytes: Vec<u8>, until: Instant) -> Result<()> {
        self.send_tracked(bytes, until).await.map_err(|e| e.error)
    }
    async fn send_tracked(
        self: &Arc<Self>,
        bytes: Vec<u8>,
        until: Instant,
    ) -> std::result::Result<(), OfferFailure> {
        let owned = Arc::clone(self);
        self.transport
            .send_tracked(bytes, until, move |body| {
                let _ = owned.fail(body);
            })
            .await
    }

    async fn drain_stdout(&self) -> Result<()> {
        let mut frames = Frames::default();
        loop {
            let (bytes, terminal) = self.transport.read_stream(ProviderStream::Output).await?;
            for frame in frames.feed(&bytes) {
                let (frame, length) = frame?;
                self.receive(frame, length).await?;
            }
            if let Some(terminal) = terminal {
                frames.eof()?;
                if let Some(error) = terminal {
                    return Err(SeError::from(error));
                }
                self.transport.mark_stdout_complete()?;
                if !self
                    .pending
                    .lock()
                    .map_err(|_| failure("ACP requests", "poisoned state"))?
                    .is_empty()
                {
                    self.transport.mark_unsettled_eof();
                    if let Some(category) = self.transport.stderr_failure_category() {
                        let mut err = failure(
                            "ACP connection",
                            format!(
                                "{} (provider exited before answering; original request is not replayed)",
                                category.summary()
                            ),
                        );
                        err.body = err.body.with_remedy(se_types::Remedy {
                            text: category.next_step("ACP"),
                            command: Some(se_types::Cmd::Manual),
                        });
                        return Err(err);
                    }
                    return Err(failure(
                        "ACP connection",
                        "protocol EOF; unsettled requests retain uncertain input",
                    ));
                }
                return Ok(());
            }
        }
    }

    async fn receive(&self, frame: Envelope, bytes: usize) -> Result<()> {
        let mut reply = None;
        let recovered = matches!(
            &frame,
            Envelope::Update(params)
                if matches!(
                    params.pointer("/update/sessionUpdate").and_then(Value::as_str),
                    Some("agent_message_chunk" | "tool_call" | "tool_call_update")
                )
        );
        let event = match frame {
            Envelope::Response { id, mut outcome } => {
                let original = self
                    .pending
                    .lock()
                    .map_err(|_| failure("ACP requests", "poisoned state"))?
                    .remove(&id)
                    .ok_or_else(|| {
                        failure("ACP response", "unknown or duplicate request identity")
                    })?;
                if let Err(err) = &outcome
                    && let Some(upgraded) = self.upgrade_error_from_stderr(err)
                {
                    outcome = Err(upgraded);
                }
                let copied = match &outcome {
                    Ok(value) => Ok(value.clone()),
                    Err(error) => Err(SeError::from(error.body.clone())),
                };
                reply = Some((original.reply, copied));
                Message::Response {
                    id,
                    method: original.method,
                    outcome,
                }
            }
            Envelope::Request { id, method, params } => Message::Request { id, method, params },
            Envelope::Update(params) => Message::Update(params),
            Envelope::OtherNotification => return Ok(()),
        };
        let sequence = self.transport.next_event_sequence()?;
        self.events
            .send(Incoming {
                sequence,
                bytes,
                message: event,
            })
            .await
            .map_err(|_| {
                failure(
                    "ACP updates",
                    "consumer closed before pending protocol work settled",
                )
            })?;
        self.transport.record_event_queued(sequence, recovered)?;
        if let Some((sender, outcome)) = reply {
            let _ = sender.send(outcome);
        }
        Ok(())
    }

    fn upgrade_error_from_stderr(&self, err: &SeError) -> Option<SeError> {
        use crate::harness::failure_class::{FailureCategory, classify_error_body};
        if !wire::is_protocol_error(err, -32603)
            || !matches!(
                classify_error_body(&err.body),
                FailureCategory::General | FailureCategory::ProtocolError
            )
        {
            return None;
        }
        let category = self.transport.live_stderr_issue()?;
        let mut upgraded = failure(
            "ACP operation",
            format!(
                "{} (agent returned protocol error -32603; original request is not replayed)",
                category.summary()
            ),
        );
        upgraded.body = upgraded.body.with_remedy(se_types::Remedy {
            text: category.next_step("ACP"),
            command: Some(se_types::Cmd::Manual),
        });
        Some(upgraded)
    }

    /// Close provider stdin after accepted writes settle; native stop retains
    /// responsibility for proving the resulting process/scope exit.
    pub async fn finish_input(&self, cx: CallContext) -> Result<()> {
        self.transport.finish_input(cx).await
    }

    /// Called once native exit is witnessed, or to release an unproved scope.
    /// Timed-out joins stay retained in the connection for the next close.
    pub async fn close(&self, cx: CallContext) -> Result<()> {
        self.transport
            .close(cx, |body| {
                let _ = self.fail(body);
            })
            .await
    }
}
pub(super) fn request_frame(id: u64, method: &str, params: Value) -> Result<Vec<u8>> {
    wire::encode(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
}
pub(crate) fn until(cx: &CallContext) -> Result<Instant> {
    stdio_transport::until(cx, "ACP")
}

/// An error message cut at a character boundary to at most 4 KiB, ellipsis included.
fn bounded(message: &str) -> String {
    const MAX: usize = 4096;
    if message.len() <= MAX {
        return message.to_owned();
    }
    let mut end = MAX - '\u{2026}'.len_utf8();
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\u{2026}", &message[..end])
}
