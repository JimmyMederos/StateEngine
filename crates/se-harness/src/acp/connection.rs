//! Owned ACP JSON-RPC connection backed by the shared `StdioTransport`.
//! A failed/partial write is never retried, and a timed-out request keeps its
//! identity until reply or failure.
use super::{
    OfferFailure, failure,
    wire::{self, Envelope, Frames},
};
pub use crate::stdio_transport::Diagnostics;
use crate::{
    CallContext,
    stdio_transport::{
        self,
        rpc::{self, Protocol, StdioRpcConnection},
    },
};
use se_types::{Result, SeError};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::sync::{Arc, atomic::Ordering};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

pub type Incoming = rpc::Incoming<Message>;
pub type Connection = StdioRpcConnection<Acp>;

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
        error_meta: Option<wire::RpcErrorMeta>,
    },
}

pub struct Acp(mpsc::Sender<Incoming>);

impl Protocol for Acp {
    type Message = Message;
    type Frames = Frames;
    const LABEL: &'static str = "ACP";
    const PROVIDER: &'static str = "ACP";
    const RECOVER_POISON: bool = false;

    fn channel() -> (Self, mpsc::Receiver<Incoming>) {
        let (events, receiver) = mpsc::channel(4);
        (Self(events), receiver)
    }

    fn sender(&self) -> Result<Cow<'_, mpsc::Sender<Incoming>>> {
        Ok(Cow::Borrowed(&self.0))
    }

    async fn feed(connection: &Connection, frames: &mut Frames, bytes: &[u8]) -> Result<()> {
        for frame in frames.feed(bytes) {
            let (frame, length) = frame?;
            connection.receive(frame, length).await?;
        }
        Ok(())
    }

    fn eof(frames: &Frames) -> Result<()> {
        frames.eof()
    }
}

impl Connection {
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
        let response = self.track(id, method, bytes, until).await?;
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

    async fn send(self: &Arc<Self>, bytes: Vec<u8>, until: Instant) -> Result<()> {
        self.write_frame(bytes, until).await.map_err(|e| e.error)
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
            Envelope::Response {
                id,
                mut outcome,
                mut error_meta,
            } => {
                let original = self.take_request(id, "unknown or duplicate request identity")?;
                if let Err(err) = &outcome
                    && let Some((upgraded, cat)) = self.upgrade_error_from_stderr(err)
                {
                    outcome = Err(upgraded);
                    if let Some(meta) = error_meta.as_mut() {
                        meta.category = cat;
                    }
                }
                let method = original.method;
                reply = Some(original.reply(&outcome));
                Message::Response {
                    id,
                    method,
                    outcome,
                    error_meta,
                }
            }
            Envelope::Request { id, method, params } => Message::Request { id, method, params },
            Envelope::Update(params) => Message::Update(params),
            Envelope::OtherNotification => return Ok(()),
        };
        self.publish(event, bytes, recovered, reply).await
    }

    fn upgrade_error_from_stderr(
        &self,
        err: &SeError,
    ) -> Option<(SeError, crate::harness::failure_class::FailureCategory)> {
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
        Some((upgraded, category))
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
