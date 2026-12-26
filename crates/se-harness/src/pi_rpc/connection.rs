//! Pi RPC protocol connection backed by the shared `StdioTransport`.
use super::{
    failure, wait_until,
    wire::{self, FrameOutcome, Frames, MAX_INBOUND_FRAME, MAX_REPLAY_FRAME, request_id},
};
use crate::{
    CallContext,
    acp::{OfferFailure, until},
    stdio_transport::rpc::{self, Protocol, StdioRpcConnection},
};
use se_types::{Result, SeError};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio::sync::{mpsc, oneshot};

pub type Incoming = rpc::Incoming<Message>;
pub type Connection = StdioRpcConnection<Pi>;

pub enum Message {
    Event {
        kind: String,
        payload: Value,
    },
    ExtensionUiRequest {
        id: String,
        method: String,
        payload: Value,
    },
    Response {
        id: u64,
        command: String,
        outcome: Result<Value>,
    },
}

pub(super) struct FrameLimitGuard<'a> {
    conn: &'a Connection,
}

impl Drop for FrameLimitGuard<'_> {
    fn drop(&mut self) {
        self.conn
            .protocol
            .max_frame
            .store(MAX_INBOUND_FRAME, Ordering::Release);
    }
}

pub struct Pi {
    max_frame: AtomicUsize,
    events: Mutex<Option<mpsc::Sender<Incoming>>>,
}

impl Protocol for Pi {
    type Message = Message;
    type Frames = Frames;
    const LABEL: &'static str = "Pi RPC";
    const PROVIDER: &'static str = "Pi";
    const RECOVER_POISON: bool = true;

    fn channel() -> (Self, mpsc::Receiver<Incoming>) {
        let (events, receiver) = mpsc::channel(16);
        (
            Self {
                max_frame: AtomicUsize::new(MAX_INBOUND_FRAME),
                events: Mutex::new(Some(events)),
            },
            receiver,
        )
    }

    fn sender(&self) -> Result<Cow<'_, mpsc::Sender<Incoming>>> {
        self.events
            .lock()
            .map_err(|_| failure("Pi RPC updates", "poisoned state"))?
            .clone()
            .map(Cow::Owned)
            .ok_or_else(|| failure("Pi RPC updates", "connection closed"))
    }

    fn close_events(&self) {
        if let Ok(mut events) = self.events.lock() {
            events.take();
        }
    }

    async fn feed(connection: &Connection, frames: &mut Frames, bytes: &[u8]) -> Result<()> {
        let max_frame = connection.protocol.max_frame.load(Ordering::Acquire);
        for item in frames.feed(bytes, max_frame) {
            match item? {
                FrameOutcome::Envelope(env, len) => connection.receive(env, len).await?,
                FrameOutcome::SkippedOversized => {}
            }
        }
        Ok(())
    }

    fn eof(frames: &Frames) -> Result<()> {
        frames.eof()
    }
}

impl Connection {
    pub(super) fn is_unsettled_eof(&self) -> bool {
        self.transport.is_unsettled_eof()
    }

    pub(super) fn next_id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn allow_replay_frame(&self) -> FrameLimitGuard<'_> {
        self.protocol
            .max_frame
            .store(MAX_REPLAY_FRAME, Ordering::Release);
        FrameLimitGuard { conn: self }
    }

    pub async fn request(
        self: &Arc<Self>,
        command: &'static str,
        fields: Map<String, Value>,
        cx: CallContext,
    ) -> Result<Value> {
        let deadline = until(&cx)?;
        let rx = self
            .send_tracked_with_id(self.next_id(), command, fields, cx)
            .await
            .map_err(|e| e.error)?;
        let msg = format!("{command} timed out before response");
        wait_until(deadline, rx, "Pi RPC request", &msg)
            .await?
            .unwrap_or_else(|_| Err(self.closed_error("connection closed before response")))
    }

    pub async fn send_tracked_with_id(
        self: &Arc<Self>,
        id: u64,
        command: &'static str,
        mut fields: Map<String, Value>,
        cx: CallContext,
    ) -> std::result::Result<oneshot::Receiver<Result<Value>>, OfferFailure> {
        let deadline = until(&cx)?;
        self.transport.require_open()?;
        fields.insert("id".into(), Value::String(request_id(id)));
        fields.insert("type".into(), Value::String(command.into()));
        let frame = wire::encode(&Value::Object(fields))?;
        self.track(id, command, frame, deadline).await
    }

    pub async fn send_notification_tracked(
        self: &Arc<Self>,
        value: &Value,
        cx: CallContext,
    ) -> std::result::Result<(), OfferFailure> {
        let deadline = until(&cx)?;
        self.transport.require_open()?;
        let frame = wire::encode(value)?;
        self.write_frame(frame, deadline).await
    }

    fn closed_error(&self, fallback: &str) -> SeError {
        if let Ok(diag) = self.transport.diagnostics()
            && let Some(body) = diag.failure
        {
            return SeError::from(body);
        }
        failure("Pi RPC connection", fallback)
    }

    async fn receive(&self, message: Message, bytes: usize) -> Result<()> {
        let (reply, recovered) = match &message {
            Message::Response {
                id,
                command,
                outcome,
            } => {
                let waiter = self.take_request(*id, "unknown request identity")?;
                if waiter.method != command.as_str() {
                    return Err(failure(
                        "Pi RPC response",
                        format!(
                            "response command {command:?} mismatches request {:?}",
                            waiter.method
                        ),
                    ));
                }
                (Some(waiter.reply(outcome)), false)
            }
            Message::ExtensionUiRequest { .. } => (None, false),
            Message::Event { kind, .. } => (
                None,
                matches!(
                    kind.as_str(),
                    "message_update" | "message_end" | "tool_execution_start"
                ),
            ),
        };
        self.publish(message, bytes, recovered, reply).await
    }
}
