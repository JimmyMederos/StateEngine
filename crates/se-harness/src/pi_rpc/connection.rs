//! Pi RPC protocol connection backed by the shared `StdioTransport`.
use super::{
    failure, wait_until,
    wire::{self, Envelope, FrameOutcome, Frames, MAX_INBOUND_FRAME, MAX_REPLAY_FRAME, request_id},
};
use crate::{
    CallContext, ProviderIoPlatform, ProviderStream, ProviderTransport,
    acp::{Diagnostics, OfferFailure, until},
    stdio_transport::StdioTransport,
};
use se_types::{ErrorBody, Generation, Result, SeError};
use serde_json::{Map, Value};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use tokio::sync::{mpsc, oneshot};

pub struct Incoming {
    pub sequence: u64,
    pub bytes: usize,
    pub message: Message,
}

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

struct Pending {
    command: &'static str,
    reply: oneshot::Sender<Result<Value>>,
}

pub(super) struct FrameLimitGuard<'a> {
    conn: &'a Connection,
}

impl Drop for FrameLimitGuard<'_> {
    fn drop(&mut self) {
        self.conn
            .max_frame
            .store(MAX_INBOUND_FRAME, Ordering::Release);
    }
}

pub struct Connection {
    transport: Arc<StdioTransport>,
    next: AtomicU64,
    max_frame: AtomicUsize,
    pending: Mutex<BTreeMap<u64, Pending>>,
    events: Mutex<Option<mpsc::Sender<Incoming>>>,
}

impl Connection {
    pub async fn open(
        io: Arc<dyn ProviderIoPlatform>,
        transport: ProviderTransport,
        generation: Generation,
    ) -> (Arc<Self>, mpsc::Receiver<Incoming>) {
        let (events, receiver) = mpsc::channel(16);
        let shared = StdioTransport::new(io, transport, generation, "Pi RPC");
        let connection = Arc::new(Self {
            transport: shared,
            next: AtomicU64::new(1),
            max_frame: AtomicUsize::new(MAX_INBOUND_FRAME),
            pending: Mutex::new(BTreeMap::new()),
            events: Mutex::new(Some(events)),
        });
        let out_conn = Arc::clone(&connection);
        let fail_conn = Arc::clone(&connection);
        connection
            .transport
            .spawn_readers(
                move || async move { out_conn.drain_stdout().await },
                move |body| {
                    fail_conn.fail(body);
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

    pub fn diagnostics(&self) -> Result<Diagnostics> {
        self.transport.diagnostics()
    }

    pub(super) fn is_unsettled_eof(&self) -> bool {
        self.transport.is_unsettled_eof()
    }

    pub(super) fn next_id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn allow_replay_frame(&self) -> FrameLimitGuard<'_> {
        self.max_frame.store(MAX_REPLAY_FRAME, Ordering::Release);
        FrameLimitGuard { conn: self }
    }

    pub(super) fn clear_live_stderr(&self) {
        self.transport.clear_live_stderr();
    }

    fn pending_lock(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<u64, Pending>>> {
        self.pending
            .lock()
            .map_err(|_| failure("Pi RPC requests", "poisoned state"))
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
        let unsent = |error| OfferFailure {
            error,
            completed_bytes: Some(0),
        };
        let deadline = until(&cx).map_err(unsent)?;
        self.transport.require_open().map_err(unsent)?;
        fields.insert("id".into(), Value::String(request_id(id)));
        fields.insert("type".into(), Value::String(command.into()));
        let frame = wire::encode(&Value::Object(fields)).map_err(unsent)?;
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending_lock().map_err(unsent)?;
            if pending.len() >= 64 {
                return Err(unsent(failure(
                    "Pi RPC requests",
                    "64 original requests remain unsettled; no new request offered",
                )));
            }
            self.transport.require_open().map_err(unsent)?;
            pending.insert(id, Pending { command, reply: tx });
        }
        if let Err(err) = self.write_frame(frame, deadline).await {
            if err.completed_bytes == Some(0)
                && let Ok(mut pending) = self.pending.lock()
            {
                pending.remove(&id);
            }
            return Err(err);
        }
        Ok(rx)
    }

    pub async fn send_notification_tracked(
        self: &Arc<Self>,
        value: &Value,
        cx: CallContext,
    ) -> std::result::Result<(), OfferFailure> {
        let unsent = |error| OfferFailure {
            error,
            completed_bytes: Some(0),
        };
        let deadline = until(&cx).map_err(unsent)?;
        self.transport.require_open().map_err(unsent)?;
        let frame = wire::encode(value).map_err(unsent)?;
        self.write_frame(frame, deadline).await
    }

    async fn write_frame(
        self: &Arc<Self>,
        frame: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> std::result::Result<(), OfferFailure> {
        let owned = Arc::clone(self);
        self.transport
            .send_tracked(frame, deadline, move |body| {
                owned.fail(body);
            })
            .await
    }

    pub async fn finish_input(&self, cx: CallContext) -> Result<()> {
        self.transport.finish_input(cx).await
    }

    pub async fn close(&self, cx: CallContext) -> Result<()> {
        if let Ok(mut tx) = self.events.lock() {
            let _ = tx.take();
        }
        self.transport
            .close(cx, |body| {
                self.fail(body);
            })
            .await
    }

    fn closed_error(&self, fallback: &str) -> SeError {
        if let Ok(diag) = self.transport.diagnostics()
            && let Some(body) = diag.failure
        {
            return SeError::from(body);
        }
        failure("Pi RPC connection", fallback)
    }

    fn fail(&self, body: ErrorBody) {
        let _ = self.transport.record_failure(body.clone());
        let pending = {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        for (_, waiter) in pending {
            let _ = waiter.reply.send(Err(SeError::from(body.clone())));
        }
    }

    async fn drain_stdout(&self) -> Result<()> {
        let mut frames = Frames::default();
        loop {
            let (bytes, terminal) = self.transport.read_stream(ProviderStream::Output).await?;
            let max_frame = self.max_frame.load(Ordering::Acquire);
            for item in frames.feed(&bytes, max_frame) {
                match item? {
                    FrameOutcome::Envelope(env, len) => self.receive(env, len).await?,
                    FrameOutcome::SkippedOversized => {}
                }
            }
            if let Some(terminal) = terminal {
                frames.eof()?;
                if let Some(err) = terminal {
                    return Err(SeError::from(err));
                }
                self.transport.mark_stdout_complete()?;
                if !self.pending_lock()?.is_empty() {
                    self.transport.mark_unsettled_eof();
                    if let Some(category) = self.transport.stderr_failure_category() {
                        let mut err = failure(
                            "Pi RPC connection",
                            format!(
                                "{} (provider exited before answering; original request is not replayed)",
                                category.summary()
                            ),
                        );
                        err.body = err.body.with_remedy(se_types::Remedy {
                            text: category.next_step("Pi"),
                            command: Some(se_types::Cmd::Manual),
                        });
                        return Err(err);
                    }
                    return Err(failure(
                        "Pi RPC connection",
                        "protocol EOF; unsettled requests retain uncertain input",
                    ));
                }
                return Ok(());
            }
        }
    }

    async fn receive(&self, env: Envelope, bytes: usize) -> Result<()> {
        let (msg, reply, recovered) = match env {
            Envelope::Response {
                id,
                command,
                outcome,
            } => {
                let waiter = self
                    .pending_lock()?
                    .remove(&id)
                    .ok_or_else(|| failure("Pi RPC response", "unknown request identity"))?;
                if waiter.command != command {
                    return Err(failure(
                        "Pi RPC response",
                        format!(
                            "response command {command:?} mismatches request {:?}",
                            waiter.command
                        ),
                    ));
                }
                let copy = match &outcome {
                    Ok(v) => Ok(v.clone()),
                    Err(e) => Err(SeError::from(e.body.clone())),
                };
                (
                    Message::Response {
                        id,
                        command,
                        outcome,
                    },
                    Some((waiter.reply, copy)),
                    false,
                )
            }
            Envelope::ExtensionUiRequest {
                id,
                method,
                payload,
            } => (
                Message::ExtensionUiRequest {
                    id,
                    method,
                    payload,
                },
                None,
                false,
            ),
            Envelope::Event { kind, payload } => {
                let recovered = matches!(
                    kind.as_str(),
                    "message_update" | "message_end" | "tool_execution_start"
                );
                (Message::Event { kind, payload }, None, recovered)
            }
        };
        let seq = self.transport.next_event_sequence()?;
        let sender = self
            .events
            .lock()
            .map_err(|_| failure("Pi RPC updates", "poisoned state"))?
            .clone()
            .ok_or_else(|| failure("Pi RPC updates", "connection closed"))?;
        sender
            .send(Incoming {
                sequence: seq,
                bytes,
                message: msg,
            })
            .await
            .map_err(|_| {
                failure(
                    "Pi RPC updates",
                    "consumer closed before pending protocol work settled",
                )
            })?;
        self.transport.record_event_queued(seq, recovered)?;
        if let Some((tx, res)) = reply {
            let _ = tx.send(res);
        }
        Ok(())
    }
}
