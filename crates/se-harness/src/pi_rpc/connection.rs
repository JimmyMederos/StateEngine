//! Async stdio connection for `pi --mode rpc`, keeping stdout and stderr
//! continuously drained while correlating command responses and UI replies.
use super::{
    failure, wait_until,
    wire::{self, Envelope, Frames, request_id},
};
use crate::{
    CallContext, ProviderIoPlatform, ProviderStream, ProviderTransport, StreamRead,
    acp::{Diagnostics, OfferFailure, until},
};
use se_types::{ErrorBody, Generation, Result, SeError};
use serde_json::{Map, Value};
use std::{
    collections::BTreeMap,
    num::NonZeroU32,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
};

const READ_CHUNK: NonZeroU32 = NonZeroU32::MIN.saturating_add(64 * 1024 - 1);
const STDERR_TAIL_LIMIT: usize = 8 * 1024;
const STDERR_PREFIX_LIMIT: usize = 64 * 1024;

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

pub struct Connection {
    io: Arc<dyn ProviderIoPlatform>,
    transport: Arc<ProviderTransport>,
    generation: Generation,
    next: AtomicU64,
    closing: AtomicBool,
    pending: Mutex<BTreeMap<u64, Pending>>,
    diagnostics: Mutex<Diagnostics>,
    events: Mutex<Option<mpsc::Sender<Incoming>>>,
    changed: tokio::sync::watch::Sender<u64>,
    writer: Arc<tokio::sync::Mutex<()>>,
    writes: tokio::sync::Mutex<JoinSet<()>>,
    readers: tokio::sync::Mutex<JoinSet<()>>,
}

impl Connection {
    pub async fn open(
        io: Arc<dyn ProviderIoPlatform>,
        transport: ProviderTransport,
        generation: Generation,
    ) -> (Arc<Self>, mpsc::Receiver<Incoming>) {
        let (events, receiver) = mpsc::channel(16);
        let connection = Arc::new(Self {
            io,
            transport: Arc::new(transport),
            generation,
            next: AtomicU64::new(1),
            closing: AtomicBool::new(false),
            pending: Mutex::new(BTreeMap::new()),
            diagnostics: Mutex::new(Diagnostics::default()),
            events: Mutex::new(Some(events)),
            changed: tokio::sync::watch::channel(0).0,
            writer: Arc::new(tokio::sync::Mutex::new(())),
            writes: tokio::sync::Mutex::new(JoinSet::new()),
            readers: tokio::sync::Mutex::new(JoinSet::new()),
        });
        let mut tasks = connection.readers.lock().await;
        for stream in [ProviderStream::Output, ProviderStream::Error] {
            let owned = Arc::clone(&connection);
            tasks.spawn(async move {
                let result = owned.drain(stream).await;
                if stream == ProviderStream::Output {
                    if let Ok(mut diag) = owned.diagnostics.lock() {
                        diag.stdout_terminal = true;
                    }
                    owned.changed.send_modify(|v| *v = v.wrapping_add(1));
                }
                if let Err(err) = result {
                    let _ = owned.fail(err.body);
                }
            });
        }
        drop(tasks);
        (connection, receiver)
    }

    pub fn generation(&self) -> Generation {
        self.generation
    }

    pub(super) fn next_id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    fn diag(&self) -> Result<std::sync::MutexGuard<'_, Diagnostics>> {
        self.diagnostics
            .lock()
            .map_err(|_| failure("Pi RPC diagnostics", "poisoned state"))
    }

    fn pending_lock(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<u64, Pending>>> {
        self.pending
            .lock()
            .map_err(|_| failure("Pi RPC requests", "poisoned state"))
    }

    pub fn diagnostics(&self) -> Result<Diagnostics> {
        Ok(self.diag()?.clone())
    }

    pub(super) fn clear_live_stderr(&self) {
        if self.diagnostics.lock().is_ok_and(|mut d| {
            d.stderr_tail.clear();
            d.live_stderr_issue.take().is_some()
        }) {
            self.changed.send_modify(|v| *v = v.wrapping_add(1));
        }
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
        if self.closing.load(Ordering::Acquire) {
            return Err(unsent(failure("Pi RPC request", "connection is closing")));
        }
        if let Some(body) = self.diagnostics().map_err(unsent)?.failure {
            return Err(unsent(SeError::from(body)));
        }
        fields.insert("id".into(), Value::String(request_id(id)));
        fields.insert("type".into(), Value::String(command.into()));
        let frame = wire::encode(&Value::Object(fields)).map_err(unsent)?;
        let (tx, rx) = oneshot::channel();
        self.pending_lock()
            .map_err(unsent)?
            .insert(id, Pending { command, reply: tx });
        if let Err(err) = self.write_frame(frame, cx).await {
            if err.completed_bytes == Some(0)
                && let Ok(mut pending) = self.pending.lock()
            {
                pending.remove(&id);
            }
            return Err(err);
        }
        Ok(rx)
    }

    pub async fn send_ui_response(self: &Arc<Self>, payload: Value, cx: CallContext) -> Result<()> {
        self.write_frame(wire::encode(&payload)?, cx)
            .await
            .map_err(|e| e.error)
    }

    async fn write_frame(
        self: &Arc<Self>,
        frame: Vec<u8>,
        cx: CallContext,
    ) -> std::result::Result<(), OfferFailure> {
        let deadline = until(&cx).map_err(|error| OfferFailure {
            error,
            completed_bytes: Some(0),
        })?;
        let owned = Arc::clone(self);
        let (done_tx, done_rx) = oneshot::channel();
        {
            let mut writes = self.writes.lock().await;
            while writes.try_join_next().is_some() {}
            writes.spawn(async move {
                let _guard = owned.writer.lock().await;
                let expected = frame.len();
                let outcome = match owned.io.write(&owned.transport, frame, cx).await {
                    Ok(w) if w.failure.is_none() && w.completed_bytes as usize == expected => {
                        Ok(())
                    }
                    Ok(w) => {
                        let body = w
                            .failure
                            .unwrap_or_else(|| failure("Pi RPC write", "short frame write").body);
                        let _ = owned.fail(body.clone());
                        Err(OfferFailure {
                            error: SeError::from(body),
                            completed_bytes: Some(w.completed_bytes),
                        })
                    }
                    Err(error) => {
                        let _ = owned.fail(error.body.clone());
                        Err(OfferFailure {
                            error,
                            completed_bytes: Some(0),
                        })
                    }
                };
                let _ = done_tx.send(outcome);
            });
        }
        wait_until(deadline, done_rx, "Pi RPC write", "timed out writing frame")
            .await
            .map_err(|error| OfferFailure {
                error,
                completed_bytes: None,
            })?
            .map_err(|_| OfferFailure {
                error: failure("Pi RPC write", "write task terminated unexpectedly"),
                completed_bytes: None,
            })?
    }

    pub async fn drain_stream(&self, cx: &CallContext) -> Result<()> {
        let deadline = until(cx)?;
        let mut rx = self.changed.subscribe();
        while !self.diagnostics()?.stdout_terminal {
            if wait_until(
                deadline,
                rx.changed(),
                "Pi RPC drain",
                "timed out waiting for stdout EOF",
            )
            .await?
            .is_err()
            {
                break;
            }
        }
        Ok(())
    }

    pub async fn close(&self, cx: CallContext) -> Result<()> {
        self.closing.store(true, Ordering::Release);
        let deadline = until(&cx)?;
        let _ = self.io.close(&self.transport, cx).await;
        let _ = tokio::time::timeout_at(deadline, async {
            let mut writes = self.writes.lock().await;
            writes.abort_all();
            while writes.join_next().await.is_some() {}
            let mut readers = self.readers.lock().await;
            readers.abort_all();
            while readers.join_next().await.is_some() {}
        })
        .await;
        if let Ok(mut tx) = self.events.lock() {
            *tx = None;
        }
        let _ = self.fail(failure("Pi RPC connection", "connection closed").body);
        Ok(())
    }

    fn closed_error(&self, fallback: &str) -> SeError {
        self.diagnostics
            .lock()
            .ok()
            .and_then(|d| d.failure.clone())
            .map_or_else(|| failure("Pi RPC connection", fallback), SeError::from)
    }

    fn fail(&self, body: ErrorBody) -> Result<()> {
        {
            let mut diag = self.diag()?;
            if diag.failure.is_none() {
                diag.failure = Some(body.clone());
            }
        }
        if let Ok(mut pending) = self.pending.lock() {
            for (_, item) in std::mem::take(&mut *pending) {
                let _ = item.reply.send(Err(SeError::from(body.clone())));
            }
        }
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
        Ok(())
    }

    async fn drain(&self, stream: ProviderStream) -> Result<()> {
        let mut frames = Frames::default();
        loop {
            let read_cx = CallContext::new(self.generation, Duration::from_secs(300));
            let (bytes, terminal) = match self
                .io
                .read(&self.transport, stream, READ_CHUNK, read_cx)
                .await?
            {
                StreamRead::Bytes(bytes) => (bytes, None),
                StreamRead::Eof => (Vec::new(), Some(None)),
                StreamRead::Failed { bytes, error } => (bytes, Some(Some(error))),
            };
            if stream == ProviderStream::Error {
                if let Some(done) = self.record_stderr(&bytes, terminal)? {
                    return done;
                }
                continue;
            }
            for frame in frames.feed(&bytes) {
                let (env, length) = frame?;
                self.receive(env, length).await?;
            }
            if let Some(terminal) = terminal {
                frames.eof()?;
                if let Some(error) = terminal {
                    return Err(SeError::from(error));
                }
                self.diag()?.stdout_complete = true;
                return if self.pending_lock()?.is_empty() {
                    Ok(())
                } else {
                    Err(self.eof_error())
                };
            }
        }
    }

    fn eof_error(&self) -> SeError {
        let stderr_text = self
            .diagnostics
            .lock()
            .ok()
            .map(|d| String::from_utf8_lossy(&d.stderr_prefix).into_owned())
            .unwrap_or_default();
        if wire::is_pi_auth_error(&stderr_text) {
            return super::auth_failure(
                "Pi RPC connection",
                "Pi exited with no configured provider credentials",
            );
        }
        if let Some(cat) = crate::harness::failure_class::classify_text(&stderr_text) {
            let mut err = failure(
                "Pi RPC connection",
                format!("{} (provider exited before answering)", cat.summary()),
            );
            err.body = err.body.with_remedy(se_types::Remedy {
                text: cat.next_step("Pi"),
                command: Some(se_types::Cmd::Manual),
            });
            return err;
        }
        let trimmed = crate::acp::sanitize_summary(stderr_text.trim());
        if !trimmed.is_empty() {
            return failure(
                "Pi RPC connection",
                format!("Pi exited before answering: {trimmed}"),
            );
        }
        failure(
            "Pi RPC connection",
            "protocol EOF; unsettled requests retain uncertain input",
        )
    }

    fn record_stderr(
        &self,
        bytes: &[u8],
        terminal: Option<Option<ErrorBody>>,
    ) -> Result<Option<Result<()>>> {
        let notify = {
            let mut diag = self.diag()?;
            diag.stderr_bytes = diag
                .stderr_bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| failure("Pi RPC diagnostics", "stderr byte count overflow"))?;
            let rem = STDERR_PREFIX_LIMIT.saturating_sub(diag.stderr_prefix.len());
            diag.stderr_prefix
                .extend_from_slice(&bytes[..bytes.len().min(rem)]);
            append_stderr_tail(&mut diag.stderr_tail, bytes);
            let live = crate::harness::failure_class::classify_live_stderr(&diag.stderr_tail);
            let changed = live.is_some() && diag.live_stderr_issue != live;
            if live.is_some() {
                diag.live_stderr_issue = live;
            }
            if let Some(term) = &terminal {
                diag.stderr_complete = term.is_none();
            }
            changed
        };
        if notify {
            self.changed.send_modify(|v| *v = v.wrapping_add(1));
        }
        Ok(terminal.map(|done| done.map_or(Ok(()), |body| Err(SeError::from(body)))))
    }

    async fn receive(&self, frame: Envelope, bytes: usize) -> Result<()> {
        let mut reply_to = None;
        let recovered = matches!(
            &frame,
            Envelope::Event { kind, .. }
                if matches!(kind.as_str(), "message_update" | "message_end" | "tool_execution_start" | "tool_execution_end")
        );
        let message = match frame {
            Envelope::Response {
                id,
                command,
                outcome,
            } => {
                let pending = self.pending_lock()?.remove(&id).ok_or_else(|| {
                    failure("Pi RPC response", "unknown or duplicate request identity")
                })?;
                if pending.command != command {
                    let mismatch = failure(
                        "Pi RPC response",
                        format!("command {command:?} != {:?}", pending.command),
                    );
                    let _ = pending
                        .reply
                        .send(Err(SeError::from(mismatch.body.clone())));
                    return Err(mismatch);
                }
                let copied = outcome
                    .as_ref()
                    .map(Clone::clone)
                    .map_err(|e| SeError::from(e.body.clone()));
                reply_to = Some((pending.reply, outcome));
                Message::Response {
                    id,
                    command,
                    outcome: copied,
                }
            }
            Envelope::ExtensionUiRequest {
                id,
                method,
                payload,
            } => Message::ExtensionUiRequest {
                id,
                method,
                payload,
            },
            Envelope::Event { kind, payload } => Message::Event { kind, payload },
        };
        let sequence = {
            let mut diag = self.diag()?;
            diag.events_queued = diag
                .events_queued
                .checked_add(1)
                .ok_or_else(|| failure("Pi RPC diagnostics", "event sequence overflow"))?;
            diag.last_event_at = Some(std::time::Instant::now());
            if recovered {
                diag.live_stderr_issue = None;
                diag.stderr_tail.clear();
            }
            diag.events_queued
        };
        let sender = self
            .events
            .lock()
            .map_err(|_| failure("Pi RPC stream", "poisoned event channel"))?
            .clone()
            .ok_or_else(|| failure("Pi RPC stream", "session event receiver closed"))?;
        sender
            .send(Incoming {
                sequence,
                bytes,
                message,
            })
            .await
            .map_err(|_| failure("Pi RPC stream", "session event receiver dropped"))?;
        if let Some((tx, outcome)) = reply_to {
            let _ = tx.send(outcome);
        }
        Ok(())
    }
}

fn append_stderr_tail(tail: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() >= STDERR_TAIL_LIMIT {
        tail.clear();
        tail.extend_from_slice(&bytes[bytes.len() - STDERR_TAIL_LIMIT..]);
        return;
    }
    let overflow = (tail.len() + bytes.len()).saturating_sub(STDERR_TAIL_LIMIT);
    if overflow > 0 {
        tail.drain(..overflow);
    }
    tail.extend_from_slice(bytes);
}
