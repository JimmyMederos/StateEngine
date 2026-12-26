//! Owned stdio stream transport shared by line-framed JSON-RPC (ACP) and
//! JSONL (`pi --mode rpc`) protocol connections. Keeps 24-hour zero-wake read
//! timeout retry, ordered writes, uncertain-write preservation, stderr capture,
//! and clean shutdown in one place.
pub(crate) mod rpc;

use crate::{
    CallContext, ProviderIoPlatform, ProviderStream, ProviderTransport, StreamRead,
    acp::OfferFailure, harness::failure_class::FailureCategory,
};
use se_types::{ErrorBody, Generation, Result, SeError};
use std::{
    future::Future,
    num::NonZeroU32,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{sync::oneshot, task::JoinSet, time::Instant};

const READ_CHUNK: NonZeroU32 = NonZeroU32::MIN.saturating_add(64 * 1024 - 1);
const STDERR_PREFIX_LIMIT: usize = 64 * 1024;
const STDERR_TAIL_LIMIT: usize = 4096;

#[derive(Clone, Default)]
pub struct Diagnostics {
    pub stdout_terminal: bool,
    pub stdout_complete: bool,
    pub events_queued: u64,
    pub last_event_at: Option<std::time::Instant>,
    /// Private diagnostics can contain provider secrets; never render these bytes publicly.
    pub stderr_prefix: Vec<u8>,
    /// Rolling private tail cleared on recovery so stale stderr never re-triggers.
    pub stderr_tail: Vec<u8>,
    /// Fixed secret-safe category for the active turn's live stderr condition.
    pub live_stderr_issue: Option<FailureCategory>,
    pub stderr_bytes: u64,
    pub stderr_complete: bool,
    pub failure: Option<ErrorBody>,
}

impl Diagnostics {
    /// Returns whether stderr output exceeded the retained prefix buffer.
    pub fn stderr_truncated(&self) -> bool {
        self.stderr_bytes > self.stderr_prefix.len() as u64
    }
}

pub(crate) struct StdioTransport {
    io: Arc<dyn ProviderIoPlatform>,
    transport: Arc<ProviderTransport>,
    generation: Generation,
    label: &'static str,
    closing: AtomicBool,
    unsettled_eof: AtomicBool,
    diagnostics: Mutex<Diagnostics>,
    changed: tokio::sync::watch::Sender<u64>,
    writer: Arc<tokio::sync::Mutex<()>>,
    writes: tokio::sync::Mutex<JoinSet<()>>,
    readers: tokio::sync::Mutex<JoinSet<()>>,
}

impl StdioTransport {
    pub fn new(
        io: Arc<dyn ProviderIoPlatform>,
        transport: ProviderTransport,
        generation: Generation,
        label: &'static str,
    ) -> Arc<Self> {
        Arc::new(Self {
            io,
            transport: Arc::new(transport),
            generation,
            label,
            closing: AtomicBool::new(false),
            unsettled_eof: AtomicBool::new(false),
            diagnostics: Mutex::new(Diagnostics::default()),
            changed: tokio::sync::watch::channel(0).0,
            writer: Arc::new(tokio::sync::Mutex::new(())),
            writes: tokio::sync::Mutex::new(JoinSet::new()),
            readers: tokio::sync::Mutex::new(JoinSet::new()),
        })
    }

    pub async fn spawn_readers<Out, OutFut, OnFail>(
        self: &Arc<Self>,
        on_stdout: Out,
        on_fail: OnFail,
    ) where
        Out: FnOnce() -> OutFut + Send + 'static,
        OutFut: Future<Output = Result<()>> + Send + 'static,
        OnFail: Fn(ErrorBody) + Send + Sync + Clone + 'static,
    {
        let mut tasks = self.readers.lock().await;
        let out_self = Arc::clone(self);
        let out_fail = on_fail.clone();
        tasks.spawn(async move {
            let result = on_stdout().await;
            if let Ok(mut diag) = out_self.diagnostics.lock() {
                diag.stdout_terminal = true;
            }
            out_self.notify_changed();
            if let Err(err) = result {
                out_fail(err.body);
            }
        });
        let err_self = Arc::clone(self);
        tasks.spawn(async move {
            if let Err(err) = err_self.drain_stderr().await {
                on_fail(err.body);
            }
        });
    }

    pub fn generation(&self) -> Generation {
        self.generation
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changed.subscribe()
    }

    pub fn notify_changed(&self) {
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub fn is_unsettled_eof(&self) -> bool {
        self.unsettled_eof.load(Ordering::Acquire)
    }

    pub fn mark_unsettled_eof(&self) {
        self.unsettled_eof.store(true, Ordering::Release);
    }

    fn err(&self, topic: &str, reason: impl std::fmt::Display) -> SeError {
        se_core::scope::unreadable(&format!("{} {topic}", self.label), &reason.to_string())
    }

    pub fn diagnostics(&self) -> Result<Diagnostics> {
        Ok(self
            .diagnostics
            .lock()
            .map_err(|_| self.err("diagnostics", "poisoned state"))?
            .clone())
    }

    pub fn clear_live_stderr(&self) {
        let cleared = self.diagnostics.lock().is_ok_and(|mut diag| {
            let had = diag.live_stderr_issue.take().is_some();
            diag.stderr_tail.clear();
            had
        });
        if cleared {
            self.notify_changed();
        }
    }

    pub fn next_event_sequence(&self) -> Result<u64> {
        self.diagnostics
            .lock()
            .map_err(|_| self.err("diagnostics", "poisoned state"))?
            .events_queued
            .checked_add(1)
            .ok_or_else(|| self.err("updates", "event sequence exhausted"))
    }

    pub fn record_event_queued(&self, sequence: u64, clear_stderr: bool) -> Result<()> {
        let mut diag = self
            .diagnostics
            .lock()
            .map_err(|_| self.err("diagnostics", "poisoned state"))?;
        diag.events_queued = sequence;
        diag.last_event_at = Some(std::time::Instant::now());
        if clear_stderr {
            diag.live_stderr_issue = None;
            diag.stderr_tail.clear();
        }
        drop(diag);
        self.notify_changed();
        Ok(())
    }

    pub fn mark_stdout_complete(&self) -> Result<()> {
        self.diagnostics
            .lock()
            .map_err(|_| self.err("diagnostics", "poisoned state"))?
            .stdout_complete = true;
        Ok(())
    }

    pub fn stderr_failure_category(&self) -> Option<FailureCategory> {
        let diag = self.diagnostics.lock().ok()?;
        let text = String::from_utf8_lossy(&diag.stderr_prefix);
        crate::harness::failure_class::classify_text(&text)
    }

    pub fn live_stderr_issue(&self) -> Option<FailureCategory> {
        self.diagnostics.lock().ok()?.live_stderr_issue
    }

    pub fn require_open(&self) -> Result<()> {
        if self.closing.load(Ordering::Acquire) {
            return Err(self.err(
                "connection",
                "connection is closing; original input is not replayed",
            ));
        }
        if let Some(error) = self
            .diagnostics
            .lock()
            .map_err(|_| self.err("diagnostics", "poisoned state"))?
            .failure
            .clone()
        {
            return Err(SeError::from(error));
        }
        Ok(())
    }

    pub fn record_failure(&self, error: ErrorBody) -> Result<()> {
        self.diagnostics
            .lock()
            .map_err(|_| self.err("diagnostics", "poisoned state"))?
            .failure
            .get_or_insert(error);
        self.notify_changed();
        Ok(())
    }

    pub async fn read_stream(
        &self,
        stream: ProviderStream,
    ) -> Result<(Vec<u8>, Option<Option<ErrorBody>>)> {
        loop {
            match self
                .io
                .read(
                    &self.transport,
                    stream,
                    READ_CHUNK,
                    CallContext::new(self.generation, Duration::from_secs(24 * 60 * 60)),
                )
                .await
            {
                Ok(StreamRead::Bytes(bytes)) => return Ok((bytes, None)),
                Ok(StreamRead::Eof) => return Ok((Vec::new(), Some(None))),
                Ok(StreamRead::Failed { bytes, error }) => return Ok((bytes, Some(Some(error)))),
                Err(error)
                    if matches!(error.body.detail(), se_types::Detail::DeadlineExceeded(_)) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn drain_stderr(&self) -> Result<()> {
        loop {
            let (bytes, terminal) = self.read_stream(ProviderStream::Error).await?;
            let notify = {
                let mut diag = self
                    .diagnostics
                    .lock()
                    .map_err(|_| self.err("diagnostics", "poisoned state"))?;
                diag.stderr_bytes = diag
                    .stderr_bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| self.err("diagnostics", "stderr byte count overflow"))?;
                let remaining = STDERR_PREFIX_LIMIT.saturating_sub(diag.stderr_prefix.len());
                diag.stderr_prefix
                    .extend_from_slice(&bytes[..bytes.len().min(remaining)]);
                append_stderr_tail(&mut diag.stderr_tail, &bytes);
                let live = crate::harness::failure_class::classify_live_stderr(&diag.stderr_tail);
                let changed = live.is_some() && diag.live_stderr_issue != live;
                if live.is_some() {
                    diag.live_stderr_issue = live;
                }
                if let Some(done) = &terminal {
                    diag.stderr_complete = done.is_none();
                }
                changed
            };
            if notify {
                self.notify_changed();
            }
            if let Some(done) = terminal {
                return done.map_or(Ok(()), |body| Err(SeError::from(body)));
            }
        }
    }

    pub async fn send_tracked<OnFail>(
        self: &Arc<Self>,
        bytes: Vec<u8>,
        until: Instant,
        on_fail: OnFail,
    ) -> std::result::Result<(), OfferFailure>
    where
        OnFail: Fn(ErrorBody) + Send + Sync + 'static,
    {
        self.require_open()?;
        let (completed, response) = oneshot::channel();
        let mut jobs = tokio::time::timeout_at(until, self.writes.lock())
            .await
            .map_err(|_| {
                self.err(
                    "write admission",
                    "writer queue is busy; original request retained",
                )
            })?;
        while let Some(joined) = jobs.try_join_next() {
            if joined.is_err() {
                let error = self.err(
                    "writer",
                    "owned writer panicked; partial input remains uncertain",
                );
                on_fail(error.body.clone());
                return Err(error.into());
            }
        }
        if jobs.len() >= 128 {
            let error = self.err(
                "writer",
                "128 owned writes remain unsettled; no new write offered",
            );
            on_fail(error.body.clone());
            return Err(error.into());
        }
        // Acquire serial write lock before spawning so scheduler order cannot
        // splice a later cancel or prompt ahead of an earlier accepted frame.
        let serial = tokio::time::timeout_at(until, self.writer.clone().lock_owned())
            .await
            .map_err(|_| {
                self.err(
                    "write queue",
                    "deadline before native write; original request retained",
                )
            })?;
        self.require_open()?;
        let owned = Arc::clone(self);
        jobs.spawn(async move {
            let _serial = serial;
            let result = owned.write(bytes, until).await;
            if let Err(error) = &result {
                on_fail(error.error.body.clone());
            }
            let _ = completed.send(result);
        });
        drop(jobs);
        tokio::time::timeout_at(until, response)
            .await
            .map_err(|_| {
                OfferFailure::uncertain(self.err(
                    "write",
                    "owned write remains uncertain after its caller's bound; do not replay",
                ))
            })?
            .map_err(|_| {
                OfferFailure::uncertain(self.err(
                    "write",
                    "owned writer outcome is unavailable; do not replay",
                ))
            })?
    }

    async fn write(&self, bytes: Vec<u8>, until: Instant) -> std::result::Result<(), OfferFailure> {
        self.require_open()?;
        let expected = u32::try_from(bytes.len())
            .map_err(|_| self.err("write", "frame exceeds native byte count"))?;
        let written = self
            .io
            .write(
                &self.transport,
                bytes,
                context(self.generation, until, self.label)?,
            )
            .await
            .map_err(OfferFailure::uncertain)?;
        if written.failure.is_some() || written.completed_bytes != expected {
            return Err(OfferFailure {
                error: written.failure.map(SeError::from).unwrap_or_else(|| {
                    self.err(
                        "write",
                        "partial native write; preserve the original input without replay",
                    )
                }),
                completed_bytes: Some(written.completed_bytes),
            });
        }
        Ok(())
    }

    pub async fn finish_input(&self, cx: CallContext) -> Result<()> {
        let deadline = until(&cx, self.label)?;
        join(&self.writes, deadline, self.label).await?;
        self.io
            .finish_input(
                &self.transport,
                context(self.generation, deadline, self.label)?,
            )
            .await
    }

    pub async fn close<OnFail>(&self, cx: CallContext, on_fail: OnFail) -> Result<()>
    where
        OnFail: FnOnce(ErrorBody),
    {
        let deadline = until(&cx, self.label)?;
        self.closing.store(true, Ordering::Release);
        on_fail(
            self.err("connection", "the host closed this connection")
                .body,
        );
        join(&self.writes, deadline, self.label).await?;
        self.io
            .close(
                &self.transport,
                context(self.generation, deadline, self.label)?,
            )
            .await?;
        join(&self.readers, deadline, self.label).await
    }
}

async fn join(
    jobs: &tokio::sync::Mutex<JoinSet<()>>,
    until: Instant,
    label: &'static str,
) -> Result<()> {
    let err = |msg: &str| se_core::scope::unreadable(&format!("{label} task join"), msg);
    let mut jobs = tokio::time::timeout_at(until, jobs.lock())
        .await
        .map_err(|_| err("owned tasks are still busy"))?;
    while let Some(result) = tokio::time::timeout_at(until, jobs.join_next())
        .await
        .map_err(|_| err("join remains retained after its wait bound"))?
    {
        result.map_err(|_| err("owned stream task panicked"))?;
    }
    Ok(())
}

pub(crate) fn until(cx: &CallContext, label: &'static str) -> Result<Instant> {
    Instant::now().checked_add(cx.timeout).ok_or_else(|| {
        se_core::scope::unreadable(&format!("{label} deadline"), "invalid call bound")
    })
}

pub(crate) fn context(
    generation: Generation,
    until: Instant,
    label: &'static str,
) -> Result<CallContext> {
    let remaining = until
        .checked_duration_since(Instant::now())
        .ok_or_else(|| {
            se_core::scope::unreadable(&format!("{label} deadline"), "original wait bound expired")
        })?;
    Ok(CallContext::new(generation, remaining))
}

fn append_stderr_tail(tail: &mut Vec<u8>, chunk: &[u8]) {
    if chunk.len() >= STDERR_TAIL_LIMIT {
        tail.clear();
        tail.extend_from_slice(&chunk[chunk.len() - STDERR_TAIL_LIMIT..]);
        return;
    }
    let overflow = tail
        .len()
        .saturating_add(chunk.len())
        .saturating_sub(STDERR_TAIL_LIMIT);
    if overflow > 0 {
        tail.drain(..overflow);
    }
    tail.extend_from_slice(chunk);
}
