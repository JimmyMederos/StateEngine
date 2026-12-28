use crate::{
    completion::{self, Completion, Reply},
    connection,
    error::*,
    open::SqliteHost,
    *,
};
use std::{
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
mod append;
mod atlas;
mod erase;
use crate::checkpoint_task;
/// Admission gate. Closing is final: recovery never reopens a draining writer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    Open,
    Recovering,
    Closed,
}
struct AdmissionState {
    bytes: usize,
    requests: usize,
    /// An agent import is queued or committing. It is far larger than the
    /// resident bound, so it holds this one slot instead of queue bytes.
    transfer: bool,
    lifecycle: Lifecycle,
    flush: bool,
    recovery_queued: bool,
}
struct Shared {
    admission: Mutex<AdmissionState>,
    byte_limit: usize,
    request_limit: usize,
    group_limit: usize,
}
struct Request {
    batch: AtomicBatch,
    stop: Option<Arc<crate::remote::RemoteStopAuthority>>,
    reply: Reply<CommitReceipt>,
    queued: Instant,
    bytes: usize,
    materialized: usize,
    transfer: bool,
}
#[allow(
    clippy::large_enum_variant,
    reason = "Owned batches stay inline in the bounded channel; flush, drain and recovery have three reserved slots."
)]
enum Command {
    Append(Request),
    Atlas(atlas::AtlasRequest),
    Erase(Box<erase::EraseRequest>),
    Flush(Instant, Reply<FlushReport>),
    Drain(Instant),
    Displaced(Instant),
    Recover,
}
/// Submission diagnostics belong to each completion's receipt, with no second stream.
///
/// ```compile_fail
/// fn legacy_observer(client: &se_store::SqliteClient) {
///     client.take_timings();
/// }
/// ```
#[derive(Clone)]
pub struct SqliteClient {
    sender: SyncSender<Command>,
    shared: Arc<Shared>,
    staging: Arc<StagingContext>,
}
struct StagingContext {
    path: std::path::PathBuf,
    info: StoreInfo,
    identity: LeaseIdentity,
}
impl TextStaging for SqliteClient {
    fn stage_text(
        &self,
        source: &mut dyn std::io::Read,
        maximum: u64,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<StagedText> {
        if self
            .shared
            .admission
            .lock()
            .map_err(|_| fail(StoreErrorCode::WriterClosed, "writer admission poisoned"))?
            .lifecycle
            == Lifecycle::Closed
        {
            return Err(fail(
                StoreErrorCode::WriterClosed,
                "writer is draining or closed",
            ));
        }
        crate::staging::stage(
            &self.staging.path,
            &self.staging.info,
            &self.staging.identity,
            source,
            maximum,
            lease,
        )
    }
}
pub struct SqliteWriter {
    client: SqliteClient,
    context: BackupContext,
    thread: Option<JoinHandle<StoreResult<DrainedHost<SqliteHost>>>>,
}
impl Shared {
    fn completed(&self, bytes: usize) -> StoreResult<()> {
        let mut s = self
            .admission
            .lock()
            .map_err(|_| fail(StoreErrorCode::WriterClosed, "writer admission poisoned"))?;
        s.bytes = s
            .bytes
            .checked_sub(bytes)
            .ok_or_else(|| invalid("writer byte accounting underflow"))?;
        s.requests = s
            .requests
            .checked_sub(1)
            .ok_or_else(|| invalid("writer request accounting underflow"))?;
        Ok(())
    }
    fn transfer_finished(&self) -> StoreResult<()> {
        self.admission
            .lock()
            .map_err(|_| fail(StoreErrorCode::WriterClosed, "writer admission poisoned"))?
            .transfer = false;
        Ok(())
    }
    fn set_recovering(&self, recovering: bool) -> StoreResult<()> {
        let mut s = self
            .admission
            .lock()
            .map_err(|_| fail(StoreErrorCode::WriterClosed, "writer admission poisoned"))?;
        if s.lifecycle != Lifecycle::Closed {
            s.lifecycle = if recovering {
                Lifecycle::Recovering
            } else {
                Lifecycle::Open
            };
        }
        Ok(())
    }
}
impl WriterClient for SqliteClient {
    type Completion = Completion<CommitReceipt>;
    fn submit(&self, batch: AtomicBatch) -> StoreResult<Self::Completion> {
        self.submit_with_stop_context(batch, None)
    }
}
impl SqliteClient {
    /// A fenced stop retains its exact selection until the writer verifies it.
    pub fn submit_with_stop_context(
        &self,
        batch: AtomicBatch,
        stop: Option<Arc<crate::remote::RemoteStopAuthority>>,
    ) -> StoreResult<Completion<CommitReceipt>> {
        let (bytes, materialized) = crate::transaction::batch_sizes(&batch)?;
        // Stop context has a fixed number of bounded IDs, with no free text.
        let bytes = bytes.saturating_add(if stop.is_some() { 4096 } else { 0 });
        // `batch_sizes` already held a transfer to its own larger bound.
        let transfer = crate::import::is_transfer(&batch);
        let bytes = if transfer { 0 } else { bytes };
        if !transfer && materialized > self.shared.group_limit {
            return Err(fail(
                StoreErrorCode::BodyTooLarge,
                "request exceeds writer materialized group limit",
            ));
        }
        // Serialize admission with the drain barrier, so no accepted request can
        // enter behind it. The lock protects counters only, never SQLite work.
        let mut s = self
            .shared
            .admission
            .lock()
            .map_err(|_| fail(StoreErrorCode::WriterClosed, "writer admission poisoned"))?;
        if s.lifecycle == Lifecycle::Closed {
            return Err(fail(
                StoreErrorCode::WriterClosed,
                "writer is draining or closed",
            ));
        }
        if s.lifecycle == Lifecycle::Recovering {
            if !s.recovery_queued && self.sender.try_send(Command::Recover).is_ok() {
                s.recovery_queued = true;
            }
            return Err(fail(
                StoreErrorCode::Busy,
                "writer reopen pending after an uncertain commit; retry the original identity",
            ));
        }
        let next = s
            .bytes
            .checked_add(bytes)
            .ok_or_else(|| invalid("writer byte accounting overflow"))?;
        if next > self.shared.byte_limit || s.requests == self.shared.request_limit {
            return Err(fail(
                StoreErrorCode::Backpressure,
                "writer request/resident byte bound reached",
            ));
        }
        if transfer && s.transfer {
            return Err(fail(
                StoreErrorCode::Backpressure,
                "another agent import is still committing; nothing of this one was written",
            ));
        }
        let (reply, wait) = completion::channel();
        self.sender
            .try_send(Command::Append(Request {
                batch,
                stop,
                reply,
                queued: Instant::now(),
                bytes,
                materialized,
                transfer,
            }))
            .map_err(|e| refused(e, "writer did not accept the operation"))?;
        s.bytes = next;
        s.requests += 1;
        s.transfer |= transfer;
        Ok(wait)
    }
}
/// The writer queue's refusal: a full queue is backpressure, a gone one is closed.
fn refused<T>(error: TrySendError<T>, cause: &str) -> Box<StoreError> {
    let code = match error {
        TrySendError::Full(_) => StoreErrorCode::Backpressure,
        TrySendError::Disconnected(_) => StoreErrorCode::WriterClosed,
    };
    fail(code, cause)
}
pub(crate) fn start(
    mut host: SqliteHost,
    options: WriterOptions,
    lease: Arc<dyn RuntimeLease>,
) -> StoreResult<SqliteWriter> {
    let info = connection::info(&host.engine.db)?;
    let identity = crate::open::validate_lease(&info, &*lease, LeaseMode::Host)?;
    if identity.generation != host.engine.identity.generation {
        return Err(fail(
            StoreErrorCode::GenerationChanged,
            "writer lease differs from maintenance owner",
        ));
    }
    if options.maximum_requests.get() > 256
        || options.queue_requests.get() > 256
        || options.resident_bytes.get() > 1024 * 1024
        || options.group_bytes.get() > 2 * 1024 * 1024
    {
        return Err(invalid("writer options exceed bounded request/byte limits"));
    }
    match crate::read_phase::runtime_owner_at(&host.engine.db, &info)? {
        se_types::Read::Present { value: owner }
            if owner.generation.get() == identity.generation && owner.handover.is_none() => {}
        _ => {
            return Err(fail(
                StoreErrorCode::GenerationChanged,
                "writer startup requires the committed matching runtime owner without an unresolved transfer",
            ));
        }
    }
    connection::explicit_checkpoints(&host.engine.db)?;
    host.lease = Some(lease.clone());
    // Three reserved control slots: one flush, one coalesced recovery request,
    // and the unique owner's drain. Regular submissions remain bounded by queue_requests.
    let request_limit = options.queue_requests.get() as usize;
    let shared = Arc::new(Shared {
        admission: Mutex::new(AdmissionState {
            bytes: 0,
            requests: 0,
            transfer: false,
            lifecycle: Lifecycle::Open,
            flush: false,
            recovery_queued: false,
        }),
        byte_limit: options.resident_bytes.get() as usize,
        request_limit,
        group_limit: options.group_bytes.get() as usize,
    });
    let (sender, receiver) = mpsc::sync_channel(request_limit + 3);
    let client = SqliteClient {
        sender,
        shared: shared.clone(),
        staging: Arc::new(StagingContext {
            path: host.reader.path.clone(),
            info: connection::info(&host.engine.db)?,
            identity,
        }),
    };
    let context = host.context.clone();
    let checkpoint = checkpoint_task::CheckpointTask::spawn(
        host.reader.clone(),
        context.clone(),
        lease.clone(),
        host.engine.checkpoints.gate.clone(),
    )?;
    let thread = std::thread::Builder::new()
        .name("se-store-writer".into())
        .spawn(move || run(host, options, lease, receiver, shared, checkpoint))
        .map_err(invalid)?;
    Ok(SqliteWriter {
        client,
        context,
        thread: Some(thread),
    })
}
impl SqliteHost {
    /// Close just the retained SQLite connection returned by drain_displaced.
    /// The displaced home is unavailable for checkpoint or backup publication.
    pub fn close_displaced(self) -> StoreResult<()> {
        self.engine.db.close().map_err(|(_, error)| sql(error))
    }
}

impl SqliteWriter {
    fn seal(&self, deadline: Duration) -> StoreResult<()> {
        self.seal_command(Command::Drain(Instant::now() + deadline))
    }

    fn seal_command(&self, command: Command) -> StoreResult<()> {
        let mut s = self
            .client
            .shared
            .admission
            .lock()
            .map_err(|_| fail(StoreErrorCode::WriterClosed, "writer admission poisoned"))?;
        if s.lifecycle == Lifecycle::Closed {
            return Err(fail(
                StoreErrorCode::WriterClosed,
                "writer already draining",
            ));
        }
        s.lifecycle = Lifecycle::Closed;
        self.client.sender.try_send(command).map_err(|_| {
            fail(
                StoreErrorCode::WriterClosed,
                "writer drain receiver is gone",
            )
        })
    }
}
impl Drop for SqliteWriter {
    fn drop(&mut self) {
        if self.thread.is_some() {
            let _ = self.seal(Duration::from_secs(5));
        }
    }
}
impl WriterOwner for SqliteWriter {
    type Host = SqliteHost;
    type Client = SqliteClient;
    type Flush = Completion<FlushReport>;
    type Drain = Completion<DrainedHost<SqliteHost>>;
    fn client(&self) -> Self::Client {
        self.client.clone()
    }
    fn backup_context(&self) -> BackupContext {
        self.context.clone()
    }
    fn flush(&mut self, deadline: Duration) -> StoreResult<Self::Flush> {
        let mut s = self
            .client
            .shared
            .admission
            .lock()
            .map_err(|_| fail(StoreErrorCode::WriterClosed, "writer admission poisoned"))?;
        if s.lifecycle == Lifecycle::Closed || s.flush {
            return Err(fail(
                StoreErrorCode::Backpressure,
                "writer closed or flush already pending",
            ));
        }
        let (reply, wait) = completion::channel();
        self.client
            .sender
            .try_send(Command::Flush(Instant::now() + deadline, reply))
            .map_err(|_| fail(StoreErrorCode::WriterClosed, "flush receiver is gone"))?;
        s.flush = true;
        Ok(wait)
    }
    fn drain(self, deadline: Duration) -> Self::Drain {
        self.join(Command::Drain(Instant::now() + deadline))
    }
}

impl SqliteWriter {
    /// Join accepted writes after loss of the original state directory. No
    /// reopen, checkpoint or lookup of the database by its former name.
    pub fn drain_displaced(self, deadline: Duration) -> Completion<DrainedHost<SqliteHost>> {
        self.join(Command::Displaced(Instant::now() + deadline))
    }

    fn join(mut self, command: Command) -> Completion<DrainedHost<SqliteHost>> {
        let (reply, wait) = completion::channel();
        if let Err(e) = self.seal_command(command) {
            reply.send(Err(e));
            return wait;
        }
        let Some(thread) = self.thread.take() else {
            reply.send(Err(fail(
                StoreErrorCode::WriterClosed,
                "writer join ownership absent",
            )));
            return wait;
        };
        // A transient join helper keeps thread::join off the host executor. The
        // writer thread joined the checkpoint task before its final checkpoint,
        // so the returned host owns its only live connection.
        let _ = std::thread::Builder::new()
            .name("se-store-join".into())
            .spawn(move || {
                let result = thread.join().unwrap_or_else(|_| {
                    Err(fail(
                        StoreErrorCode::CommitOutcomeUnknown,
                        "writer panicked; resolve original operation keys",
                    ))
                });
                reply.send(result);
            });
        wait
    }
}
fn flush(
    host: &mut SqliteHost,
    deadline: Instant,
    lease: &dyn RuntimeLease,
    status: &checkpoint_task::Status,
) -> StoreResult<FlushReport> {
    if Instant::now() > deadline {
        return Err(fail(StoreErrorCode::Busy, "flush deadline exceeded"));
    }
    let recovery = host
        .engine
        .reopen(&host.reader.path, host.reader.timeout, lease);
    if let Err(error) = recovery {
        host.engine.maintenance = Some(error);
    }
    if !host.engine.poisoned
        && let Err(error) = host.checkpoint(CheckpointMode::Passive, lease)
    {
        host.engine.maintenance = Some(error);
    }
    if host.engine.maintenance.is_none() {
        // The writer's own checkpoint completed fully: it paid the pending
        // debt the background task may still be reporting, so the recovery
        // clears only that pending state before the report reads it. A
        // retained task failure is a real failure: only the task's own next
        // successful tick clears it.
        status.clear_pending();
    }
    let through = host
        .reader
        .info()
        .map_err(|mut error| {
            error.cause.push_str(&format!(
                "; indeterminate operations: {:?}",
                host.engine.indeterminate()
            ));
            error
        })?
        .head;
    Ok(flush_report(host, status, through))
}

fn flush_report(
    host: &SqliteHost,
    status: &checkpoint_task::Status,
    through: Option<StorePosition>,
) -> FlushReport {
    FlushReport {
        maintenance_pending: host.engine.maintenance.is_some()
            || host.engine.poisoned
            || host.engine.checkpoint_pending()
            || status.pending(),
        maintenance_failed: host.engine.maintenance.is_some()
            || host.engine.poisoned
            || status.failed(),
        maintenance_error: host
            .engine
            .maintenance
            .clone()
            .or_else(|| status.last_error()),
        through,
        pending_requests: 0,
        indeterminate: host.engine.indeterminate(),
    }
}
// Idle checkpoint maintenance runs in the background checkpoint task; the
// writer blocks on its ordinary channel and performs no periodic SQLite reads.
fn receive(receiver: &Receiver<Command>) -> StoreResult<Command> {
    receiver.recv().map_err(|_| {
        fail(
            StoreErrorCode::WriterClosed,
            "writer channel ended without an owner drain",
        )
    })
}
fn run(
    mut host: SqliteHost,
    options: WriterOptions,
    lease: Arc<dyn RuntimeLease>,
    receiver: Receiver<Command>,
    shared: Arc<Shared>,
    checkpoint: checkpoint_task::CheckpointTask,
) -> StoreResult<DrainedHost<SqliteHost>> {
    let status = checkpoint.status().clone();
    let mut deferred = None;
    loop {
        let command = match deferred.take() {
            Some(c) => {
                status.set_idle(false);
                c
            }
            None => {
                // Blocking receive: the channel is empty, so the checkpoint
                // task may run its I/O on its own connection without
                // contending for the WAL write lock.
                status.set_idle(true);
                let command = receive(&receiver)?;
                status.set_idle(false);
                command
            }
        };
        match command {
            Command::Atlas(request) => atlas::execute(&mut host, &*lease, &shared, request)?,
            Command::Erase(request) => erase::execute(&mut host, &*lease, &shared, *request)?,
            Command::Append(first) => {
                let (group, next) = append::collect(first, &receiver, &options);
                deferred = next;
                append::execute(&mut host, &*lease, &shared, group)?;
            }
            Command::Recover => {
                shared
                    .admission
                    .lock()
                    .map_err(|_| fail(StoreErrorCode::WriterClosed, "writer admission poisoned"))?
                    .recovery_queued = false;
                let reopened = host
                    .engine
                    .reopen(&host.reader.path, host.reader.timeout, &*lease)
                    .is_ok();
                shared.set_recovering(!reopened)?;
            }
            Command::Flush(deadline, reply) => {
                // No join here on purpose: Pending may be spurious while the
                // task is alive, but a dead task can never be read clean.
                let result = flush(&mut host, deadline, &*lease, &status);
                shared
                    .admission
                    .lock()
                    .map_err(|_| fail(StoreErrorCode::WriterClosed, "writer admission poisoned"))?
                    .flush = false;
                reply.send(result);
            }
            Command::Displaced(deadline) | Command::Drain(deadline) => {
                // SQLite's last close can otherwise unlink WAL sidecars by name
                // in the replacement directory. Leave the original WAL intact.
                connection::explicit_checkpoints(&host.engine.db)?;
                // The report reads the task status, so the task must be dead
                // first: no tick can then move Pending between the writer's
                // final checkpoint and the read. A missed deadline returns an
                // error instead of a host with a live maintenance connection.
                checkpoint.join(deadline)?;
                let report = if matches!(command, Command::Displaced(_))
                    || !lease
                        .checkpoint_allowed()
                        .map_err(|e| fail(StoreErrorCode::Unreadable, e.to_string()))?
                {
                    let through = connection::info(&host.engine.db)?.head;
                    flush_report(&host, &status, through)
                } else {
                    flush(&mut host, deadline, &*lease, &status)?
                };
                return Ok(DrainedHost { host, report });
            }
        }
        // A large uncopied backlog is copied while traffic continues, so the
        // capacity cutoff below owes only the frames since that copy.
        if host.engine.take_copy_request() {
            status.request_copy();
        }
    }
}
