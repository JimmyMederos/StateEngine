//! Background WAL maintenance: idle checkpoints run on a dedicated connection
//! in a dedicated thread, so checkpoint I/O never shares the writer task.
//! PASSIVE in WAL mode does not block the writer, and a slow checkpoint must
//! not stall appends either. The task runs when the writer goes idle after a
//! write, and copies (never resets) during traffic once the writer reports a
//! large uncopied backlog, so the capacity cutoff owes only a short tail. It
//! does nothing at all while the host is idle.
use crate::backup_context::MAX_WAL_BYTES;
use crate::transaction::checkpoint::{probe, wal_checkpoint as checkpoint};
use crate::{error::*, *};
use rusqlite::Connection;
use std::{
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
/// Require a quiet interval before checkpoint I/O; brief request gaps are traffic.
const TICK: Duration = Duration::from_millis(250);
/// Lock-contention backoff for the background connection. A busy reader
/// defers maintenance to another quiet interval. This bounds SQLite's lock
/// wait, not filesystem I/O after the checkpoint has acquired its locks.
const BACKOFF: Duration = Duration::from_millis(10);
/// A fully-checkpointed WAL at least this large is worth resetting the file
/// for; below it the frames are negligible and the next real reset is closer.
const RESET_MIN_FRAMES: i64 = 256;
/// One maintenance fact, never two booleans: Clear owes nothing, Pending owes
/// a checkpoint, and Failed retains the last error for the flush report.
#[derive(Debug, Clone, Default)]
pub(crate) enum Maint {
    #[default]
    Clear,
    Pending,
    Failed(Box<StoreError>),
}
impl Maint {
    fn pending(&self) -> bool {
        !matches!(self, Self::Clear)
    }
    fn failed(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}
#[derive(Default)]
struct State {
    cell: Mutex<Maint>,
}
impl State {
    fn lock(&self) -> MutexGuard<'_, Maint> {
        // The guard body copies or compares one small value and never panics;
        // recovering a poisoned guard keeps the flush report honest instead
        // of taking the maintenance path down with a sibling thread.
        self.cell
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
/// Receipt-visible maintenance state shared between the task and the writer.
/// The idle flag is set by the writer around its blocking receive: the task
/// performs checkpoint I/O only while the writer has no command in flight, so
/// a newly arriving write can still overlap a checkpoint's native I/O. The condition
/// pairs with that edge: the task waits on it instead of polling, and the
/// writer notifies whenever it goes idle or the task must exit. Brief gaps
/// between requests coalesce into one quiet interval; a settled host has no
/// periodic maintenance wakes.
#[derive(Clone)]
pub(crate) struct Status {
    state: Arc<State>,
    idle: Arc<AtomicBool>,
    /// The writer reported a backlog worth copying during traffic.
    copy: Arc<AtomicBool>,
    /// Latest idle edge, coalesced until the writer has stayed quiet for TICK.
    /// Shutdown also signals this condition so no timer delays joining.
    notify: Arc<(Mutex<Option<Instant>>, Condvar)>,
}
impl Default for Status {
    fn default() -> Self {
        // Busy until the writer proves the channel empty: a fresh host has
        // startup traffic, and the hard cutoff stays the fail-safe meanwhile.
        Self {
            state: Arc::default(),
            idle: Arc::new(AtomicBool::new(false)),
            copy: Arc::new(AtomicBool::new(false)),
            notify: Arc::new((Mutex::new(None), Condvar::new())),
        }
    }
}
impl Status {
    pub(crate) fn pending(&self) -> bool {
        self.state.lock().pending()
    }
    pub(crate) fn failed(&self) -> bool {
        self.state.lock().failed()
    }
    /// The retained last maintenance error, or None while the debt is clean.
    pub(crate) fn last_error(&self) -> Option<Box<StoreError>> {
        match &*self.state.lock() {
            Maint::Failed(error) => Some(error.clone()),
            Maint::Clear | Maint::Pending => None,
        }
    }
    /// A writer-driven checkpoint completed fully: the pending debt the task
    /// observed (frames it could not copy yet) is paid on the writer's own
    /// connection, so the report reads clean. A retained Failed is a real
    /// task failure: only the task's own next successful tick clears it.
    pub(crate) fn clear_pending(&self) {
        let mut cell = self.state.lock();
        if matches!(*cell, Maint::Pending) {
            *cell = Maint::Clear;
        }
    }
    pub(crate) fn set_idle(&self, idle: bool) {
        self.idle.store(idle, Ordering::Release);
        if idle {
            self.wake();
        }
    }
    fn idle(&self) -> bool {
        self.idle.load(Ordering::Acquire)
    }
    /// Ask for a PASSIVE copy now, without waiting for a quiet interval.
    pub(crate) fn request_copy(&self) {
        self.copy.store(true, Ordering::Release);
        self.wake();
    }
    /// Signal the maintenance task: the writer has gone idle, or the task must
    /// stop. Cheap enough for the writer's idle edge, and lost notifications
    /// never matter because the task re-reads the real flags after waking.
    pub(crate) fn wake(&self) {
        let (lock, condvar) = &*self.notify;
        let mut seen = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *seen = Some(Instant::now());
        condvar.notify_all();
    }
    /// Coalesce idle edges until a quiet interval, or wake immediately on shutdown.
    ///
    /// `cap` is the backstop for work already owed: a checkpoint that could
    /// not finish (a pinned reader) retries on the next tick, so it is passed
    /// `Some(TICK)`. With nothing owed the caller passes `None` and the task
    /// sleeps here until the writer writes and goes idle again, which is why
    /// an idle host makes no maintenance wakes at all.
    ///
    /// Returns true when shutdown was requested and the task must exit.
    fn wait(&self, closed: &AtomicBool, cap: Option<Duration>) -> bool {
        let deadline = cap.map(|cap| Instant::now() + cap);
        let (lock, condvar) = &*self.notify;
        let mut seen = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        while !closed.load(Ordering::Acquire) {
            if self.copy.load(Ordering::Acquire) {
                break;
            }
            // An idle edge during the wait restarts the quiet interval. Only
            // retained maintenance debt uses the retry deadline without an edge.
            let ready = seen.map(|edge| edge + TICK).or(deadline);
            match ready {
                None => {
                    seen = condvar
                        .wait(seen)
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                }
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    seen = condvar
                        .wait_timeout(seen, left)
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .0;
                }
            }
        }
        // Consume the edge: after a successful checkpoint, a settled host
        // waits indefinitely instead of repeating maintenance on an old edge.
        *seen = None;
        closed.load(Ordering::Acquire)
    }
    /// Record debt without evidence about the log: a retained failure outranks
    /// it and stays until a tick that measured the log succeeds.
    fn owe(&self) {
        let mut cell = self.state.lock();
        if !cell.pending() {
            *cell = Maint::Pending;
        }
    }
    fn retry_delay(&self, failures: &mut se_types::Backoff) -> Option<Duration> {
        let state = self.state.lock();
        if state.failed() {
            // After repeated failures allow one probe per minute. Writer
            // activity and shutdown still interrupt the wait immediately.
            return Some(failures.failed());
        }
        failures.succeeded();
        state.pending().then_some(TICK)
    }
    fn set(&self, maint: Maint) {
        *self.state.lock() = maint;
    }
}
pub(crate) struct CheckpointTask {
    handle: Option<JoinHandle<()>>,
    closed: Arc<AtomicBool>,
    status: Status,
}
impl CheckpointTask {
    /// Starts the task on its own writable connection. The task lives with the
    /// writer that owns it: drain joins it, and drop signals it to exit on its
    /// next wake, so the host is never returned with a stray connection. The
    /// writer's lease is carried so every tick re-checks the gate the writer
    /// itself is bound by.
    pub(crate) fn spawn(
        reader: SqliteReader,
        context: BackupContext,
        lease: Arc<dyn RuntimeLease>,
        gate: crate::transaction::checkpoint::Gate,
    ) -> StoreResult<Self> {
        let status = Status::default();
        let closed = Arc::new(AtomicBool::new(false));
        let (task_status, task_closed) = (status.clone(), closed.clone());
        let handle = std::thread::Builder::new()
            .name("se-store-checkpoint".into())
            .spawn(move || run(reader, context, lease, task_closed, task_status, gate))
            .map_err(invalid)?;
        Ok(Self {
            handle: Some(handle),
            closed,
            status,
        })
    }
    pub(crate) fn status(&self) -> &Status {
        &self.status
    }
    pub(crate) fn signal(&self) {
        self.closed.store(true, Ordering::Release);
        // The task now sleeps until an edge, so shutdown must be an edge too;
        // otherwise drop would wait out an indefinite wait.
        self.status.wake();
    }
    pub(crate) fn join(mut self, deadline: Instant) -> StoreResult<()> {
        self.signal();
        while self
            .handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
        {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                let mut error = fail(
                    StoreErrorCode::Busy,
                    "Background store maintenance did not stop within the drain deadline; storage closure is unproved.",
                );
                error.remedy = se_types::Remedy {
                    text: "Preserve the data home and resolve the storage delay, then restart the runtime process to recreate the maintenance task. For an embedded runtime, restart its owning application.".into(),
                    command: None,
                };
                // Drop signals the worker again. Its connection and lease stay
                // owned by that worker; no clean host is returned to the caller.
                return Err(error);
            };
            // Never enter the unbounded native join while the thread is live.
            std::thread::park_timeout(remaining.min(Duration::from_millis(1)));
        }
        if let Some(handle) = self.handle.take() {
            // A panicked task must read as Failed, never as a clean join:
            // once it is dead the drain report is the last word on the WAL,
            // and a swallowed panic would let that word be Clear.
            if let Err(payload) = handle.join() {
                let message = payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("an unnameable panic payload");
                let mut error = fail(
                    StoreErrorCode::BackupFailed,
                    format!("checkpoint task panicked: {message}"),
                );
                // Only this site is the maintenance task's death; real backup
                // failures keep fail()'s shared remedy for their own cause.
                error.remedy = se_types::Remedy {
                    text: "Restart the runtime (`se down`, then `se up`) to recreate the background maintenance task; preserve the named cause and the store for diagnosis.".into(),
                    command: None,
                };
                self.status.set(Maint::Failed(error));
            }
        }
        Ok(())
    }
}
impl Drop for CheckpointTask {
    fn drop(&mut self) {
        // Detached path: the task exits on its next wake check and closes its
        // own connection; the per-tick lease gate and the hard WAL cutoff keep
        // the store honest meanwhile.
        self.signal();
    }
}
fn run(
    reader: SqliteReader,
    context: BackupContext,
    lease: Arc<dyn RuntimeLease>,
    closed: Arc<AtomicBool>,
    status: Status,
    gate: crate::transaction::checkpoint::Gate,
) {
    let mut failures = se_types::Backoff::new(TICK, Duration::from_secs(60));
    let mut retry = None;
    let mut copy = false;
    while !status.wait(&closed, retry) {
        // Consume the edge even when opening the database fails. Leaving
        // the flag set would bypass every wait. Keep the request locally
        // until the gate admits a copy, including during writer traffic.
        copy |= status.copy.swap(false, Ordering::AcqRel);
        match lease.checkpoint_allowed() {
            Ok(true) => {}
            Ok(false) => {
                // Keep the debt on the old writer. Never open a replacement
                // database to service it. Shutdown interrupts this backoff.
                status.owe();
                retry = Some(failures.failed());
                continue;
            }
            Err(error) => {
                status.set(Maint::Failed(fail(
                    StoreErrorCode::Unreadable,
                    error.to_string(),
                )));
                retry = status.retry_delay(&mut failures);
                continue;
            }
        }
        let connection = connection::connect_checked(&reader.path, true, reader.timeout, |db| {
            // Verify the actual open handle and its name before reading the
            // header, then the lease before any writable configuration.
            connection::explicit_checkpoints(db)?;
            reader.validate_connection(db, true)?;
            db.busy_timeout(BACKOFF).map_err(sql)?;
            let (store, state) = connection::lease_state(db)?;
            connection::validate_lease_state(&store, state, &lease.identity()?, LeaseMode::Host)?;
            reader.validate_connection(db, true)
        })
        .and_then(|db| {
            db.busy_timeout(BACKOFF).map_err(sql)?;
            Ok(db)
        });
        match connection {
            Err(error) => status.set(Maint::Failed(error)),
            Ok(db) => match gate.acquire(BACKOFF) {
                Ok(_permit) => tick(&db, &context, &lease, &status, std::mem::take(&mut copy)),
                Err(_) => status.owe(),
            },
        }
        retry = status.retry_delay(&mut failures);
    }
}
fn tick(
    db: &Connection,
    context: &BackupContext,
    lease: &Arc<dyn RuntimeLease>,
    status: &Status,
    copy: bool,
) {
    if !status.idle() && !copy {
        // The writer has traffic and no backlog worth copying yet.
        return;
    }
    // The writer validates its lease before every operation; the task mirrors
    // that gate before its own I/O so a tick that outlives the writer (the
    // detached drop window) cannot touch a store that has moved on.
    let checked = || {
        let (store, state) = crate::connection::lease_state(db)?;
        let identity = lease.identity()?;
        crate::connection::validate_lease_state(&store, state, &identity, LeaseMode::Host)?;
        probe(db)
    };
    let wal = match checked() {
        Ok(wal) => wal,
        Err(error) => {
            status.set(Maint::Failed(error));
            return;
        }
    };
    if wal.log == 0 {
        status.set(Maint::Clear);
        return;
    }
    if wal.unmeasured() {
        status.owe();
        return;
    }
    if context.suppress_checkpoint(wal.log, wal.bytes >= MAX_WAL_BYTES) {
        status.set(Maint::Pending);
        return;
    }
    if copy || !status.idle() {
        // Traffic: copy frames only. PASSIVE takes no WAL write lock, so
        // commits keep appending while it runs. A reset needs the writer
        // quiet and stays with the idle path or the writer's own cutoff. A
        // copy request skipped the quiet interval, so the writer finishing
        // its commit is no evidence that the traffic ended.
        if wal.log > wal.done {
            status.set(match checkpoint(db, "PASSIVE") {
                Ok((_, log, _)) if log < 0 => return status.owe(),
                Ok(_) => Maint::Pending,
                Err(error) => Maint::Failed(error),
            });
        }
        return;
    }
    if wal.log == wal.done && wal.log >= RESET_MIN_FRAMES {
        // Every frame is already in the main database: the only remaining
        // work is resetting the file, and a reset that copies no frames is
        // fast. PASSIVE never resets a WAL it copies no frames from, so
        // without this step a stranded WAL would keep its high-water size
        // until the next full reset. The short backoff bounds how long a
        // straggling write waits for it. A WAL at the 64 MiB capacity
        // cutoff with uncopied frames deliberately falls through to the
        // PASSIVE path below and pays for its copy in small yieldable
        // steps: a full TRUNCATE here would copy and reset 64 MiB in one
        // tick while holding the WAL lock, and under load that hold
        // collides with the writer's own inline cutoff until one side
        // exhausts its busy wait into a spurious refusal (#201). The
        // write path stays the sole owner of the capacity cut.
        if !status.idle() {
            return;
        }
        after_reset(checkpoint(db, "TRUNCATE"), status);
        return;
    }
    // Fully checkpointed and small: nothing to do, and no debt left behind.
    if wal.log == wal.done {
        status.set(Maint::Clear);
        return;
    }
    if !status.idle() {
        return;
    }
    // New frames to copy: PASSIVE is the mode that never waits on a reader in
    // the WAL, reporting busy instead.
    match checkpoint(db, "PASSIVE") {
        Ok((0, log, done)) if log >= 0 && done == log => {
            reset_after_copy(db, context, status);
        }
        Ok((_, log, _)) if log < 0 => status.owe(),
        Ok((busy, log, done)) => status.set(if busy != 0 || log > done {
            Maint::Pending
        } else {
            Maint::Clear
        }),
        Err(error) => status.set(Maint::Failed(error)),
    }
}
/// The copy completed, so reset the file to zero now instead of leaving it at
/// its high-water size until an idle gap. PASSIVE reports the log it started
/// from, and commits kept appending while it ran: a TRUNCATE holds the WAL
/// write lock while it copies those frames and syncs, and on a slow disk that
/// hold outlasts the writer's busy timeout into a spurious Busy refusal. Reset
/// only a writer still idle and a WAL with nothing left to copy, so the
/// TRUNCATE owes no copy; anything newer is debt for the next quiet interval.
fn reset_after_copy(db: &Connection, context: &BackupContext, status: &Status) {
    match probe(db) {
        Ok(wal) if wal.unmeasured() => status.owe(),
        Ok(wal) if wal.log > wal.done || !status.idle() => {
            status.set(Maint::Pending);
        }
        // A backup may have pinned the log while the copy ran.
        Ok(wal) if context.suppress_checkpoint(wal.log, wal.bytes >= MAX_WAL_BYTES) => {
            status.set(Maint::Pending);
        }
        Ok(_) => after_reset(checkpoint(db, "TRUNCATE"), status),
        Err(error) => status.set(Maint::Failed(error)),
    }
}
/// The debt a reset leaves. Only an uncontended, emptied log clears it: SQLite
/// reports contention as busy with -1 frame counts, which measured nothing.
fn after_reset(report: StoreResult<(i64, i64, i64)>, status: &Status) {
    match report {
        Ok((0, 0, _)) => status.set(Maint::Clear),
        Ok((_, log, _)) if log < 0 => status.owe(),
        Ok(_) => status.set(Maint::Pending),
        Err(error) => status.set(Maint::Failed(error)),
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_back_off_without_hiding_debt_and_success_resets_the_delay() {
        let mut retry = se_types::Backoff::new(TICK, Duration::from_secs(60));
        let status = Status::default();
        status.set(Maint::Failed(invalid("persistent failure")));
        assert_eq!(status.retry_delay(&mut retry), Some(TICK));
        assert_eq!(status.retry_delay(&mut retry), Some(TICK * 2));
        for _ in 0..10 {
            status.retry_delay(&mut retry);
        }
        assert_eq!(
            status.retry_delay(&mut retry),
            Some(Duration::from_secs(60))
        );
        assert!(status.failed());
        status.set(Maint::Pending);
        assert_eq!(status.retry_delay(&mut retry), Some(TICK));
        status.set(Maint::Clear);
        assert_eq!(status.retry_delay(&mut retry), None);
        status.set(Maint::Failed(invalid("new failure")));
        assert_eq!(status.retry_delay(&mut retry), Some(TICK));
    }

    /// Protects: a contended reset keeps its debt, so it is retried.
    #[test]
    fn a_contended_reset_stays_pending() {
        let status = Status::default();
        for contended in [(1, -1, -1), (1, 0, 0), (0, -1, -1), (1, 8, 8), (0, 8, 8)] {
            status.set(Maint::Clear);
            after_reset(Ok(contended), &status);
            assert!(
                status.pending() && !status.failed(),
                "{contended:?} was not kept as debt"
            );
        }
        after_reset(Ok((0, 0, 0)), &status);
        assert!(!status.pending(), "an emptied log owes nothing");
    }
    /// Protects: a log that could not be measured is debt, and never replaces a
    /// retained failure that a later flush would then clear silently.
    #[test]
    fn an_unmeasured_log_keeps_a_retained_failure() -> Result<(), Box<dyn std::error::Error>> {
        // SQLite reports -1/-1 for a database without a write-ahead log.
        let db = Connection::open_in_memory()?;
        assert!(probe(&db)?.unmeasured());
        let context = backup_context(std::path::Path::new("unused"))?;
        let status = Status::default();
        status.set_idle(true);
        reset_after_copy(&db, &context, &status);
        assert!(status.pending() && !status.failed());
        status.set(Maint::Failed(invalid("planted failure")));
        reset_after_copy(&db, &context, &status);
        after_reset(Ok((1, -1, -1)), &status);
        status.clear_pending();
        assert!(status.failed(), "an unmeasured log hid the failure");
        Ok(())
    }
    fn backup_context(path: &std::path::Path) -> StoreResult<BackupContext> {
        Ok(BackupContext {
            state: Arc::new(crate::backup_context::State {
                store: StoreId::from_parts(1_700_000_000_000, [1; 10]).map_err(invalid)?,
                incarnation: 1,
                generation: 1,
                path: path.to_path_buf(),
                slots: crate::read_slots::ReadSlots::new(
                    std::num::NonZeroU32::new(2).ok_or_else(|| invalid("reader capacity"))?,
                )?,
                pending: AtomicBool::new(false),
                pinned: AtomicBool::new(false),
                abort: AtomicBool::new(false),
            }),
        })
    }

    /// Protects: a completed copy never escalates to a TRUNCATE that owes a
    /// copy of frames appended meanwhile (held under the WAL write lock, which
    /// starved a slow-disk writer into Busy), nor to any reset under traffic.
    #[test]
    fn reset_after_copy_owes_no_copy_and_no_traffic() -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        let dir = std::env::temp_dir().join(format!(
            "se-store-reset-{}-{}",
            std::process::id(),
            nanos.as_nanos()
        ));
        std::fs::create_dir(&dir)?;
        let result = reset_cases(&dir.join("state.db"));
        let removed = std::fs::remove_dir_all(&dir);
        result?;
        Ok(removed?)
    }
    fn reset_cases(path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
        let writer = Connection::open(path)?;
        writer.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
             CREATE TABLE t(x BLOB); INSERT INTO t VALUES (zeroblob(65536));",
        )?;
        let task = Connection::open(path)?;
        let context = backup_context(path)?;
        let status = Status::default();
        status.set_idle(true);
        checkpoint(&task, "PASSIVE")?;
        writer.execute_batch("INSERT INTO t VALUES (zeroblob(65536))")?;
        reset_after_copy(&task, &context, &status);
        let wal = probe(&task)?;
        assert!(
            status.pending() && wal.log > wal.done,
            "a reset copied frames appended after the copy: {wal:?}"
        );
        checkpoint(&task, "PASSIVE")?;
        status.set_idle(false);
        reset_after_copy(&task, &context, &status);
        let wal = probe(&task)?;
        assert!(
            status.pending() && wal.log > 0,
            "a reset ran under traffic: {wal:?}"
        );
        status.set_idle(true);
        context.state.pinned.store(true, Ordering::Release);
        reset_after_copy(&task, &context, &status);
        let wal = probe(&task)?;
        assert!(
            status.pending() && wal.log > 0,
            "a reset raced a pinned backup: {wal:?}"
        );
        context.state.pinned.store(false, Ordering::Release);
        reset_after_copy(&task, &context, &status);
        let wal = probe(&task)?;
        assert!(
            !status.pending() && wal.log == 0,
            "an idle, fully copied WAL was not reset: {wal:?}"
        );
        Ok(())
    }
    #[test]
    fn join_records_a_panicked_task_as_failed() -> StoreResult<()> {
        let status = Status::default();
        let task = CheckpointTask {
            handle: Some(std::thread::spawn(|| panic!("planted checkpoint panic"))),
            closed: Arc::new(AtomicBool::new(false)),
            status: status.clone(),
        };
        task.join(Instant::now() + Duration::from_secs(2))?;
        assert!(
            status.failed(),
            "a dead task must read as Failed, never Clear"
        );
        let Some(error) = status.last_error() else {
            panic!("a failed join retains its error");
        };
        assert!(
            error.cause.contains("planted checkpoint panic"),
            "the panic message must be named, got: {}",
            error.cause
        );
        assert!(
            error
                .remedy
                .text
                .contains("recreate the background maintenance task"),
            "the maintenance remedy must name a working step, got: {}",
            error.remedy.text
        );
        Ok(())
    }
}
