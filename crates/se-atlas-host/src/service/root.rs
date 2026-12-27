//! One registered worktree: its writer thread, its watcher, and the state
//! both share with queries.
use crate::service::{
    authorship::Witnesses,
    dirty::{Change, DirtyPath, DirtySet},
    error::{index_error, poisoned},
    settle::Progress,
};
use se_atlas::index::{
    custody::IndexSourceRoot,
    store::{Reader, Words},
};
use se_types::{
    ProjectId, Result,
    code::{CacheEpoch, DescribedWorktree, IndexState, IndexSummary, RecordFeed, RootId},
};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Sender, SyncSender},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// Which worktree to index and where its store lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootSpec {
    pub project: ProjectId,
    pub root: RootId,
    /// The canonical physical source root the project registered.
    pub source: PathBuf,
    /// A directory owned by this root alone; the store lives inside it.
    pub directory: PathBuf,
    /// Set when `source` is a temporary agent's worktree; answers name it.
    pub worktree: Option<DescribedWorktree>,
}

/// What a record feed batch did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedReceipt {
    pub changed: u32,
    pub complete: bool,
}

pub(crate) type FeedReply = SyncSender<Result<FeedReceipt>>;

/// The dirty paths a query's summary was computed from.
pub(crate) struct Dirty {
    pub paths: Vec<DirtyPath>,
    pub overflowed: bool,
}

impl Dirty {
    pub fn change(&self, path: &str) -> Option<Change> {
        self.paths
            .iter()
            .find(|dirty| dirty.path == path)
            .map(|dirty| dirty.change)
    }

    pub fn is_pending(&self) -> bool {
        !self.paths.is_empty() || self.overflowed
    }
}

pub(crate) enum Msg {
    /// The watcher marked paths dirty.
    Wake,
    /// Git moved `HEAD`.
    Head,
    /// Git replaced its index.
    Tracked,
    Feed(Box<RecordFeed>, FeedReply),
    /// A pooled reader or shared word cache transitioned from empty to populated.
    ReaderUsed,
    Stop,
}

/// Readers are pooled per store epoch; a rebuild empties the pool.
#[derive(Default)]
pub(crate) struct ReaderPool {
    epoch: Option<CacheEpoch>,
    idle: Vec<Reader>,
    /// What every reader of this epoch searches words in.
    words: Arc<Words>,
    last_used: Option<Instant>,
}

pub(crate) struct Shared {
    pub spec: RootSpec,
    /// The open project folder, from the store's opening until the root is
    /// closed. Windows cannot remove a folder while a handle on it is open.
    source: Mutex<Option<Arc<IndexSourceRoot>>>,
    pub dirty: Mutex<DirtySet>,
    witnesses: Mutex<Witnesses>,
    pub progress: Mutex<Progress>,
    pub stopping: AtomicBool,
    prepared: AtomicBool,
    pub(crate) cold_indexed: Arc<AtomicU64>,
    last_tracked_check: Mutex<Option<Instant>>,
    readers: Mutex<ReaderPool>,
    sender: Sender<Msg>,
}

const IDLE_READERS: usize = 2;
/// How long an idle reader pool and shared `Words` cache stay warm before eviction.
pub(crate) const IDLE_EVICT_AFTER: Duration = Duration::from_secs(60);
/// Minimum interval between demand-triggered tracked/external-ignore checks.
const TRACKED_REFRESH_MIN: Duration = Duration::from_millis(250);

impl Shared {
    /// Build the shared state and return its writer channel; [`Root::start`]
    /// spawns the writer on it.
    pub(crate) fn new(spec: RootSpec) -> (Arc<Self>, mpsc::Receiver<Msg>) {
        let (sender, receiver) = mpsc::channel();
        let shared = Arc::new(Shared {
            spec,
            source: Mutex::new(None),
            dirty: Mutex::new(DirtySet::default()),
            witnesses: Mutex::new(Witnesses::default()),
            progress: Mutex::new(Progress::default()),
            stopping: AtomicBool::new(false),
            prepared: AtomicBool::new(false),
            cold_indexed: Arc::new(AtomicU64::new(0)),
            last_tracked_check: Mutex::new(None),
            readers: Mutex::new(ReaderPool::default()),
            sender,
        });
        (shared, receiver)
    }

    /// Wake the writer on query demand to check external ignore files and Git
    /// tracked-file changes without polling on an idle timer.
    pub(crate) fn maybe_refresh_tracked(&self) {
        if self.stopping() {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .last_tracked_check
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.is_none_or(|last| now.saturating_duration_since(last) >= TRACKED_REFRESH_MIN) {
            *guard = Some(now);
            drop(guard);
            self.send(Msg::Tracked);
        }
    }

    pub fn db(&self) -> PathBuf {
        self.spec.directory.join("atlas.db")
    }

    pub fn dirty(&self) -> Result<MutexGuard<'_, DirtySet>> {
        self.dirty.lock().map_err(|_| poisoned("dirty set"))
    }

    /// Edit evidence; never held while another lock is taken or a store is used.
    pub fn witnesses(&self) -> Result<MutexGuard<'_, Witnesses>> {
        self.witnesses
            .lock()
            .map_err(|_| poisoned("edit witnesses"))
    }

    pub fn progress(&self) -> Result<MutexGuard<'_, Progress>> {
        self.progress.lock().map_err(|_| poisoned("index progress"))
    }

    /// Wake the writer. A closed channel means it already stopped.
    pub fn send(&self, msg: Msg) -> bool {
        self.sender.send(msg).is_ok()
    }

    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    pub fn summary(&self) -> Result<IndexSummary> {
        self.snapshot().map(|(summary, _)| summary)
    }

    /// The summary and the dirty paths it was computed from, taken under one
    /// lock, so an answer never says `Current` while its overlay drops rows.
    /// Purely in-memory: never runs SQLite or collapses reader errors to zero.
    pub fn snapshot(&self) -> Result<(IndexSummary, Dirty)> {
        self.published()
    }

    fn published(&self) -> Result<(IndexSummary, Dirty)> {
        // Lock order everywhere: progress, then dirty.
        let progress = self.progress()?;
        let dirty = self.dirty()?;
        let state = progress.state(&dirty);
        let mut coverage = progress.coverage(&dirty);
        if matches!(state, IndexState::ColdIndexing { .. }) {
            coverage.indexed_files = self.cold_indexed.load(Ordering::Acquire);
        }
        let summary = IndexSummary {
            project: self.spec.project.clone(),
            root: self.spec.root.clone(),
            epoch: progress.epoch.clone(),
            generation: progress.generation.map(se_types::code::Generation),
            state,
            coverage,
            memory: None,
            worktree: self.spec.worktree.clone(),
        };
        let paths = Dirty {
            paths: dirty.snapshot(),
            overflowed: dirty.overflowed(),
        };
        Ok((summary, paths))
    }

    /// A read-only connection to the current epoch, from the pool when one
    /// is idle.
    pub fn reader(&self) -> Result<Reader> {
        let epoch = self.progress()?.epoch.clone();
        let words = {
            let mut pool = self.readers.lock().map_err(|_| poisoned("reader pool"))?;
            if pool.epoch != epoch {
                *pool = ReaderPool {
                    epoch,
                    ..ReaderPool::default()
                };
            }
            if let Some(reader) = pool.idle.pop() {
                pool.last_used = Some(Instant::now());
                return Ok(reader);
            }
            pool.words.clone()
        };
        Reader::sharing(&self.db(), words).map_err(|error| index_error(&error))
    }

    /// Run `read` on a pooled reader. A reader whose query failed is dropped,
    /// never returned to the pool, so a broken connection is not reused.
    pub fn with_reader<T>(&self, read: impl FnOnce(&mut Reader) -> Result<T>) -> Result<T> {
        let mut reader = self.reader()?;
        let result = read(&mut reader);
        if result.is_ok() {
            self.give_back(reader);
        } else {
            self.note_words_warm();
        }
        result
    }

    /// Return a healthy reader to the pool and wake the writer once when idle
    /// eviction transitions from unarmed to armed.
    fn give_back(&self, reader: Reader) {
        let Ok(epoch) = self.progress().map(|p| p.epoch.clone()) else {
            return;
        };
        let wake = {
            let Ok(mut pool) = self.readers.lock() else {
                return;
            };
            if pool.epoch != epoch {
                return;
            }
            if pool.idle.len() < IDLE_READERS {
                pool.idle.push(reader);
            }
            pool.last_used.replace(Instant::now()).is_none()
        };
        if wake {
            self.send(Msg::ReaderUsed);
        }
    }

    /// Arm idle eviction if a failing read still populated the shared `Words` cache.
    fn note_words_warm(&self) {
        let wake = {
            let Ok(mut pool) = self.readers.lock() else {
                return;
            };
            if pool.words.is_empty() {
                false
            } else {
                pool.last_used.replace(Instant::now()).is_none()
            }
        };
        if wake {
            self.send(Msg::ReaderUsed);
        }
    }

    /// Time until idle pooled readers and the shared `Words` cache should be
    /// evicted, or `None` when idle eviction is unarmed (zero idle wakes).
    pub(crate) fn idle_evict_wait(&self, after: Duration) -> Option<Duration> {
        let pool = self.readers.lock().ok()?;
        let last = pool.last_used?;
        Some(after.saturating_sub(last.elapsed()))
    }

    /// Drop idle pooled readers and clear the shared `Words` cache once idle
    /// for `after`. Returns `true` when any cached state was released.
    pub(crate) fn evict_idle(&self, after: Duration) -> bool {
        let Ok(mut pool) = self.readers.lock() else {
            return false;
        };
        let Some(last) = pool.last_used else {
            return false;
        };
        if last.elapsed() < after {
            return false;
        }
        let dropped = !pool.idle.is_empty() || !pool.words.is_empty();
        pool.idle.clear();
        pool.words.evict();
        pool.last_used = None;
        dropped
    }

    /// Answer `question` with `read`. After a panic in it every lock, reader
    /// and cache of this root works on.
    pub fn contained<T>(&self, question: &str, read: impl FnOnce() -> Result<T>) -> Result<T> {
        let sound = !self.poisoned();
        se_atlas::contained::contained(question, read, |_| {
            if sound {
                self.recover();
            }
        })
    }

    /// Whether a lock a read takes is poisoned: by a panic of whoever writes
    /// under it, as reads are contained and put right.
    fn poisoned(&self) -> bool {
        self.progress.is_poisoned()
            || self.dirty.is_poisoned()
            || self.witnesses.is_poisoned()
            || self.readers.is_poisoned()
    }

    /// Put right what a read that panicked left behind. It changes nothing
    /// under the first two locks; evidence of edits it may have half noted is
    /// dropped, and so are the readers.
    fn recover(&self) {
        self.progress.clear_poison();
        self.dirty.clear_poison();
        if let Err(held) = self.witnesses.lock() {
            *held.into_inner() = Witnesses::default();
            self.witnesses.clear_poison();
        }
        if let Err(held) = self.readers.lock() {
            *held.into_inner() = ReaderPool::default();
            self.readers.clear_poison();
        }
    }

    pub fn source(&self) -> Option<Arc<IndexSourceRoot>> {
        self.source_slot().clone()
    }

    pub fn set_source(&self, source: Arc<IndexSourceRoot>) {
        *self.source_slot() = Some(source);
    }

    /// Every hold is one whole read or write, so poison cannot tear the slot.
    fn source_slot(&self) -> MutexGuard<'_, Option<Arc<IndexSourceRoot>>> {
        self.source.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A started root. Dropping it does not stop the writer; call [`Root::stop`].
pub struct Root {
    pub(crate) shared: Arc<Shared>,
    writer: Mutex<Option<JoinHandle<()>>>,
}

impl Root {
    /// Start the writer thread. No disk work happens on the caller's thread.
    pub fn start(spec: RootSpec) -> Result<Arc<Self>> {
        Self::start_notifying(spec, || {})
    }

    /// Notify the caller when initial preparation settles or a reconcile recovers.
    pub fn start_notifying(
        spec: RootSpec,
        changed: impl Fn() + Send + 'static,
    ) -> Result<Arc<Self>> {
        let (shared, receiver) = Shared::new(spec);
        let writer = std::thread::Builder::new()
            .name("atlas-writer".into())
            .spawn({
                let shared = shared.clone();
                move || {
                    crate::service::engine::run(&shared, &receiver, || {
                        shared.prepared.store(true, Ordering::Release);
                        changed();
                    })
                }
            })
            .map_err(|error| index_error(&se_atlas::index::IndexError::Io(error)))?;
        Ok(Arc::new(Self {
            shared,
            writer: Mutex::new(Some(writer)),
        }))
    }

    pub fn spec(&self) -> &RootSpec {
        &self.shared.spec
    }

    pub fn summary(&self) -> Result<IndexSummary> {
        self.contained("the state of the index", || self.shared.summary())
    }

    /// Answer `question` with `read`; a panic in it is this answer's error
    /// alone.
    pub(crate) fn contained<T>(
        &self,
        question: &str,
        read: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.shared.contained(question, read)
    }

    /// Whether the initial build or reconcile still owns the writer.
    pub fn is_preparing(&self) -> bool {
        !self.shared.prepared.load(Ordering::Acquire)
    }

    /// Fold one committed record feed batch into the store, through the writer.
    pub fn apply_feed(&self, feed: RecordFeed, timeout: Duration) -> Result<FeedReceipt> {
        let (reply, answer) = mpsc::sync_channel(1);
        if !self.shared.send(Msg::Feed(Box::new(feed), reply)) {
            return Err(stopped());
        }
        answer.recv_timeout(timeout).map_err(|_| {
            se_types::SeError::new(se_types::Detail::DeadlineExceeded(
                se_types::details::DeadlineExceeded {
                    op: "Atlas record feed".into(),
                    deadline_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                },
            ))
        })?
    }

    /// Stop the watcher and writer, waiting up to `timeout` for the writer.
    pub fn stop(&self, timeout: Duration) -> Result<()> {
        self.signal_stop();
        self.join(Instant::now() + timeout)
    }

    /// Ask the writer to stop without waiting; every long loop it runs checks
    /// this between files. Signal every root first, then [`Root::join`] each.
    pub fn signal_stop(&self) {
        self.shared.stopping.store(true, Ordering::Release);
        self.shared.send(Msg::Stop);
    }

    /// Close a stopped root's idle store connections and its project folder, so
    /// both folders can be deleted while something still holds this root.
    #[cfg(all(
        feature = "listener",
        any(target_os = "linux", target_os = "macos", windows)
    ))]
    pub(crate) fn close_handles(&self) -> Result<()> {
        self.shared.source_slot().take();
        let mut pool = self.shared.readers.lock();
        pool.as_mut()
            .map(|pool| (pool.idle, pool.words) = Default::default())
            .map_err(|_| poisoned("reader pool"))
    }

    /// Wait until `until` for a signalled writer. A writer still running at
    /// the bound keeps its handle, so a later call can join it.
    pub fn join(&self, until: Instant) -> Result<()> {
        let mut slot = self.writer.lock().map_err(|_| poisoned("writer handle"))?;
        let Some(handle) = slot.as_ref() else {
            return Ok(());
        };
        while !handle.is_finished() {
            if Instant::now() >= until {
                return Err(se_types::SeError::invalid(
                    "Atlas writer shutdown",
                    "the writer to finish its batch within the shutdown bound",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let Some(handle) = slot.take() else {
            return Ok(());
        };
        handle
            .join()
            .map_err(|_| se_types::SeError::invalid("Atlas writer", "a writer that did not panic"))
    }
}

pub(crate) fn stopped() -> se_types::SeError {
    crate::service::error::unavailable("the Atlas writer for this worktree has stopped")
}

#[cfg(test)]
mod tests {
    use super::{Msg, RootSpec, Shared};
    use se_types::{ProjectId, code::RootId};
    use std::time::Duration;

    #[test]
    fn a_read_that_panics_holding_the_locks_leaves_them_working()
    -> Result<(), Box<dyn std::error::Error>> {
        let name = format!("se-atlas-failures-{}", std::process::id());
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&directory)?;
        let (shared, _mailbox) = Shared::new(RootSpec {
            worktree: None,
            project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            root: RootId::from_parts(1_700_000_000_000, [2; 10])?,
            source: directory.clone(),
            directory: directory.clone(),
        });
        for asked in ["first", "second"] {
            let failed: se_types::Result<()> = shared.contained(asked, || {
                let _progress = shared.progress()?;
                let _dirty = shared.dirty()?;
                let _witnesses = shared.witnesses()?;
                panic!("holding the locks")
            });
            let error = failed.err().ok_or("the panic was lost")?.to_string();
            assert!(error.contains(&format!("answer to {asked}")), "{error}");
            shared.contained("state", || shared.summary())?;
            drop(shared.witnesses()?);
        }
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    fn idle_eviction_drops_pooled_readers_and_words_cache() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = std::env::temp_dir().join(format!("se-atlas-evict-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("idx"))?;
        std::fs::create_dir_all(dir.join("src"))?;
        let (shared, rx) = Shared::new(RootSpec {
            worktree: None,
            project: ProjectId::from_parts(1_700_000_000_000, [7; 10])?,
            root: RootId::from_parts(1_700_000_000_000, [8; 10])?,
            source: dir.join("src"),
            directory: dir.join("idx"),
        });
        drop(se_atlas::index::store::Store::open(
            &shared.db(),
            &Default::default(),
        )?);
        let minute = Duration::from_secs(60);
        assert!(shared.idle_evict_wait(minute).is_none());
        shared.with_reader(|reader| {
            reader
                .shrink_memory()
                .map_err(|error| crate::service::error::index_error(&error))
        })?;
        assert!(matches!(rx.try_recv(), Ok(Msg::ReaderUsed)));
        assert!(shared.idle_evict_wait(minute).is_some() && !shared.evict_idle(minute));
        assert!(shared.evict_idle(Duration::ZERO));
        assert!(shared.idle_evict_wait(minute).is_none());
        while rx.try_recv().is_ok() {}

        // After an eviction, a single checkout+return must wake the writer and
        // re-arm the idle timer once the reader is back in the pool.
        shared.with_reader(|reader| {
            reader
                .shrink_memory()
                .map_err(|error| crate::service::error::index_error(&error))
        })?;
        assert!(matches!(rx.try_recv(), Ok(Msg::ReaderUsed)));
        assert!(shared.idle_evict_wait(minute).is_some());
        // Steady-state queries while already armed must not spam ReaderUsed or starve ticks.
        shared.with_reader(|reader| {
            reader
                .shrink_memory()
                .map_err(|error| crate::service::error::index_error(&error))
        })?;
        assert!(rx.try_recv().is_err());
        assert!(shared.evict_idle(Duration::ZERO));
        assert!(shared.idle_evict_wait(minute).is_none());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
