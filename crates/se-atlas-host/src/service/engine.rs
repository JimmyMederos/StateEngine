//! The single writer of one root. It opens the store, arms the watcher,
//! builds or reconciles, then commits watcher batches: changes are coalesced
//! for [`DEBOUNCE`] after the last event (at most [`MAX_DEBOUNCE`] after the
//! first) and written path by path, with lazy delta compaction when due.
//! Every long loop checks for a stop between files, so shutdown is prompt.
mod batch;
mod git;
mod pace;
mod tracked;

use crate::service::{
    ignores::Ignores,
    records,
    root::{FeedReceipt, Msg, Shared},
    settle::{Listing, NAMED, Phase, Watch},
    watch::Watcher,
};
use batch::ReconcileFailure;
use se_atlas::index::{
    IndexError,
    custody::IndexSourceRoot,
    extract::{flags, imports::Resolver},
    store::{BuildOptions, CompactPolicy, PathOutcome, Store, StoreIdentity},
    walk::{self, WalkOptions},
};
use se_types::code::CacheEpoch;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        mpsc::{Receiver, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

/// Quiet time that ends a burst.
pub const DEBOUNCE: Duration = Duration::from_millis(75);
/// The longest a burst is held before it is written anyway.
pub const MAX_DEBOUNCE: Duration = Duration::from_millis(500);
/// How often an idle writer checks compaction and a failed watch.
const IDLE_TICK: Duration = Duration::from_secs(2);
/// How often a writer without a working watch re-arms and reconciles.
const UNWATCHED_RECONCILE: Duration = Duration::from_secs(30);
/// How often files that could not be read are tried again.
const RETRY_FAILED: Duration = Duration::from_secs(10);
/// The longest a failed relink waits before its next attempt.
const RELINK_RETRY_MAX: Duration = Duration::from_secs(600);

type Outcome<T> = std::result::Result<T, String>;

pub(crate) fn run(shared: &Arc<Shared>, receiver: &Receiver<Msg>, on_available: impl Fn()) {
    let prepared = Engine::open(shared).and_then(|mut engine| {
        engine.prepare()?;
        Ok(engine)
    });
    let mut engine = match prepared {
        Ok(engine) => engine,
        Err(reason) => {
            // Readers keep seeing the failure reason until the stop.
            set_phase(shared, Phase::Failed(reason));
            on_available();
            refuse_feeds(receiver);
            return;
        }
    };
    on_available();
    engine.serve(receiver, &on_available);
    if let Some(watcher) = engine.watcher.take() {
        watcher.stop();
    }
    set_phase(shared, Phase::Stopped);
}

fn set_phase(shared: &Shared, phase: Phase) {
    if let Ok(mut progress) = shared.progress() {
        progress.phase = phase;
    }
}

/// End a build or reconcile: the root is ready unless it failed meanwhile.
fn settle_phase(shared: &Shared) {
    if let Ok(mut progress) = shared.progress()
        && !matches!(progress.phase, Phase::Failed(_) | Phase::Stopped)
    {
        progress.phase = Phase::Ready;
    }
}

/// A writer that failed to open still answers feed requests, with a refusal.
fn refuse_feeds(receiver: &Receiver<Msg>) {
    while let Ok(msg) = receiver.recv() {
        match msg {
            Msg::Stop => return,
            Msg::Feed(_, reply) => {
                let _ = reply.send(Err(crate::service::root::stopped()));
            }
            Msg::Wake | Msg::Head | Msg::Tracked => {}
        }
    }
}

struct Engine<'a> {
    shared: &'a Arc<Shared>,
    store: Store,
    source: Arc<IndexSourceRoot>,
    resolver: Resolver,
    ignores: Ignores,
    /// Files whose last write or eviction failed, retried every [`RETRY_FAILED`].
    failed: BTreeMap<String, FailedOp>,
    /// Files a build could not read, before a reconcile names them.
    unnamed_failed: u64,
    watcher: Option<Watcher>,
    pace: pace::Pace,
    head: Option<Vec<u8>>,
    /// When a head change began waiting for Git's index lock.
    head_waiting: Option<Instant>,
    history: git::History,
    last_write: Instant,
    last_reconcile: Instant,
    last_retry: Instant,
    watch_backoff: Option<(Instant, u32)>,
    reconcile_failure: Option<ReconcileFailure>,
    /// When a failed relink is next tried, and how many attempts failed.
    relink_retry: Option<(Instant, u32)>,
    jobs: u64,
    rebuild: bool,
    /// File counts written since readers last saw them, published with
    /// `indexed` so a batch never shows `indexed > discovered` midway.
    counted: Counted,
}

/// Whether a failed path must be re-indexed or evicted on retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FailedOp {
    Index,
    Forget,
}

/// A listing and per-path discovery changes awaiting [`Engine::refresh`].
#[derive(Default)]
struct Counted {
    /// The latest listing of the whole tree.
    listing: Option<Listing>,
    /// Files single-path writes found (+) or lost (-) since that listing.
    delta: i64,
}

impl<'a> Engine<'a> {
    fn open(shared: &'a Arc<Shared>) -> Outcome<Self> {
        let spec = &shared.spec;
        std::fs::create_dir_all(&spec.directory)
            .map_err(|e| format!("cannot create the index folder: {e}"))?;
        let source = Arc::new(
            IndexSourceRoot::open(&spec.source)
                .map_err(|e| format!("cannot open the project folder: {e}"))?
                .with_ignore_list(se_repository::user_ignore_list),
        );
        let display = spec.source.display().to_string();
        let identity = StoreIdentity {
            project: spec.project.as_str().to_owned(),
            root: display.clone(),
            physical_root: display,
        };
        let (store, rebuild) = Store::open(&shared.db(), &identity)
            .map_err(|e| format!("cannot open atlas.db: {e}"))?;
        shared.set_source(source.clone());
        let mut engine = Self {
            shared,
            store,
            source,
            resolver: Resolver::new(std::iter::empty::<&str>()),
            ignores: Ignores::default(),
            failed: BTreeMap::new(),
            unnamed_failed: 0,
            watcher: None,
            pace: pace::Pace::default(),
            head: None,
            head_waiting: None,
            history: git::History::Settled,
            last_write: Instant::now(),
            last_reconcile: Instant::now(),
            last_retry: Instant::now(),
            watch_backoff: None,
            reconcile_failure: None,
            relink_retry: None,
            jobs: 0,
            rebuild: rebuild.is_some(),
            counted: Counted::default(),
        };
        engine.publish_epoch().map_err(|e| e.to_string())?;
        Ok(engine)
    }

    /// The store epoch as the wire names it, stable for the store's life.
    fn publish_epoch(&mut self) -> se_atlas::index::Result<()> {
        let created: i64 = self.store.connection().query_row(
            "SELECT epoch FROM meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let mut seed = blake3::Hasher::new();
        seed.update(self.shared.spec.root.as_str().as_bytes());
        seed.update(&created.to_le_bytes());
        let mut entropy = [0u8; 10];
        entropy.copy_from_slice(&seed.finalize().as_bytes()[..10]);
        let millis = u64::try_from(created).unwrap_or(0).min(0xffff_ffff_ffff);
        let epoch = CacheEpoch::from_parts(millis, entropy)
            .map_err(|_| IndexError::Corrupt("store epoch"))?;
        if let Ok(mut progress) = self.shared.progress() {
            progress.epoch = Some(epoch);
        }
        Ok(())
    }

    fn prepare(&mut self) -> Outcome<()> {
        let done: i64 = self
            .store
            .connection()
            .query_row(
                "SELECT discovery_complete FROM meta WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        self.rebuild |= done == 0;
        let revision = self.shared.dirty().map_err(|e| e.to_string())?.revision();
        // Recursive watches need no prior discovery of individual directories.
        if !cfg!(target_os = "linux") {
            self.arm(&[]);
        }
        self.reconcile_batch(revision, false);
        self.record_head();
        self.refresh();
        settle_phase(self.shared);
        Ok(())
    }

    fn arm(&mut self, directories: &[String]) {
        self.arm_with(|shared| Watcher::arm(shared, directories));
    }

    fn arm_with(&mut self, start: impl FnOnce(&Arc<Shared>) -> Outcome<Watcher>) {
        if let Some(watcher) = self.watcher.take() {
            watcher.stop();
        }
        match start(self.shared) {
            Ok(watcher) => {
                self.watcher = Some(watcher);
                if let Ok(progress) = self.shared.progress()
                    && matches!(progress.watch, Watch::Armed { .. })
                {
                    self.watch_backoff = None;
                }
            }
            Err(reason) => {
                self.seed_watch_backoff();
                if let Ok(mut progress) = self.shared.progress() {
                    progress.watch = Watch::Failed(reason);
                }
            }
        }
    }

    fn seed_watch_backoff(&mut self) {
        let n = self.watch_backoff.map_or(0, |(_, n)| n).saturating_add(1);
        let delay = (60u64 << n.saturating_sub(1).min(4)).min(600);
        self.watch_backoff = Some((Instant::now() + Duration::from_secs(delay), n));
    }

    fn discover(&mut self) -> se_atlas::index::Result<walk::Discovery> {
        let due = self.watch_due();
        let mut failure = match walk::discover_for_watch(&self.source, &WalkOptions::default()) {
            Ok(discovery) => {
                self.source.judge_by(&discovery.repositories);
                return Ok(discovery);
            }
            Err(failure) => failure,
        };
        let expanded = cfg!(target_os = "linux")
            && self
                .watcher
                .as_ref()
                .is_some_and(|watch| watch.missing(&mut failure.directories, true));
        if expanded || self.needs_watch() && due {
            self.arm(&failure.directories);
            if self.watcher.is_some() {
                return walk::discover(&self.source, &WalkOptions::default());
            }
        }
        Err(failure.error)
    }

    fn discover_watched(
        &mut self,
        rules_changed: bool,
    ) -> se_atlas::index::Result<walk::Discovery> {
        let mut d = self.discover()?;
        for attempt in 0..4 {
            let expand = cfg!(target_os = "linux")
                && (attempt == 0 && rules_changed
                    || self
                        .watcher
                        .as_ref()
                        .is_some_and(|watch| watch.missing(&mut d.directories, false)));
            if !expand && (!self.needs_watch() || !self.watch_due()) {
                return Ok(d);
            }
            // Drop watches for newly ignored directories and catch edits during the swap.
            self.arm(&d.directories);
            if self.watcher.is_none() {
                return Ok(d);
            }
            d = self.discover()?;
        }
        self.lose();
        Ok(d)
    }

    /// Retire a watcher whose thread failed after arming; the backoff holds the re-arm off.
    fn watch_due(&mut self) -> bool {
        if self.watcher.is_some() && self.needs_watch() {
            if let Some(watcher) = self.watcher.take() {
                watcher.stop();
            }
            if self.watch_backoff.is_none() {
                self.seed_watch_backoff();
            }
        }
        self.watch_backoff
            .is_none_or(|(at, _)| Instant::now() >= at)
    }

    fn needs_watch(&self) -> bool {
        self.shared
            .progress()
            .is_ok_and(|p| !matches!(p.watch, Watch::Armed { .. }))
    }

    /// Rebuild the store. Files the build could not read are counted, and a
    /// reconcile soon after names each one; the build never recurses into it.
    fn cold(&mut self, discovery: Option<walk::Discovery>) -> se_atlas::index::Result<()> {
        if self.shared.stopping() {
            return Ok(());
        }
        self.jobs += 1;
        let job = self.jobs;
        let cold = |discovered| Phase::Cold { job, discovered };
        set_phase(self.shared, cold(0));
        let d = discovery.map_or_else(|| self.discover_watched(false), Ok)?;
        let listing = Listing::of(&d);
        set_phase(self.shared, cold(listing.files));
        let turn = pace::worktree_turn(self.shared);
        if self.shared.stopping() {
            return Ok(());
        }
        let report =
            self.store
                .cold_build_with_discovery(&self.source, &BuildOptions::default(), d)?;
        drop(turn);
        self.resolver = self.indexed_resolver()?;
        self.failed.clear();
        self.unnamed_failed = report.read_failed as u64;
        if report.read_failed > 0 {
            // Due at once: the next idle tick reconciles and names them.
            self.last_retry = Instant::now()
                .checked_sub(RETRY_FAILED)
                .unwrap_or(self.last_retry);
        }
        self.record_discovery(listing);
        self.last_write = Instant::now();
        self.refresh();
        settle_phase(self.shared);
        Ok(())
    }

    fn indexed_resolver(&self) -> se_atlas::index::Result<Resolver> {
        let mut select = self
            .store
            .connection()
            .prepare("SELECT path FROM files WHERE coalesce(flags, 0) & ?1 = 0")?;
        let paths: Vec<String> = select
            .query_map([flags::LINK], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Resolver::from_root(
            &self.source,
            paths.iter().map(String::as_str),
        ))
    }

    /// Index one path, retrying once a file that changed while it was read.
    /// Returns the generation that recorded a change to its content.
    fn index(&mut self, path: &str) -> Option<i64> {
        self.last_write = Instant::now();
        let outcome = (0..2).find_map(|_| self.write(path).ok());
        let took = self.last_write.elapsed();
        if took >= pace::SLOW
            && matches!(crate::service::reconcile::stat(&self.source, path), Ok(Some((size, _))) if size > pace::LARGE)
        {
            self.pace.rest(path, took);
        }
        if let Some(outcome) = outcome {
            self.failed.remove(path);
            return match outcome {
                PathOutcome::Indexed(report) => {
                    self.discovered_by(i64::from(report.created));
                    report.generation
                }
                PathOutcome::Denied { removed }
                | PathOutcome::Refused { removed }
                | PathOutcome::Absent { removed } => {
                    self.discovered_by(-i64::from(removed));
                    None
                }
            };
        }
        if self.source.check().is_err() {
            let msg = "the project folder was moved, replaced or removed".into();
            set_phase(self.shared, Phase::Failed(msg));
        }
        self.failed.insert(path.to_owned(), FailedOp::Index);
        None
    }

    /// Read one path into the store; a link is listed by its own name.
    fn write(&mut self, path: &str) -> se_atlas::index::Result<PathOutcome> {
        if self.source.is_link(path)? {
            self.store
                .index_link(&mut self.resolver, path)
                .map(PathOutcome::Indexed)
        } else {
            self.store
                .index_path(&self.source, &mut self.resolver, path)
        }
    }

    /// Drop one path's rows; it is no longer discovered.
    fn forget(&mut self, path: &str) {
        self.last_write = Instant::now();
        self.resolver.remove(path);
        match self.store.remove_file(path) {
            Err(_) => {
                self.failed.insert(path.to_owned(), FailedOp::Forget);
            }
            Ok(removed) => {
                self.failed.remove(path);
                if removed {
                    self.discovered_by(-1);
                }
            }
        }
    }

    fn serve(&mut self, receiver: &Receiver<Msg>, on_available: &impl Fn()) {
        loop {
            let recovering = self.reconcile_failure.is_some();
            let pending = self.shared.dirty().is_ok_and(|dirty| self.pace.due(&dirty));
            let message = match self.wait_duration(pending) {
                Some(wait) => receiver.recv_timeout(wait),
                None => receiver.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match message {
                Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                Ok(Msg::Wake) if self.debounce(receiver) => return,
                Ok(Msg::Wake) => self.flush(),
                Ok(Msg::Head) => self.record_head(),
                Ok(Msg::Tracked) => self.notice_tracked(),
                Ok(Msg::Feed(feed, reply)) => {
                    let _ = reply.send(self.feed(&feed));
                }
                Err(RecvTimeoutError::Timeout) => self.idle(pending),
            }
            if self.shared.stopping() {
                return;
            }
            if recovering && self.reconcile_failure.is_none() {
                on_available();
            }
        }
    }

    /// Absorb a burst. True when a stop arrived.
    fn debounce(&mut self, receiver: &Receiver<Msg>) -> bool {
        let started = Instant::now();
        loop {
            let left = MAX_DEBOUNCE.saturating_sub(started.elapsed());
            if left.is_zero() {
                return false;
            }
            match receiver.recv_timeout(DEBOUNCE.min(left)) {
                Ok(Msg::Wake) => {}
                Ok(Msg::Head) => self.record_head(),
                Ok(Msg::Tracked) => self.notice_tracked(),
                Ok(Msg::Feed(feed, reply)) => {
                    let _ = reply.send(self.feed(&feed));
                }
                Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => return true,
                Err(RecvTimeoutError::Timeout) => return false,
            }
        }
    }

    fn idle(&mut self, pending: bool) {
        if self.head_waiting.is_some() {
            self.record_head();
        }
        let unwatched_due =
            self.needs_watch() && self.last_reconcile.elapsed() >= UNWATCHED_RECONCILE;
        if self.reconcile_failure.is_some() && !unwatched_due {
            self.flush();
            return;
        }
        let retry = (!self.failed.is_empty() || self.unnamed_failed > 0)
            && self.last_retry.elapsed() >= RETRY_FAILED;
        if unwatched_due {
            self.lose();
            self.flush();
        } else if retry {
            self.retry();
        } else if self.relink_due() {
            self.refresh();
        } else if pending {
            self.flush();
        } else if self.history.is_due() {
            self.read_history();
        } else {
            // Ignore files that lie outside the folder have no watch.
            self.notice_tracked();
            self.compact();
        }
    }

    fn compact(&mut self) {
        if self.shared.stopping() {
            return;
        }
        let policy = CompactPolicy::default();
        if self
            .store
            .compaction_due(&policy, self.last_write.elapsed())
            .unwrap_or(false)
        {
            let _ = self.store.compact_deltas(&policy, false);
        }
    }

    /// Hold a listing for the next [`Self::refresh`]; it replaces any
    /// per-path count changes made before it.
    fn record_discovery(&mut self, found: Listing) {
        self.counted = Counted {
            listing: Some(found),
            delta: 0,
        };
    }

    /// A file a single-path write found or lost since the last listing.
    fn discovered_by(&mut self, delta: i64) {
        self.counted.delta += delta;
    }

    /// Settle the links a batch left across files, then publish file counts
    /// and the generation. A failed relink stays noted in the store and is
    /// tried again on a backoff ([`Self::relink_due`]), never by a reconcile:
    /// the walk would not clear it, so the writer would spin.
    fn refresh(&mut self) {
        let unlinked = match self.store.relink(&self.resolver) {
            Ok(()) => {
                self.relink_retry = None;
                None
            }
            Err(error) => {
                self.seed_relink_retry();
                Some(error.to_string())
            }
        };
        let snapshot = batch::read_store_counts(self.store.connection());
        let counted = std::mem::take(&mut self.counted);
        let mut count_error = None;
        if let Ok(mut progress) = self.shared.progress() {
            // Discovery and the index count change under one lock, so a
            // reader sees both before or both after this batch.
            if let Some(found) = counted.listing {
                progress.listed(found);
            }
            progress.counts.discovered = progress
                .counts
                .discovered
                .saturating_add_signed(counted.delta);
            progress.batch_running = false;
            progress.counts.failed = self.failed.len() as u64 + self.unnamed_failed;
            progress.named.failed = self.failed.keys().take(NAMED).cloned().collect();
            match snapshot {
                Ok(counts) => {
                    counts.apply(&mut progress);
                    progress.unlinked = unlinked;
                }
                Err(error) => {
                    progress.unlinked = unlinked.or_else(|| Some(error.to_string()));
                    count_error = Some(error);
                }
            }
        }
        if let Some(error) = count_error {
            let revision = self.shared.dirty().map_or(0, |dirty| dirty.revision());
            self.pause_reconcile(revision, error);
        }
    }

    /// Double the wait after each failed relink, from [`RETRY_FAILED`] up
    /// to [`RELINK_RETRY_MAX`].
    fn seed_relink_retry(&mut self) {
        let n = self.relink_retry.map_or(0, |(_, n)| n).saturating_add(1);
        let delay = RETRY_FAILED
            .saturating_mul(1 << n.saturating_sub(1).min(6))
            .min(RELINK_RETRY_MAX);
        self.relink_retry = Some((Instant::now() + delay, n));
    }

    fn relink_due(&self) -> bool {
        self.relink_retry
            .is_some_and(|(at, _)| Instant::now() >= at)
    }

    fn feed(&mut self, feed: &se_types::code::RecordFeed) -> se_types::Result<FeedReceipt> {
        if let Phase::Failed(reason) = &self.shared.progress()?.phase {
            return Err(crate::service::error::unavailable(reason));
        }
        records::apply(self.store.connection(), self.shared, feed)
    }
}

/// The store's record cursor and degraded flag, read through a query connection.
pub(crate) fn feed_state(shared: &Shared) -> se_types::Result<(Option<se_types::EventId>, bool)> {
    shared.with_reader(|reader| records::state(reader.connection()))
}

#[cfg(test)]
mod tests {
    use super::{batch::RECONCILE_RETRIES, *};
    use crate::service::dirty::{Change, DirtyPath};
    use crate::service::root::{RootSpec, Shared};
    use se_types::{ProjectId, code::RootId};
    use std::path::PathBuf;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fresh_root(label: &str) -> Result<(Arc<Shared>, Scratch), Box<dyn std::error::Error>> {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "se-atlas-service-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path)?;
        #[cfg(unix)]
        let path = std::fs::canonicalize(&path)?;
        let scratch = Scratch(path);
        std::fs::create_dir(scratch.0.join("source"))?;
        let (shared, _mailbox) = Shared::new(RootSpec {
            worktree: None,
            project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            root: RootId::from_parts(1_700_000_000_000, [2; 10])?,
            source: scratch.0.join("source"),
            directory: scratch.0.join("index"),
        });
        Ok((shared, scratch))
    }

    fn file_count(store: &Store, path: &str) -> rusqlite::Result<i64> {
        store.connection().query_row(
            "SELECT count(*) FROM files WHERE path = ?1",
            [path],
            |row| row.get(0),
        )
    }

    #[test]
    fn reconcile_retries_back_off_then_wait_for_new_dirty_work() -> TestResult {
        let (shared, _scratch) = fresh_root("reconcile-retry")?;
        let mut engine = Engine::open(&shared)?;
        engine.rebuild = false;
        engine
            .store
            .connection()
            .execute("ALTER TABLE files RENAME TO files_parked", [])?;
        shared.dirty()?.lose();
        engine.flush();
        assert!(matches!(shared.progress()?.phase, Phase::Failed(_)));
        for (index, delay) in RECONCILE_RETRIES.into_iter().enumerate() {
            let failure = engine.reconcile_failure.as_ref().ok_or("retry missing")?;
            let (at, attempt) = failure.next.ok_or("retry missing")?;
            assert_eq!(attempt, index);
            assert!(at.saturating_duration_since(Instant::now()) <= delay);
            let walked = engine.last_reconcile;
            engine.idle(true);
            assert_eq!(engine.last_reconcile, walked);
            // Simulate the deadline without sleeping or depending on CPU load.
            let retry = engine.reconcile_failure.as_mut().ok_or("retry missing")?;
            retry.next = Some((Instant::now(), attempt));
            engine.idle(true);
        }
        assert_eq!(engine.wait_duration(true), None);
        let walked = engine.last_reconcile;
        engine.flush();
        assert_eq!(engine.last_reconcile, walked);
        assert!(shared.dirty()?.overflowed());
        if let Some(watcher) = engine.watcher.take() {
            watcher.stop();
        }
        engine
            .store
            .connection()
            .execute("ALTER TABLE files_parked RENAME TO files", [])?;
        shared.dirty()?.mark("recovered.rs", Change::Modified);
        engine.flush();
        assert_eq!(shared.progress()?.phase, Phase::Ready);
        assert!(engine.reconcile_failure.is_none());
        assert!(shared.dirty()?.is_empty());
        Ok(())
    }

    /// Protects: an agent that asks right after its edit, before the disk
    /// reported it (macOS), is not told that what it moved to a new file is
    /// gone, and never waits for a file that is kept out.
    #[test]
    fn an_edit_nobody_reported_is_indexed_before_the_answer() -> TestResult {
        let (shared, scratch) = fresh_root("unreported-edit")?;
        let at = |path: &str| scratch.0.join("source").join(path);
        std::fs::write(at("old.rs"), "fn moved() {}\n")?;
        std::fs::write(at("same.rs"), "fn same() {}\n")?;
        let mut engine = Engine::open(&shared)?;
        engine.rebuild = false;
        shared.dirty()?.lose();
        engine.flush();
        if let Some(watcher) = engine.watcher.take() {
            watcher.stop();
        }
        std::fs::remove_file(at("old.rs"))?;
        std::fs::write(at("new.rs"), "fn moved() {}\n")?;
        std::fs::write(at("same.rs"), "fn same() { moved() }\n")?;
        std::fs::write(at(".env"), "PRIVATE=1\n")?;
        std::fs::write(at(".atlasignore"), "out.rs\n")?;
        std::fs::write(at("out.rs"), "fn out() {}\n")?;
        let paths = [
            ".atlasignore",
            ".env",
            "new.rs",
            "old.rs",
            "out.rs",
            "same.rs",
        ];
        let far = Instant::now() + Duration::from_secs(60);
        let texts = std::thread::scope(|scope| {
            let asked = scope.spawn(|| shared.settled_texts(&paths, far));
            while !asked.is_finished() {
                engine.flush();
                std::thread::sleep(Duration::from_millis(5));
            }
            asked.join()
        });
        let texts = texts.map_err(|_| "the question panicked")??;
        assert!(Instant::now() < far);
        let known: Vec<&str> = (paths.iter().zip(&texts))
            .filter_map(|(path, text)| text.as_ref().map(|_| *path))
            .collect();
        assert_eq!(known, [".atlasignore", "new.rs", "same.rs"]);
        assert_eq!(file_count(&engine.store, "old.rs")?, 0);
        Ok(())
    }

    #[test]
    fn a_parked_reconcile_without_a_watch_recovers_on_the_unwatched_cadence() -> TestResult {
        let (shared, _scratch) = fresh_root("reconcile-unwatched")?;
        let mut engine = Engine::open(&shared)?;
        shared.progress()?.watch = Watch::Failed("the watch stopped".into());
        engine.watch_backoff = Some((Instant::now() + RELINK_RETRY_MAX, 1));
        for _ in 0..=RECONCILE_RETRIES.len() {
            engine.pause_reconcile(0, IndexError::Corrupt("unreadable ignore rules"));
        }
        let parked = engine.reconcile_failure.as_ref().ok_or("not failed")?;
        assert!(parked.next.is_none());
        // No watch can report new dirty work: wait a bounded time, never spin.
        let wait = engine.wait_duration(false).ok_or("parked forever")?;
        assert!(wait > Duration::ZERO && wait <= UNWATCHED_RECONCILE);
        engine.last_reconcile = Instant::now()
            .checked_sub(UNWATCHED_RECONCILE)
            .ok_or("cannot set the reconcile deadline")?;
        engine.idle(false);
        assert!(engine.reconcile_failure.is_none());
        assert_eq!(shared.progress()?.phase, Phase::Ready);
        Ok(())
    }

    #[test]
    fn a_watcher_failure_during_startup_preserves_retry_state() -> TestResult {
        let (shared, _scratch) = fresh_root("watch-startup")?;
        let mut engine = Engine::open(&shared)?;
        let retry = Some((Instant::now(), 2));
        engine.watch_backoff = retry;
        let mut published = None;
        let reason = "the native filesystem watch stopped after repeated overflows";

        engine.arm_with(|shared| {
            let watcher = Watcher::arm(shared, &[])?;
            // Deliver the worker's failure at a fixed point before arm completes.
            if let Ok(mut progress) = shared.progress() {
                published = Some(std::mem::replace(
                    &mut progress.watch,
                    Watch::Failed(reason.into()),
                ));
            }
            Ok(watcher)
        });

        let watch_after_start = shared.progress()?.watch.clone();
        let retry_after_start = engine.watch_backoff;
        engine.last_reconcile = Instant::now()
            .checked_sub(UNWATCHED_RECONCILE)
            .ok_or("cannot set the retry deadline")?;
        engine.idle(false);
        let rearmed = engine
            .watcher
            .take()
            .ok_or("failed watch was not rearmed")?;
        rearmed.stop();
        assert_eq!(published, Some(Watch::Armed { directories: 1 }));
        assert_eq!(watch_after_start, Watch::Failed(reason.into()));
        assert_eq!(retry_after_start, retry);
        assert_eq!(shared.progress()?.watch, Watch::Armed { directories: 1 });
        assert_eq!(engine.watch_backoff, None);
        Ok(())
    }

    #[test]
    fn a_post_arm_watch_failure_defers_rearming() -> TestResult {
        let (shared, _scratch) = fresh_root("watch-defer")?;
        let mut engine = Engine::open(&shared)?;
        engine.arm(&[]);
        assert!(engine.watcher.is_some());
        shared.progress()?.watch = Watch::Failed("the watch stopped".into());
        shared.dirty()?.lose();
        engine.flush();
        assert!(matches!(shared.progress()?.watch, Watch::Failed(_)));
        assert!(engine.watch_backoff.is_some());
        assert!(engine.watcher.is_none());
        Ok(())
    }

    /// A removal reported for a file the ignore rules exclude is a forget,
    /// even while the file is still on disk: it is never re-indexed.
    #[test]
    fn a_removed_ignored_file_is_forgotten_not_indexed() -> TestResult {
        let (shared, scratch) = fresh_root("ignored-remove")?;
        let source = scratch.0.join("source");
        std::fs::write(source.join("scratch.txt"), b"still on disk\n")?;
        let mut engine = Engine::open(&shared)?;

        // The state before the rule: indexed, then excluded while still on disk.
        let outcome =
            engine
                .store
                .index_path(&engine.source, &mut engine.resolver, "scratch.txt")?;
        assert!(matches!(outcome, PathOutcome::Indexed(_)));
        assert_eq!(file_count(&engine.store, "scratch.txt")?, 1);

        std::fs::write(source.join(".gitignore"), "scratch.txt\n")?;
        assert!(engine.ignores.ignored(&engine.source, "scratch.txt"));

        engine.commit(&DirtyPath {
            path: "scratch.txt".to_owned(),
            change: Change::Removed,
            serial: 1,
            since: Instant::now(),
        });

        let count = file_count(&engine.store, "scratch.txt")?;
        assert_eq!(count, 0, "forgotten, not re-indexed");
        assert!(engine.failed.is_empty());
        Ok(())
    }
}
