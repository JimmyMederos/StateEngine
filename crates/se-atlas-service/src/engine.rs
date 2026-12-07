//! The single writer of one root. It opens the store, arms the watcher,
//! builds or reconciles, then commits watcher batches: changes are coalesced
//! for [`DEBOUNCE`] after the last event (at most [`MAX_DEBOUNCE`] after the
//! first) and written path by path, with lazy delta compaction when due.
//! Every long loop checks for a stop between files, so shutdown is prompt.
use crate::{
    dirty::{Change, DirtyPath},
    filter, githead,
    ignores::{self, Ignores},
    reconcile, records,
    root::{FeedReceipt, Msg, Shared},
    settle::{Phase, Watch},
    watch::Watcher,
};
use se_atlas_index::{
    IndexError,
    custody::IndexSourceRoot,
    extract::{flags, imports::Resolver},
    store::{BuildOptions, CompactPolicy, PathOutcome, Store, StoreIdentity},
    walk::{self, WalkOptions},
};
use se_types::code::CacheEpoch;
use std::{
    collections::BTreeSet,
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
/// The longest a head change waits for Git to release its index lock.
const HEAD_LOCK_WAIT: Duration = Duration::from_secs(2);

type Outcome<T> = std::result::Result<T, String>;

pub(crate) fn run(shared: &Arc<Shared>, receiver: &Receiver<Msg>) {
    let mut engine = match Engine::open(shared) {
        Ok(engine) => engine,
        Err(reason) => {
            set_phase(shared, Phase::Failed(reason));
            refuse_feeds(receiver);
            return;
        }
    };
    let prepared = engine.prepare();
    if prepared.is_ok() {
        engine.serve(receiver);
    }
    if let Some(watcher) = engine.watcher.take() {
        watcher.stop();
    }
    match prepared {
        // Readers keep seeing why, not a closed index, until the stop.
        Err(reason) => {
            set_phase(shared, Phase::Failed(reason));
            refuse_feeds(receiver);
        }
        Ok(()) => set_phase(shared, Phase::Stopped),
    }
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
                let _ = reply.send(Err(crate::root::stopped()));
            }
            Msg::Wake | Msg::Head => {}
        }
    }
}

pub(crate) fn walk_options() -> WalkOptions {
    WalkOptions {
        global_patterns: filter::global_patterns(),
        ..WalkOptions::default()
    }
}

struct Engine<'a> {
    shared: &'a Arc<Shared>,
    store: Store,
    source: Arc<IndexSourceRoot>,
    resolver: Resolver,
    ignores: Ignores,
    /// Files that could not be read, by name; retried every [`RETRY_FAILED`].
    failed: BTreeSet<String>,
    /// Files a build could not read, before a reconcile names them.
    unnamed_failed: u64,
    watcher: Option<Watcher>,
    head: Option<Vec<u8>>,
    /// When a head change began waiting for Git's index lock.
    head_waiting: Option<Instant>,
    last_write: Instant,
    last_reconcile: Instant,
    last_retry: Instant,
    watch_backoff: Option<(Instant, u32)>,
    jobs: u64,
    rebuild: bool,
    /// File counts written since readers last saw them, published with
    /// `indexed` so a batch never shows `indexed > discovered` midway.
    counted: Counted,
}

/// A listing and per-path discovery changes awaiting [`Engine::refresh`].
#[derive(Default)]
struct Counted {
    /// `(complete, files, unlisted directories)` of the latest listing.
    listing: Option<(bool, u64, u64)>,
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
                .map_err(|e| format!("cannot open the project folder: {e}"))?,
        );
        let display = spec.source.display().to_string();
        let identity = StoreIdentity {
            project: spec.project.as_str().to_owned(),
            root: display.clone(),
            physical_root: display,
        };
        let (store, rebuild) = Store::open(&shared.db(), &identity)
            .map_err(|e| format!("cannot open atlas.db: {e}"))?;
        let _ = shared.source.set(source.clone());
        let mut engine = Self {
            shared,
            store,
            source,
            resolver: Resolver::new(std::iter::empty::<&str>()),
            ignores: Ignores::default(),
            failed: BTreeSet::new(),
            unnamed_failed: 0,
            watcher: None,
            head: None,
            head_waiting: None,
            last_write: Instant::now(),
            last_reconcile: Instant::now(),
            last_retry: Instant::now(),
            watch_backoff: None,
            jobs: 0,
            rebuild: rebuild.is_some(),
            counted: Counted::default(),
        };
        engine.publish_epoch().map_err(|e| e.to_string())?;
        Ok(engine)
    }

    /// The store epoch as the wire names it, stable for the store's life.
    fn publish_epoch(&mut self) -> se_atlas_index::Result<()> {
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
        // Arm before building, so edits made during the build are not lost.
        let dirs = self.directories().map_err(|e| e.to_string())?;
        self.arm(&dirs);
        if self.rebuild || done == 0 {
            self.cold(None).map_err(|e| e.to_string())?;
        } else {
            set_phase(self.shared, Phase::Reconciling);
            self.reconcile().map_err(|e| e.to_string())?;
        }
        self.record_head();
        self.refresh();
        settle_phase(self.shared);
        Ok(())
    }

    /// Every directory discovery enters, empty ones included, where each
    /// needs its own watch.
    fn directories(&self) -> se_atlas_index::Result<Vec<String>> {
        if cfg!(target_os = "linux") {
            Ok(walk::discover(&self.source, &walk_options())?.directories)
        } else {
            Ok(Vec::new())
        }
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
                let n = self.watch_backoff.map_or(0, |(_, n)| n).saturating_add(1);
                let delay = Duration::from_secs(60u64 << n.saturating_sub(1).min(4))
                    .min(Duration::from_secs(600));
                self.watch_backoff = Some((Instant::now() + delay, n));
                if let Ok(mut progress) = self.shared.progress() {
                    progress.watch = Watch::Failed(reason);
                }
            }
        }
    }

    fn discover_watched(&mut self) -> se_atlas_index::Result<walk::Discovery> {
        let mut d = walk::discover(&self.source, &walk_options())?;
        for _ in 0..4 {
            if !cfg!(target_os = "linux")
                || self
                    .watcher
                    .as_ref()
                    .is_none_or(|watcher| watcher.covers(&d.directories))
            {
                return Ok(d);
            }
            self.arm(&d.directories);
            if self.watcher.is_none() {
                return Ok(d);
            }
            d = walk::discover(&self.source, &walk_options())?;
        }
        self.lose();
        Ok(d)
    }

    /// Rebuild the store. Files the build could not read are counted, and a
    /// reconcile soon after names each one; the build never recurses into it.
    fn cold(&mut self, discovery: Option<walk::Discovery>) -> se_atlas_index::Result<()> {
        if self.shared.stopping() {
            return Ok(());
        }
        self.jobs += 1;
        set_phase(
            self.shared,
            Phase::Cold {
                job: self.jobs,
                discovered: 0,
            },
        );
        let options = BuildOptions {
            walk: walk_options(),
            ..BuildOptions::default()
        };
        let d = discovery.map_or_else(|| self.discover_watched(), Ok)?;
        let report = self
            .store
            .cold_build_with_discovery(&self.source, &options, d)?;
        self.resolver = self.indexed_resolver()?;
        self.failed.clear();
        self.unnamed_failed = report.read_failed as u64;
        if report.read_failed > 0 {
            // Due at once: the next idle tick reconciles and names them.
            self.last_retry = Instant::now()
                .checked_sub(RETRY_FAILED)
                .unwrap_or(self.last_retry);
        }
        self.record_discovery(
            report.discovery_complete,
            report.discovered,
            u64::from(report.unreadable_dirs) + u64::from(report.refused_dirs),
        );
        self.last_write = Instant::now();
        self.refresh();
        settle_phase(self.shared);
        Ok(())
    }

    fn indexed_resolver(&self) -> se_atlas_index::Result<Resolver> {
        let mut select = self.store.connection().prepare("SELECT path FROM files")?;
        let paths: Vec<String> = select
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Resolver::new(paths.iter().map(String::as_str)))
    }

    /// Re-index what changed since the store was last written, and remove
    /// what discovery no longer lists (deleted, newly ignored or denied).
    fn reconcile(&mut self) -> se_atlas_index::Result<()> {
        if self.shared.stopping() {
            return Ok(());
        }
        self.last_reconcile = Instant::now();
        let discovery = self.discover_watched()?;
        let delta = reconcile::changed(&self.store, &self.source, &discovery.files)?;
        if delta.changed.len() + delta.gone.len() > 2_000.max(discovery.files.len() / 2) {
            return self.cold(Some(discovery));
        }
        self.resolver = Resolver::new(discovery.files.iter().map(String::as_str));
        self.unnamed_failed = 0;
        self.failed
            .retain(|path| discovery.files.binary_search(path).is_ok());
        self.failed.extend(delta.failed);
        for path in delta.gone.iter().take_while(|_| !self.shared.stopping()) {
            self.forget(path);
        }
        for path in delta.changed.iter().take_while(|_| !self.shared.stopping()) {
            self.index(path);
        }
        // The listing is authoritative once its delta is written; recording it
        // earlier would count the delta's new files twice.
        self.record_discovery(
            discovery.complete,
            discovery.files.len(),
            u64::from(discovery.unreadable_dirs) + u64::from(discovery.refused_dirs),
        );
        Ok(())
    }

    /// Index one path, retrying once a file that changed while it was read.
    fn index(&mut self, path: &str) {
        self.last_write = Instant::now();
        let outcome = (0..2).find_map(|_| {
            self.store
                .index_path(&self.source, &mut self.resolver, path)
                .ok()
        });
        if let Some(outcome) = outcome {
            self.failed.remove(path);
            match outcome {
                PathOutcome::Indexed(report) if report.created => self.discovered_by(1),
                PathOutcome::Denied { removed: true }
                | PathOutcome::Refused { removed: true }
                | PathOutcome::Absent { removed: true } => self.discovered_by(-1),
                _ => (),
            }
            return;
        }
        if self.source.check().is_err() {
            let msg = "the project folder was moved, replaced or removed".into();
            set_phase(self.shared, Phase::Failed(msg));
        }
        self.failed.insert(path.to_owned());
    }

    /// Drop one path's rows; it is no longer discovered.
    fn forget(&mut self, path: &str) {
        self.last_write = Instant::now();
        self.resolver.remove(path);
        match self.store.remove_file(path) {
            Err(_) => {
                self.failed.insert(path.to_owned());
            }
            Ok(removed) => {
                self.failed.remove(path);
                if removed {
                    self.discovered_by(-1);
                }
            }
        }
    }

    fn serve(&mut self, receiver: &Receiver<Msg>) {
        loop {
            let pending = self.shared.dirty().is_ok_and(|dirty| !dirty.is_empty());
            let wait = if pending || self.head_waiting.is_some() {
                DEBOUNCE
            } else {
                IDLE_TICK
            };
            match receiver.recv_timeout(wait) {
                Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                Ok(Msg::Wake) if self.debounce(receiver) => return,
                Ok(Msg::Wake) => self.flush(),
                Ok(Msg::Head) => self.record_head(),
                Ok(Msg::Feed(feed, reply)) => {
                    let _ = reply.send(self.feed(&feed));
                }
                Err(RecvTimeoutError::Timeout) => self.idle(pending),
            }
            if self.shared.stopping() {
                return;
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
        let unwatched = self
            .shared
            .progress()
            .is_ok_and(|p| !matches!(p.watch, Watch::Armed { .. }));
        let retry = (!self.failed.is_empty() || self.unnamed_failed > 0)
            && self.last_retry.elapsed() >= RETRY_FAILED;
        if unwatched && self.last_reconcile.elapsed() >= UNWATCHED_RECONCILE {
            if self
                .watch_backoff
                .is_none_or(|(at, _)| Instant::now() >= at)
                && let Ok(dirs) = self.directories()
            {
                self.arm(&dirs);
            }
            self.lose();
            self.flush();
        } else if retry {
            self.retry();
        } else if pending {
            self.flush();
        } else {
            self.compact();
        }
    }

    /// Try unreadable files again, so a transient lock (an antivirus scan,
    /// a sharing violation) recovers to current without an edit.
    fn retry(&mut self) {
        self.last_retry = Instant::now();
        if self.unnamed_failed > 0 {
            self.lose();
            self.flush();
            return;
        }
        let failed: Vec<String> = self.failed.iter().cloned().collect();
        for path in &failed {
            if self.shared.stopping() {
                return;
            }
            self.index(path);
        }
        self.refresh();
    }

    fn lose(&self) {
        if let Ok(mut dirty) = self.shared.dirty() {
            dirty.lose();
        }
    }

    /// Commit every dirty path; reconcile first when changes were lost or an
    /// ignore rule file changed.
    fn flush(&mut self) {
        let Ok((paths, overflowed, token)) = self
            .shared
            .dirty()
            .map(|d| (d.snapshot(), d.overflowed(), d.begin_reconcile()))
        else {
            return;
        };
        if let Ok(mut progress) = self.shared.progress() {
            progress.batch_running = true;
        }
        let rules = paths.iter().any(|dirty| ignores::is_rule_file(&dirty.path));
        let removed = paths.iter().any(|dirty| dirty.change == Change::Removed);
        if rules || overflowed || removed {
            self.ignores.clear();
        }
        if rules {
            // A per-directory watch must also cover folders a rule stopped
            // ignoring; the reconcile below catches what the swap misses.
            if cfg!(target_os = "linux")
                && let Ok(dirs) = self.directories()
            {
                self.arm(&dirs);
            }
        }
        if overflowed || rules {
            match self.reconcile() {
                Ok(()) if overflowed => {
                    let _ = self.shared.dirty().map(|mut d| d.end_reconcile(token));
                }
                Ok(()) => {}
                Err(error) => set_phase(self.shared, Phase::Failed(error.to_string())),
            }
        }
        let mut done = Vec::with_capacity(paths.len());
        for path in &paths {
            if self.shared.stopping() {
                break;
            }
            self.commit(path);
            done.push(path);
        }
        if let Ok(mut dirty) = self.shared.dirty() {
            done.into_iter()
                .for_each(|p| dirty.settle(&p.path, p.serial));
        }
        self.compact();
        self.refresh();
    }

    /// Write one dirty path. A path the ignore rules exclude is removed, not
    /// read; a removed name also drops every indexed file below it.
    fn commit(&mut self, path: &DirtyPath) {
        if path.change == Change::Removed {
            match reconcile::under(&self.store, &path.path) {
                Ok(children) => children.iter().for_each(|child| self.index(child)),
                // Unknown children: the next pass reconciles the tree.
                Err(_) => self.lose(),
            }
        }
        if self.ignores.ignored(&self.source, &path.path) {
            self.forget(&path.path);
            return;
        }
        self.index(&path.path);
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
    fn record_discovery(&mut self, complete: bool, discovered: usize, unlisted: u64) {
        self.counted = Counted {
            listing: Some((complete, discovered as u64, unlisted)),
            delta: 0,
        };
    }

    /// A file a single-path write found or lost since the last listing.
    fn discovered_by(&mut self, delta: i64) {
        self.counted.delta += delta;
    }

    /// Publish file counts and the generation after a write.
    fn refresh(&mut self) {
        let conn = self.store.connection();
        let count = |sql: &str| -> Option<u64> {
            conn.query_row(sql, [], |row| row.get::<_, i64>(0))
                .ok()
                .and_then(|n| u64::try_from(n).ok())
        };
        let indexed = count("SELECT count(*) FROM files");
        let generation = count("SELECT generation FROM meta WHERE singleton=1");
        let extract_failed = conn
            .query_row(
                "SELECT count(*) FROM files WHERE flags & ?1 != 0",
                [i64::from(flags::EXTRACT_FAILED)],
                |row| row.get::<_, i64>(0),
            )
            .ok()
            .and_then(|n| u64::try_from(n).ok());
        let counted = std::mem::take(&mut self.counted);
        if let Ok(mut progress) = self.shared.progress() {
            // Discovery and the index count change under one lock, so a
            // reader sees both before or both after this batch.
            if let Some((complete, files, unlisted)) = counted.listing {
                progress.discovery_complete = complete;
                progress.counts.discovered = files;
                progress.counts.unlisted_directories = unlisted;
            }
            progress.counts.discovered = progress
                .counts
                .discovered
                .saturating_add_signed(counted.delta);
            progress.batch_running = false;
            progress.counts.failed = self.failed.len() as u64 + self.unnamed_failed;
            if let Some(indexed) = indexed {
                progress.counts.indexed = indexed;
            }
            // Unreadable counts are not zero: keep the last known value.
            if let Some(extract_failed) = extract_failed {
                progress.counts.extract_failed = extract_failed;
            }
            progress.generation = generation;
        }
    }

    /// Record the commit `HEAD` names, once Git has let go of its index lock
    /// or [`HEAD_LOCK_WAIT`] has passed.
    fn record_head(&mut self) {
        let source = &self.shared.spec.source;
        if githead::busy(source) {
            let since = *self.head_waiting.get_or_insert_with(Instant::now);
            if since.elapsed() < HEAD_LOCK_WAIT {
                return;
            }
        }
        self.head_waiting = None;
        let Some(oid) = githead::head(source) else {
            return;
        };
        if self.head.as_ref() != Some(&oid) && self.store.record_commit(&oid).is_ok() {
            self.head = Some(oid);
            self.refresh();
        }
    }

    fn feed(&mut self, feed: &se_types::code::RecordFeed) -> se_types::Result<FeedReceipt> {
        records::apply(self.store.connection(), &self.shared.spec.project, feed)
    }
}

/// The store's record cursor and degraded flag, read through a query connection.
pub(crate) fn feed_state(shared: &Shared) -> se_types::Result<(Option<se_types::EventId>, bool)> {
    shared.with_reader(|reader| records::state(reader.connection()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root::{RootSpec, Shared};
    use se_atlas_index::store::PathOutcome;
    use se_types::{ProjectId, code::RootId};
    use std::path::PathBuf;

    /// A scratch dir one test owns; unique per process and run, gone on drop.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch_dir(label: &str) -> std::io::Result<PathBuf> {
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
        Ok(path)
    }

    fn file_count(store: &Store, path: &str) -> rusqlite::Result<i64> {
        store.connection().query_row(
            "SELECT count(*) FROM files WHERE path = ?1",
            [path],
            |row| row.get(0),
        )
    }

    #[test]
    fn a_watcher_failure_during_startup_preserves_retry_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let scratch = Scratch(scratch_dir("watch-startup")?);
        let source = scratch.0.join("source");
        std::fs::create_dir(&source)?;
        let (shared, _writer_mailbox) = Shared::new(RootSpec {
            project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            root: RootId::from_parts(1_700_000_000_000, [2; 10])?,
            source,
            directory: scratch.0.join("index"),
        });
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
        engine
            .watcher
            .take()
            .ok_or("failed watch was not rearmed")?
            .stop();
        assert_eq!(published, Some(Watch::Armed { directories: 1 }));
        assert_eq!(watch_after_start, Watch::Failed(reason.into()));
        assert_eq!(retry_after_start, retry);
        assert_eq!(shared.progress()?.watch, Watch::Armed { directories: 1 });
        assert_eq!(engine.watch_backoff, None);
        Ok(())
    }

    /// A removal reported for a file the ignore rules exclude is a forget,
    /// even while the file is still on disk: it is never re-indexed.
    #[test]
    fn a_removed_ignored_file_is_forgotten_not_indexed() -> Result<(), Box<dyn std::error::Error>> {
        let scratch = Scratch(scratch_dir("ignored-remove")?);
        let source = scratch.0.join("source");
        std::fs::create_dir_all(&source)?;
        std::fs::write(source.join("scratch.txt"), b"still on disk\n")?;

        let (shared, _writer_mailbox) = Shared::new(RootSpec {
            project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            root: RootId::from_parts(1_700_000_000_000, [2; 10])?,
            source: source.clone(),
            directory: scratch.0.join("index"),
        });
        let mut engine = Engine::open(&shared)?;

        // The state before the rule: the file was indexed, then a rule
        // excluded it while it stayed on disk.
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
        });

        assert_eq!(
            file_count(&engine.store, "scratch.txt")?,
            0,
            "an ignored file is forgotten, not re-indexed"
        );
        assert!(engine.failed.is_empty());
        Ok(())
    }
}
