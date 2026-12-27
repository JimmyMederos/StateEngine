//! Applying dirty paths, reconciling lost changes, and scheduling recovery.
use super::{
    DEBOUNCE, Engine, FailedOp, RETRY_FAILED, UNWATCHED_RECONCILE, set_phase, settle_phase,
};
use crate::service::{
    authorship,
    dirty::{Change, DirtyPath},
    ignores, reconcile,
    settle::{Listing, NAMED, Phase},
};
use se_atlas::index::{
    IndexError,
    custody::FULL_READ_LIMIT,
    extract::{flags, imports::Resolver},
};
use std::time::{Duration, Instant};

/// After these retries, a failed reconcile waits for new dirty work or the unwatched cadence.
pub(super) const RECONCILE_RETRIES: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
];

pub(super) struct ReconcileFailure {
    revision: u64,
    pub(super) next: Option<(Instant, usize)>,
}

impl Engine<'_> {
    /// Re-index what changed since the store was last written, and remove
    /// what discovery no longer lists (deleted, newly ignored or denied).
    fn reconcile(&mut self, rules_changed: bool) -> se_atlas::index::Result<()> {
        if self.shared.stopping() {
            return Ok(());
        }
        let discovery = self.discover_watched(rules_changed)?;
        let delta = reconcile::changed(&self.store, &self.source, &discovery)?;
        let listed = discovery.files.len() + discovery.links.len();
        if delta.changed.len() + delta.gone.len() > 2_000.max(listed / 2) {
            return self.cold(Some(discovery));
        }
        self.resolver =
            Resolver::from_root(&self.source, discovery.files.iter().map(String::as_str));
        self.unnamed_failed = 0;
        self.failed.retain(|path, op| {
            *op == FailedOp::Index
                && (discovery.files.binary_search(path).is_ok()
                    || discovery.links.binary_search(path).is_ok())
        });
        self.failed
            .extend(delta.failed.into_iter().map(|path| (path, FailedOp::Index)));
        for path in delta.gone.iter().take_while(|_| !self.shared.stopping()) {
            self.forget(path);
        }
        for path in delta.changed.iter().take_while(|_| !self.shared.stopping()) {
            self.index(path);
        }
        self.source.check()?;
        // The listing is authoritative once its delta is written; recording it
        // earlier would count the delta's new files twice.
        self.counts_cache = None;
        self.record_discovery(Listing::of(&discovery));
        Ok(())
    }

    pub(super) fn wait_duration(&self, pending: bool) -> Option<Duration> {
        let now = Instant::now();
        let mut wait: Option<Duration> = None;
        let mut arm = |next: Duration| {
            wait = Some(wait.map_or(next, |current| current.min(next)));
        };
        if let Some(failure) = &self.reconcile_failure {
            match failure.next {
                Some((at, _)) => arm(at.saturating_duration_since(now)),
                // Without a watch no dirty work can arrive: retry on the unwatched cadence.
                None if self.needs_watch() => {
                    arm(UNWATCHED_RECONCILE.saturating_sub(self.last_reconcile.elapsed()));
                }
                None => {}
            }
        } else {
            if pending {
                arm(DEBOUNCE);
            } else if let Ok(dirty) = self.shared.dirty()
                && let Some(rest) = self.pace.next_wake(&dirty)
            {
                arm(rest);
            }
            if self.needs_watch() {
                arm(UNWATCHED_RECONCILE.saturating_sub(self.last_reconcile.elapsed()));
            }
            if !self.failed.is_empty() || self.unnamed_failed > 0 {
                arm(RETRY_FAILED.saturating_sub(self.last_retry.elapsed()));
            }
            if let Some((at, _)) = self.relink_retry {
                arm(at.saturating_duration_since(now));
            }
            if self.compact_pending {
                let policy = se_atlas::index::store::CompactPolicy::default();
                arm(policy.idle_after.saturating_sub(self.last_write.elapsed()));
            }
            if self.history.is_due() {
                arm(DEBOUNCE);
            }
            if let Some(rest) = self
                .shared
                .idle_evict_wait(crate::service::root::IDLE_EVICT_AFTER)
            {
                arm(rest);
            }
        }
        if self.head_waiting.is_some() {
            arm(DEBOUNCE);
        }
        wait
    }

    /// Try unreadable files again, so a transient lock (an antivirus scan,
    /// a sharing violation) recovers to current without an edit.
    pub(super) fn retry(&mut self) {
        self.last_retry = Instant::now();
        if self.unnamed_failed > 0 {
            self.lose();
            self.flush();
            return;
        }
        if !self.failed.is_empty() {
            self.ignores.clear();
        }
        let failed: Vec<(String, FailedOp)> = self
            .failed
            .iter()
            .map(|(path, &op)| (path.clone(), op))
            .collect();
        for (path, op) in &failed {
            if self.shared.stopping() {
                return;
            }
            if self.ignores.ignored(&self.source, path) {
                self.forget(path);
            } else {
                match op {
                    // When the file changed is unknown, so nobody is named.
                    FailedOp::Forget | FailedOp::Index => {
                        self.index(path);
                    }
                }
            }
        }
        self.refresh();
    }

    pub(super) fn lose(&self) {
        if let Ok(mut dirty) = self.shared.dirty() {
            dirty.lose();
        }
    }

    /// Commit every dirty path; reconcile first when changes were lost or an
    /// ignore rule file changed.
    pub(super) fn flush(&mut self) {
        let Ok(dirty) = self.shared.dirty() else {
            return;
        };
        let revision = dirty.revision();
        if let Some(failure) = &self.reconcile_failure {
            let due = failure
                .next
                .map_or(revision != failure.revision, |(at, _)| Instant::now() >= at);
            if !due {
                return;
            }
        }
        if self.reconcile_failure.is_none() && !self.pace.due(&dirty) {
            return;
        }
        let (mut paths, overflowed, token) = (
            dirty.snapshot(),
            dirty.overflowed(),
            dirty.begin_reconcile(),
        );
        drop(dirty);
        paths.retain(|path| self.pace.may_write(path));
        if let Ok(mut progress) = self.shared.progress() {
            progress.batch_running = true;
        }
        let rules = paths.iter().any(|dirty| ignores::is_rule_file(&dirty.path));
        let removed = paths.iter().any(|dirty| dirty.change == Change::Removed);
        if rules || overflowed || removed {
            self.ignores.clear();
        }
        let recovering = self.reconcile_failure.is_some();
        let reconcile = overflowed || rules || recovering;
        if reconcile {
            if !self.reconcile_batch(revision, rules) {
                return;
            }
            if let Ok(mut dirty) = self.shared.dirty() {
                dirty.end_reconcile(token);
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
        if recovering {
            self.record_head();
        }
        if reconcile {
            settle_phase(self.shared);
        }
    }

    pub(super) fn reconcile_batch(&mut self, revision: u64, rules_changed: bool) -> bool {
        set_phase(self.shared, Phase::Reconciling);
        // A failed rebuild also counts, so the unwatched cadence never spins.
        self.last_reconcile = Instant::now();
        let result = if self.rebuild {
            self.cold(None)
        } else {
            self.reconcile(rules_changed)
        };
        match result {
            Ok(()) => {
                self.rebuild = false;
                self.reconcile_failure = None;
                true
            }
            Err(error) => {
                self.pause_reconcile(revision, error);
                false
            }
        }
    }

    pub(super) fn pause_reconcile(&mut self, revision: u64, error: IndexError) {
        let attempt = self
            .reconcile_failure
            .as_ref()
            .and_then(|failure| failure.next)
            .map_or(0, |(_, attempt)| attempt + 1);
        self.reconcile_failure = Some(ReconcileFailure {
            revision,
            next: RECONCILE_RETRIES
                .get(attempt)
                .map(|&delay| (Instant::now() + delay, attempt)),
        });
        if let Ok(mut progress) = self.shared.progress() {
            progress.phase = Phase::Failed(error.to_string());
            progress.batch_running = false;
        }
    }

    /// Write one dirty path. A path the ignore rules exclude is removed, not
    /// read; a removed name also drops every indexed file below it.
    pub(super) fn commit(&mut self, path: &DirtyPath) {
        if path.change == Change::Removed {
            match reconcile::under(&self.store, &path.path) {
                Ok(children) => {
                    for child in &children {
                        if self.ignores.ignored(&self.source, child) {
                            self.forget(child);
                        } else {
                            self.index(child);
                        }
                    }
                }
                // Unknown children: the next pass reconciles the tree.
                Err(_) => self.lose(),
            }
        }
        if self.ignores.ignored(&self.source, &path.path) {
            self.forget(&path.path);
            return;
        }
        let recorded = self.index(&path.path);
        // The change is stored either way; without its row it reads as
        // unattributed, which is what is then known.
        if let Err(error) = authorship::settle(self.shared, self.store.connection(), path, recorded)
        {
            crate::service::report("An edit stays unattributed", &error);
        }
        self.sync_counts_changes();
    }

    /// Settle the links a batch left across files, then publish file counts
    /// and the generation. A failed relink stays noted in the store and is
    /// tried again on a backoff ([`Self::relink_due`]), never by a reconcile:
    /// the walk would not clear it, so the writer would spin.
    pub(super) fn refresh(&mut self) {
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
        let snapshot = refresh_counts(&mut self.counts_cache, self.store.connection());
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
}

#[derive(Clone)]
pub(super) struct StoreCounts {
    indexed: u64,
    generation: u64,
    extract_failed: u64,
    truncated_files: u64,
    resolved_refs: u64,
    name_only_refs: u64,
    extract_failed_names: Vec<String>,
    truncated_names: Vec<String>,
    pub(super) total_changes: u64,
}

impl StoreCounts {
    pub(super) fn apply(self, progress: &mut crate::service::settle::Progress) {
        progress.counts.indexed = self.indexed;
        progress.counts.extract_failed = self.extract_failed;
        progress.counts.truncated_files = self.truncated_files;
        progress.counts.resolved_references = self.resolved_refs;
        progress.counts.name_only_references = self.name_only_refs;
        progress.named.extract_failed = self.extract_failed_names;
        progress.named.truncated = self.truncated_names;
        progress.generation = Some(self.generation);
    }

    pub(super) fn sync(&mut self, conn: &rusqlite::Connection) {
        self.total_changes = conn.total_changes();
    }
}

/// Reuse cached table counts when `conn.total_changes()` matches our tracked writes;
/// otherwise rescan. Even on a cache hit, probe `files` (`LIMIT 1`) alongside `meta`
/// so a damaged or missing `files` table fails closed as `Unreadable` rather than
/// serving stale cached counts.
pub(super) fn refresh_counts(
    cache: &mut Option<StoreCounts>,
    conn: &rusqlite::Connection,
) -> se_atlas::index::Result<StoreCounts> {
    if let Some(cached) = cache.as_mut()
        && cached.total_changes == conn.total_changes()
    {
        let generation: i64 = conn
            .prepare_cached(
                "SELECT generation, (SELECT 1 FROM files LIMIT 1) FROM meta WHERE singleton=1",
            )?
            .query_row([], |row| row.get(0))?;
        cached.generation =
            u64::try_from(generation).map_err(|_| IndexError::Corrupt("negative store count"))?;
        return Ok(cached.clone());
    }
    let fresh = read_store_counts(conn)?;
    *cache = Some(fresh.clone());
    Ok(fresh)
}

/// Read one file's contribution to `(flags, resolved_refs, name_only_refs)` for incremental cache updates.
pub(super) fn file_contrib(
    conn: &rusqlite::Connection,
    path: &str,
) -> se_atlas::index::Result<Option<(u32, u64, u64)>> {
    use rusqlite::OptionalExtension;
    let row: Option<(i64, i64, i64)> = conn
        .prepare_cached(
            "SELECT coalesce(f.flags, 0), count(i.target_file), count(i.file) - count(i.target_file)
             FROM files f LEFT JOIN imp i ON i.file = f.id WHERE f.path=?1 GROUP BY f.id",
        )?
        .query_row([path], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .optional()?;
    Ok(row.map(|(file_flags, resolved, name_only)| {
        (
            u32::try_from(file_flags).unwrap_or(0),
            u64::try_from(resolved).unwrap_or(0),
            u64::try_from(name_only).unwrap_or(0),
        )
    }))
}

/// Incrementally adjust the cached counts after a single-file write; invalidates on flag transitions.
pub(super) fn update_cached_file(
    cache: &mut Option<StoreCounts>,
    conn: &rusqlite::Connection,
    before: Option<Option<(u32, u64, u64)>>,
    path: &str,
) {
    let tracked = flags::EXTRACT_FAILED | flags::TRUNCATED;
    let ok = (|| -> Option<()> {
        let old = before?;
        let (new_flags, new_resolved, new_name_only) = file_contrib(conn, path).ok()??;
        let cached = cache.as_mut()?;
        let (old_flags, old_resolved, old_name_only) = old.unwrap_or((0, 0, 0));
        if (old_flags | new_flags) & tracked != 0 {
            return None;
        }
        cached.indexed += u64::from(old.is_none());
        cached.resolved_refs = cached
            .resolved_refs
            .checked_sub(old_resolved)?
            .checked_add(new_resolved)?;
        cached.name_only_refs = cached
            .name_only_refs
            .checked_sub(old_name_only)?
            .checked_add(new_name_only)?;
        cached.total_changes = conn.total_changes();
        Some(())
    })();
    if ok.is_none() {
        *cache = None;
    }
}

pub(super) fn read_store_counts(
    conn: &rusqlite::Connection,
) -> se_atlas::index::Result<StoreCounts> {
    let to_u64 = |value: i64| -> se_atlas::index::Result<u64> {
        u64::try_from(value).map_err(|_| IndexError::Corrupt("negative store count"))
    };
    let (indexed, extract_failed, truncated_files) = conn
        .prepare_cached(
            "SELECT count(*), coalesce(sum(CASE WHEN flags & ?1 != 0 THEN 1 ELSE 0 END), 0),
                    coalesce(sum(CASE WHEN flags & ?2 != 0 THEN 1 ELSE 0 END), 0)
             FROM files",
        )?
        .query_row(
            [
                i64::from(flags::EXTRACT_FAILED),
                i64::from(flags::TRUNCATED),
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
    let (resolved_refs, name_only_refs) = conn
        .prepare_cached("SELECT count(target_file), count(*) - count(target_file) FROM imp")?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    let generation = conn
        .prepare_cached("SELECT generation FROM meta WHERE singleton=1")?
        .query_row([], |row| row.get(0))?;
    let (indexed, extract_failed, truncated_files) = (
        to_u64(indexed)?,
        to_u64(extract_failed)?,
        to_u64(truncated_files)?,
    );
    let named = |flag: u32| -> se_atlas::index::Result<Vec<(String, i64)>> {
        let mut select = conn.prepare_cached(
            "SELECT path, coalesce(size, 0) FROM files WHERE flags & ?1 != 0 ORDER BY path LIMIT ?2",
        )?;
        let rows = select.query_map([i64::from(flag), NAMED as i64], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    };
    let over = |(path, size): (String, i64)| {
        let past_the_read = u64::try_from(size).is_ok_and(|size| size > FULL_READ_LIMIT);
        let what = if past_the_read {
            format!("only its first {} MiB are read", FULL_READ_LIMIT >> 20)
        } else {
            "more words, declarations or imports than are kept".to_owned()
        };
        format!("{path} ({what})")
    };
    Ok(StoreCounts {
        extract_failed_names: if extract_failed > 0 {
            named(flags::EXTRACT_FAILED)?
                .into_iter()
                .map(|(path, _)| path)
                .collect()
        } else {
            Vec::new()
        },
        truncated_names: if truncated_files > 0 {
            named(flags::TRUNCATED)?.into_iter().map(over).collect()
        } else {
            Vec::new()
        },
        indexed,
        generation: to_u64(generation)?,
        extract_failed,
        truncated_files,
        resolved_refs: to_u64(resolved_refs)?,
        name_only_refs: to_u64(name_only_refs)?,
        total_changes: conn.total_changes(),
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{TestResult, file_count, fresh_root};
    use super::*;
    use crate::service::{dirty::DirtySet, settle::Watch};
    use se_atlas::index::store::PathOutcome;
    use se_types::code::IndexState;
    use std::sync::Arc;

    /// A second worktree lists its files, then waits for the first.
    #[test]
    fn worktrees_are_built_one_at_a_time() -> TestResult {
        let (mut shared, scratch) = fresh_root("turn")?;
        std::fs::write(scratch.0.join("source/a.rs"), "fn a() {}\n")?;
        let spec = &mut Arc::get_mut(&mut shared).ok_or("one owner")?.spec;
        spec.worktree = Some(se_types::code::DescribedWorktree {
            path: "tree".into(),
            base: "0".repeat(40),
        });
        let first = crate::service::engine::pace::WORKTREE_BUILD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let shared = &shared;
        std::thread::scope(|scope| {
            let second = scope.spawn(move || {
                let mut engine = Engine::open(shared)?;
                engine.prepare()?;
                engine.watcher.take().ok_or("a watch")?.stop();
                file_count(&engine.store, "a.rs").map_err(|error| error.to_string())
            });
            let listed = |phase: &Phase| matches!(phase, Phase::Cold { discovered: 1, .. });
            let until = Instant::now() + Duration::from_secs(20);
            while !listed(&shared.progress()?.phase) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(3 * DEBOUNCE);
            assert!(listed(&shared.progress()?.phase) && !second.is_finished());
            drop(first);
            let files = second.join().map_err(|_| "the second build died")??;
            assert_eq!(files, 1);
            assert_eq!(shared.progress()?.phase, Phase::Ready);
            Ok(())
        })
    }

    #[test]
    fn failed_eviction_retry_removes_oversized_subtree_file_never_reindexes() -> TestResult {
        let (shared, scratch) = fresh_root("failed-eviction-retry")?;
        let source = scratch.0.join("source");
        std::fs::create_dir_all(source.join("sub"))?;
        std::fs::write(
            source.join("sub/secret.ts"),
            "export const secret = 1;
",
        )?;
        let mut engine = Engine::open(&shared)?;

        let outcome =
            engine
                .store
                .index_path(&engine.source, &mut engine.resolver, "sub/secret.ts")?;
        assert!(matches!(outcome, PathOutcome::Indexed(_)));
        assert_eq!(file_count(&engine.store, "sub/secret.ts")?, 1);

        // Make sub/.gitignore oversized so sub/ fails closed, then simulate a transient SQLite error on eviction.
        std::fs::write(
            source.join("sub/.gitignore"),
            format!(
                "secret.ts
{}
",
                "#".repeat(se_atlas::index::rules::MAX_RULE_BYTES)
            ),
        )?;
        engine
            .store
            .connection()
            .execute("ALTER TABLE files RENAME TO files_parked", [])?;
        engine.forget("sub/secret.ts");
        assert_eq!(engine.failed.get("sub/secret.ts"), Some(&FailedOp::Forget));

        // Restore SQLite and run retry: the file must be evicted, never re-indexed.
        engine
            .store
            .connection()
            .execute("ALTER TABLE files_parked RENAME TO files", [])?;
        engine.retry();
        assert_eq!(file_count(&engine.store, "sub/secret.ts")?, 0);
        assert!(engine.failed.is_empty());

        // Even a previously failed index attempt must evict if ignore rules now exclude it.
        let outcome =
            engine
                .store
                .index_path(&engine.source, &mut engine.resolver, "sub/secret.ts")?;
        assert!(matches!(outcome, PathOutcome::Indexed(_)));
        engine
            .failed
            .insert("sub/secret.ts".to_owned(), FailedOp::Index);
        engine.retry();
        assert_eq!(file_count(&engine.store, "sub/secret.ts")?, 0);
        assert!(engine.failed.is_empty());
        Ok(())
    }

    #[test]
    fn repaired_ignore_rule_clears_stale_forget_retry_without_deleting_file() -> TestResult {
        let (shared, scratch) = fresh_root("repaired-forget")?;
        let source = scratch.0.join("source");
        std::fs::create_dir_all(source.join("sub"))?;
        std::fs::write(source.join("sub/keep.ts"), "export const kept = 1;\n")?;
        let mut engine = Engine::open(&shared)?;
        engine.cold(None)?;
        assert_eq!(file_count(&engine.store, "sub/keep.ts")?, 1);

        // Simulate failed eviction while sub/.gitignore was oversized, then repair before reconcile & retry.
        std::fs::write(source.join("sub/.gitignore"), "# valid\n")?;
        engine
            .failed
            .insert("sub/keep.ts".to_owned(), FailedOp::Forget);
        engine.reconcile(true)?;
        assert!(!engine.failed.contains_key("sub/keep.ts"));
        engine.retry();
        assert_eq!(file_count(&engine.store, "sub/keep.ts")?, 1);

        // Also test direct retry() after repair without an intervening reconcile.
        engine
            .failed
            .insert("sub/keep.ts".to_owned(), FailedOp::Forget);
        engine.retry();
        assert!(!engine.failed.contains_key("sub/keep.ts"));
        assert_eq!(file_count(&engine.store, "sub/keep.ts")?, 1);
        Ok(())
    }

    #[test]
    fn store_count_query_failure_marks_engine_failed_never_current() -> TestResult {
        let (shared, scratch) = fresh_root("count-failure")?;
        let source = scratch.0.join("source");
        std::fs::write(
            source.join("a.rs"),
            "pub fn a() {}
",
        )?;
        let mut engine = Engine::open(&shared)?;
        engine
            .store
            .index_path(&engine.source, &mut engine.resolver, "a.rs")?;
        engine.record_discovery(Listing {
            complete: true,
            files: 1,
            ..Listing::default()
        });
        engine.refresh();
        {
            let mut progress = shared.progress()?;
            progress.phase = Phase::Ready;
            progress.watch = Watch::Armed { directories: 1 };
        }
        assert_eq!(
            shared.progress()?.state(&DirtySet::default()),
            IndexState::Current
        );

        // Break the SQLite files table so read_store_counts fails.
        engine
            .store
            .connection()
            .execute("ALTER TABLE files RENAME TO files_parked", [])?;
        assert!(read_store_counts(engine.store.connection()).is_err());
        engine.refresh();
        let state = shared.progress()?.state(&DirtySet::default());
        assert!(
            matches!(state, IndexState::Unreadable { .. }),
            "count failure must mark index unhealthy, not Current: {state:?}"
        );
        assert!(engine.reconcile_failure.is_some());
        Ok(())
    }

    /// Protects: an agent that asks right after its edit, before the disk
    /// reported it (macOS), is not told that what it moved to a new file is
    /// gone, and never waits for a file that is kept out.
    #[cfg(feature = "listener")]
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
        let known: Vec<&str> = (paths.iter().zip(&texts.texts))
            .filter_map(|(path, text)| text.as_ref().map(|_| *path))
            .collect();
        assert_eq!(known, [".atlasignore", "new.rs", "same.rs"]);
        assert_eq!(file_count(&engine.store, "old.rs")?, 0);

        // Aggregate byte cap drops over-budget files and sets `incomplete = true`.
        let capped = shared.settled_texts_capped(&["new.rs", "same.rs"], far, 1)?;
        assert!(capped.incomplete);
        assert!(capped.texts.iter().all(Option::is_none));

        // Once compaction is not pending and watch is armed (or simulated armed),
        // wait_duration(false) returns None (zero 2-second idle polling).
        engine.compact_pending = false;
        engine.reconcile_failure = None;
        engine.head_waiting = None;
        engine.relink_retry = None;
        engine.failed.clear();
        engine.unnamed_failed = 0;
        if let Ok(mut progress) = shared.progress() {
            progress.watch = crate::service::settle::Watch::Armed { directories: 1 };
        }
        if !engine.history.is_due() {
            assert!(shared.evict_idle(Duration::ZERO));
            assert_eq!(
                engine.wait_duration(false),
                None,
                "idle engine with armed watch must sleep indefinitely instead of 2s polling"
            );
        }
        Ok(())
    }
}
