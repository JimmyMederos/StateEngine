//! Applying dirty paths, reconciling lost changes, and scheduling recovery.
use super::{DEBOUNCE, Engine, IDLE_TICK, UNWATCHED_RECONCILE, set_phase, settle_phase};
use crate::service::{
    dirty::{Change, DirtyPath},
    ignores, reconcile,
    settle::Phase,
};
use se_atlas::index::{IndexError, extract::imports::Resolver};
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
        let delta = reconcile::changed(&self.store, &self.source, &discovery.files)?;
        if delta.changed.len() + delta.gone.len() > 2_000.max(discovery.files.len() / 2) {
            return self.cold(Some(discovery));
        }
        self.resolver =
            Resolver::from_root(&self.source, discovery.files.iter().map(String::as_str));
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
        self.source.check()?;
        // The listing is authoritative once its delta is written; recording it
        // earlier would count the delta's new files twice.
        self.record_discovery(
            discovery.complete,
            discovery.files.len(),
            u64::from(discovery.unreadable_dirs) + u64::from(discovery.refused_dirs),
            u64::from(discovery.oversized_ignore_files),
        );
        Ok(())
    }

    pub(super) fn wait_duration(&self, pending: bool) -> Option<Duration> {
        let wait = match self.reconcile_failure.as_ref().map(|failure| failure.next) {
            Some(Some((at, _))) => Some(at.saturating_duration_since(Instant::now())),
            // Without a watch no dirty work can arrive: retry on the unwatched cadence.
            Some(None) if self.needs_watch() => {
                Some(UNWATCHED_RECONCILE.saturating_sub(self.last_reconcile.elapsed()))
            }
            Some(None) => None,
            None if pending => Some(DEBOUNCE),
            None => Some(IDLE_TICK),
        };
        if self.head_waiting.is_some() {
            Some(wait.map_or(DEBOUNCE, |wait| wait.min(DEBOUNCE)))
        } else {
            wait
        }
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
        let failed: Vec<String> = self.failed.iter().cloned().collect();
        for path in &failed {
            if self.shared.stopping() {
                return;
            }
            self.index(path);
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
        let (paths, overflowed, token) = (
            dirty.snapshot(),
            dirty.overflowed(),
            dirty.begin_reconcile(),
        );
        drop(dirty);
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
}
