//! What the writer learns from Git: the commit `HEAD` names, and which files
//! recent commits changed together. History is read in short passes between
//! batches of edits, never while the index is being built, and only when
//! `HEAD` moved since it was last read, so a quiet project does no work.
use super::Engine;
use crate::service::{githead, report};
use se_atlas::index::store::cochange::{
    CommitTouch, HistoryHead, HistoryPass, MAX_COMMIT_FILES, MAX_COMMITS,
};
use se_repository::HistoryLimits;
use std::time::{Duration, Instant};

/// The longest a head change waits for Git to release its index lock.
const HEAD_LOCK_WAIT: Duration = Duration::from_secs(2);
/// How long one pass may keep the writer from the next edit.
const PASS: Duration = Duration::from_millis(150);
/// Passes spent on one `HEAD`; what they leave unread waits for the next one.
const MAX_PASSES: u32 = 40;

/// Whether recent history still has to be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum History {
    /// Nothing to read until `HEAD` moves.
    Settled,
    Due {
        passes: u32,
    },
}

impl History {
    pub(super) fn is_due(self) -> bool {
        matches!(self, Self::Due { .. })
    }
}

impl Engine<'_> {
    /// Record the commit `HEAD` names, once Git has let go of its index lock
    /// or [`HEAD_LOCK_WAIT`] has passed.
    pub(super) fn record_head(&mut self) {
        let source = &self.shared.spec.source;
        if githead::busy(source) {
            let since = *self.head_waiting.get_or_insert_with(Instant::now);
            if since.elapsed() < HEAD_LOCK_WAIT {
                return;
            }
        }
        self.head_waiting = None;
        let head = githead::head(source);
        self.expect_history(head.as_deref());
        let Some(oid) = head else {
            return;
        };
        if self.head.as_ref() != Some(&oid) && self.store.record_commit(&oid).is_ok() {
            self.head = Some(oid);
            self.refresh();
        }
    }

    /// Ask for a history read unless the stored range already starts at `head`.
    fn expect_history(&mut self, head: Option<&[u8]>) {
        self.history = match self.store.history_head() {
            Ok(Some(HistoryHead { oid, complete })) if complete && Some(oid.as_slice()) == head => {
                History::Settled
            }
            Ok(None) if head.is_none() => History::Settled,
            Ok(_) => History::Due { passes: 0 },
            Err(error) => {
                report("Git co-change history stays as it was", &error);
                History::Settled
            }
        };
    }

    /// Read recent commits for one [`PASS`]. History only adds companions to
    /// an answer, so a failure is reported and leaves the code index as it is.
    pub(super) fn read_history(&mut self) {
        let History::Due { passes } = self.history else {
            return;
        };
        self.history = match self.history_pass() {
            Ok(true) => History::Settled,
            Ok(false) if passes + 1 < MAX_PASSES => History::Due { passes: passes + 1 },
            Ok(false) => History::Settled,
            Err(reason) => {
                report("Git co-change history was not read", &reason);
                History::Settled
            }
        };
    }

    /// Whether the range is read as far as it can be.
    fn history_pass(&mut self) -> Result<bool, String> {
        let known = self.store.history_commits().map_err(|e| e.to_string())?;
        let limits = HistoryLimits {
            commits: MAX_COMMITS,
            files_per_commit: MAX_COMMIT_FILES,
        };
        let source = &self.shared.spec.source;
        let found = se_repository::recent_history(source, limits, &known, Instant::now() + PASS)?;
        let Some(found) = found else {
            return match self.store.clear_history() {
                Ok(()) => Ok(true),
                Err(error) => Err(error.to_string()),
            };
        };
        let read: Vec<CommitTouch> = found
            .read
            .into_iter()
            .map(|commit| CommitTouch {
                oid: commit.oid,
                unix_seconds: commit.unix_seconds,
                files: commit.files,
            })
            .collect();
        let done = !found.window_cut && !found.unread;
        self.store
            .record_history(HistoryPass {
                window: &found.window,
                whole: !found.window_cut,
                read: &read,
                complete: done && found.unreadable == 0,
            })
            .map_err(|e| e.to_string())?;
        Ok(done)
    }
}
