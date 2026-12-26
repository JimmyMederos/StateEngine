//! Large files that keep changing. A log open inside the project can grow
//! many times a second, and reading all of it each time would never let the
//! host rest. A file that was slow to index therefore rests for a multiple of
//! that time. Until then it stays listed as changed: the status says so, and
//! a query reads it live as far as its own budget goes.
//!
//! Worktrees, whose first questions often come together, are built in turn.
use crate::service::{
    dirty::{Change, DirtyPath, DirtySet},
    root::Shared,
};
use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, TryLockError},
    time::{Duration, Instant},
};

/// Held by the one worktree, of all projects, whose index is being built.
pub(super) static WORKTREE_BUILD: Mutex<()> = Mutex::new(());

/// Wait until no other worktree is being built, or this one is to stop. A
/// project's own folder never waits.
pub(super) fn worktree_turn(shared: &Shared) -> Option<MutexGuard<'static, ()>> {
    shared.spec.worktree.as_ref()?;
    loop {
        match WORKTREE_BUILD.try_lock() {
            Ok(turn) => return Some(turn),
            Err(TryLockError::Poisoned(turn)) => return Some(turn.into_inner()),
            Err(TryLockError::WouldBlock) if shared.stopping() => return None,
            Err(TryLockError::WouldBlock) => std::thread::sleep(super::DEBOUNCE),
        }
    }
}

/// Files below this size never rest.
pub(super) const LARGE: i64 = 1 << 20;
/// Indexing quicker than this needs no rest.
pub(super) const SLOW: Duration = Duration::from_millis(50);
/// Rest per time spent, so one file never takes more than a twentieth.
const REST: u32 = 20;
const LONGEST: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
pub(super) struct Pace {
    until: BTreeMap<String, Instant>,
}

impl Pace {
    /// Let a large file rest that took `took` to index.
    pub fn rest(&mut self, path: &str, took: Duration) {
        let now = Instant::now();
        self.until.retain(|_, until| *until > now);
        let until = now + took.saturating_mul(REST).min(LONGEST);
        self.until.insert(path.to_owned(), until);
    }

    /// Whether the change may be written now. A removal costs no reading.
    pub fn may_write(&self, dirty: &DirtyPath) -> bool {
        let rested = |until: &Instant| *until <= Instant::now();
        dirty.change == Change::Removed || self.until.get(&dirty.path).is_none_or(rested)
    }

    /// Whether anything waits that may be written now.
    pub fn due(&self, dirty: &DirtySet) -> bool {
        dirty.overflowed() || dirty.snapshot().iter().any(|path| self.may_write(path))
    }

    /// Time until the earliest resting dirty path becomes eligible to write.
    pub fn next_wake(&self, dirty: &DirtySet) -> Option<Duration> {
        let now = Instant::now();
        dirty
            .snapshot()
            .iter()
            .filter_map(|path| self.until.get(&path.path))
            .map(|until| until.saturating_duration_since(now))
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slow_file_rests_while_others_and_its_removal_do_not_wait() {
        let mut pace = Pace::default();
        let mut dirty = DirtySet::default();
        pace.rest("app.log", Duration::from_secs(1));
        dirty.mark("app.log", Change::Modified);
        assert!(!pace.due(&dirty));
        dirty.mark("src/lib.rs", Change::Modified);
        assert!(pace.due(&dirty));
        let mut gone = DirtySet::default();
        gone.mark("app.log", Change::Removed);
        assert!(pace.due(&gone));
        pace.rest("app.log", Duration::ZERO);
        assert!(dirty.snapshot().iter().all(|path| pace.may_write(path)));
    }
}
