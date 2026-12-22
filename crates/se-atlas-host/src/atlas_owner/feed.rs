//! Per-worktree record feed scheduling. A stalled writer cannot borrow the
//! short continuation delay of another writer that is making progress.
use super::{AtlasHost, FEED_AGAIN, FEED_PASS, HumanId, Pass, ProjectId, Root, RootId, records};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const RETRIES: [Duration; 4] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

pub(super) fn retry_delay(attempt: usize) -> Option<Duration> {
    RETRIES.get(attempt).copied()
}

#[derive(Default)]
pub(super) struct Queue(Vec<Pending>);

type Retry = (Instant, usize, usize);

struct Pending {
    root: Arc<Root>,
    retry: Option<Retry>,
}

impl Queue {
    pub(super) fn update(&mut self, started: &[Arc<Root>], changed: &[ProjectId]) {
        // Dropping or replacing a root also drops its retry history.
        self.0.retain(|pending| {
            !changed.contains(&pending.root.spec().project)
                && started.iter().any(|root| Arc::ptr_eq(root, &pending.root))
        });
        self.0.extend(
            started
                .iter()
                .filter(|root| changed.contains(&root.spec().project))
                .map(|root| Pending {
                    root: root.clone(),
                    retry: None,
                }),
        );
    }

    /// Drop a closing root now, not at the next pass.
    pub(super) fn forget(&mut self, root: &RootId) {
        self.0.retain(|pending| &pending.root.spec().root != root);
    }

    pub(super) fn advance(&mut self, host: &dyn AtlasHost, owner: &HumanId, pass: &mut Pass) {
        let until = Instant::now() + FEED_PASS;
        self.0
            .retain_mut(|pending| pending.advance(host, owner, until, pass));
    }
}

impl Pending {
    fn advance(
        &mut self,
        host: &dyn AtlasHost,
        owner: &HumanId,
        until: Instant,
        pass: &mut Pass,
    ) -> bool {
        if let Some((at, _, _)) = self.retry
            && Instant::now() < at
        {
            pass.schedule(at);
            return true;
        }
        loop {
            match records::chunk(host, owner, &self.root) {
                Ok(records::Fed::Current | records::Fed::Degraded | records::Fed::Unavailable) => {
                    return false;
                }
                Ok(records::Fed::Opening | records::Fed::Waiting) => {
                    // Root preparation or core write settlement wakes the owner.
                    self.retry = None;
                    return true;
                }
                Ok(records::Fed::More) => {
                    self.retry = None;
                    if Instant::now() >= until {
                        pass.schedule(Instant::now() + FEED_AGAIN);
                        return true;
                    }
                }
                Ok(records::Fed::Indexing) => return self.back_off(pass, true),
                Err(error) => {
                    crate::service::report("Code index record feed paused", &error);
                    // A writer busy with its own batch is not a failed feed.
                    let summary = self.root.summary();
                    return self.back_off(pass, summary.is_ok_and(|s| records::busy(&s.state)));
                }
            }
        }
    }

    fn back_off(&mut self, pass: &mut Pass, busy: bool) -> bool {
        self.retry = next_retry(self.retry, busy);
        if let Some((at, _, _)) = self.retry {
            pass.schedule(at);
        }
        self.retry.is_some()
    }
}

/// The next attempt; polling a busy writer backs off without spending failure retries.
fn next_retry(retry: Option<Retry>, busy: bool) -> Option<Retry> {
    let (failures, polls) = retry.map_or((0, 0), |(_, f, p)| (f, p));
    if busy {
        let delay = RETRIES[polls.min(RETRIES.len() - 1)];
        return Some((Instant::now() + delay, failures, polls.saturating_add(1)));
    }
    retry_delay(failures).map(|delay| (Instant::now() + delay, failures + 1, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_busy_writer_keeps_its_feed_queued_while_failures_run_out() {
        let exhaust = |start| RETRIES.iter().fold(start, |r, _| next_retry(r, false));
        assert!(exhaust(None).is_some_and(|r| next_retry(Some(r), false).is_none()));
        let updating = se_types::code::IndexState::Updating {
            pending_files: 1,
            pending_change_batches: 1,
            discovery_complete: true,
        };
        let rebuilding = (0..12).fold(None, |r, _| next_retry(r, records::busy(&updating)));
        assert!(rebuilding.is_some_and(|(at, f, _)| f == 0 && at <= Instant::now() + RETRIES[3]));
        assert!(exhaust(rebuilding).is_some_and(|r| next_retry(Some(r), false).is_none()));
    }
}
