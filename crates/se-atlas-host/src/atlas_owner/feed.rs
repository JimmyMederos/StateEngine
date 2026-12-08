//! Per-worktree record feed scheduling. A stalled writer cannot borrow the
//! short continuation delay of another writer that is making progress.
use super::{AtlasHost, FEED_AGAIN, FEED_PASS, HumanId, Pass, ProjectId, Root, records};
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

struct Pending {
    root: Arc<Root>,
    retry: Option<(Instant, usize)>,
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
        if let Some((at, _)) = self.retry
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
                Err(error) => {
                    super::report("Code index record feed paused", &error);
                    let attempt = self.retry.map_or(0, |(_, attempt)| attempt + 1);
                    self.retry =
                        retry_delay(attempt).map(|delay| (Instant::now() + delay, attempt));
                    if let Some((at, _)) = self.retry {
                        pass.schedule(at);
                    }
                    return self.retry.is_some();
                }
            }
        }
    }
}
