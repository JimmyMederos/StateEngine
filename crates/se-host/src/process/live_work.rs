//! What this coordinator is doing for its agents, and the one moment it can
//! promise to take on nothing more.
use super::*;
use crate::runtime::LiveWork;
use std::sync::atomic::Ordering;

impl LaunchCoordinator {
    /// Everything live here. When that is nothing and `close` is set, launches,
    /// stops and removals are refused from the same moment, so nothing starts
    /// between this answer and the host stop it allows. Closing is final: the
    /// caller must go on to stop this host.
    pub(super) fn live_work(&self, close: bool) -> Result<Vec<LiveWork>> {
        let poisoned = || error("live agent work", "poisoned registry");
        let jobs = self.jobs.0.lock().map_err(|_| poisoned())?;
        let mut live: Vec<_> = jobs
            .values()
            .filter(|job| !job.settled.load(Ordering::Acquire))
            .map(|job| LiveWork::Agent {
                project: job.target.0.clone(),
                agent: job.target.1.clone(),
            })
            .collect();
        live.extend(
            self.orphans
                .lock()
                .map_err(|_| poisoned())?
                .iter()
                .cloned()
                .map(|lifecycle| LiveWork::Unproved { lifecycle }),
        );
        self.controls.while_held(|running| {
            if running > 0 {
                live.push(LiveWork::Requests { count: running });
            }
            if close && live.is_empty() {
                self.stopping.store(true, Ordering::Release);
            }
        })?;
        Ok(live)
    }
}
