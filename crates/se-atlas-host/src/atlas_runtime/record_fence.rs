//! Core writes fence record-cache freshness before entering the writer queue.
use se_types::{Result, SeError};
#[cfg(any(feature = "listener", test))]
use std::sync::Arc;
use std::sync::Mutex;

/// Worktree feeds certified current at once; a project with many worktrees
/// must not evict one certification by making another.
const MAX_CURRENT: usize = 64;

#[derive(Default)]
struct State {
    serial: u64,
    pending: u32,
    current: Vec<(RecordFeedScope, u64)>,
    #[cfg(feature = "listener")]
    interests: Vec<se_types::ProjectId>,
    #[cfg(all(
        feature = "listener",
        any(target_os = "linux", target_os = "macos", windows)
    ))]
    activity: Activity,
}
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
#[derive(Default)]
pub(crate) struct Activity {
    pub projects: Vec<se_types::ProjectId>,
    /// Lost or registry-wide activity: every project may be behind.
    pub overflow: bool,
    pub registry_changed: bool,
}
/// Each worktree and each replacement epoch owns a different rebuildable feed.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordFeedScope {
    pub project: se_types::ProjectId,
    pub root: se_types::code::RootId,
    pub epoch: se_types::code::CacheEpoch,
}
#[derive(Default)]
pub struct RecordFeedFence {
    state: Mutex<State>,
    #[cfg(feature = "listener")]
    changed: tokio::sync::Notify,
}
/// Capture before opening the authoritative query/feed snapshot. A token from
/// an older snapshot cannot certify a newer feed after a concurrent core write.
#[derive(Clone, Copy)]
pub struct RecordFeedTicket(u64);
#[cfg(any(feature = "listener", test))]
pub struct RecordFeedWrite {
    fence: Arc<RecordFeedFence>,
    release: bool,
}
#[cfg(any(feature = "listener", test))]
impl RecordFeedWrite {
    /// An unknown commit outcome holds freshness false for this owner lifetime.
    pub fn uncertain(mut self) {
        self.release = false;
    }
}
impl RecordFeedFence {
    #[cfg(feature = "listener")]
    pub async fn changed(&self) {
        self.changed.notified().await;
    }
    #[cfg(feature = "listener")]
    pub fn interests(&self) -> Result<Vec<se_types::ProjectId>> {
        Ok(self.lock()?.interests.clone())
    }
    #[cfg(feature = "listener")]
    pub fn before_scoped_write(
        self: &Arc<Self>,
        scope: &se_store::Scope,
    ) -> Result<RecordFeedWrite> {
        let project = match scope {
            se_store::Scope::Project(project) => Some(project),
            se_store::Scope::Registry => None,
        };
        let guard = self.before_write(project)?;
        if let Some(project) = project {
            self.interest(project)?;
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let activity = &mut self.lock()?.activity;
            match project {
                Some(project) if activity.projects.contains(project) => {}
                Some(project) if activity.projects.len() < 64 => {
                    activity.projects.push(project.clone());
                }
                Some(_) | None => activity.overflow = true,
            }
            activity.registry_changed |= project.is_none();
        }
        Ok(guard)
    }
    /// Drain only settled authoritative activity. The source owner performs
    /// all cache/queue IO in its background work; core writers only set bounded
    /// hints. Overflow requests a paged catalogue pass instead of dropping work.
    #[cfg(all(
        feature = "listener",
        any(target_os = "linux", target_os = "macos", windows)
    ))]
    pub(crate) fn take_activity(&self) -> Result<Option<Activity>> {
        let mut state = self.lock()?;
        if state.pending != 0 {
            return Ok(None);
        }
        Ok(Some(std::mem::take(&mut state.activity)))
    }
    /// Bounded owner interest is not an authoritative write or freshness fence.
    /// Repeated reads of the most recent project do not restart maintenance.
    #[cfg(feature = "listener")]
    pub(crate) fn interest(&self, project: &se_types::ProjectId) -> Result<()> {
        let mut state = self.lock()?;
        if state.interests.last() == Some(project) {
            return Ok(());
        }
        state.interests.retain(|p| p != project);
        if state.interests.len() == 2 {
            state.interests.remove(0);
        }
        state.interests.push(project.clone());
        drop(state);
        self.wake_owner();
        Ok(())
    }
    #[cfg(feature = "listener")]
    pub(crate) fn wake_owner(&self) {
        self.changed.notify_one();
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| {
            SeError::invalid(
                "Atlas record feed",
                "an unpoisoned owner fence; freshness is unknown",
            )
        })
    }
    pub fn ticket(&self) -> Result<Option<RecordFeedTicket>> {
        let state = self.lock()?;
        Ok((state.pending == 0).then_some(RecordFeedTicket(state.serial)))
    }
    /// Call only after the feed transaction from this token's core snapshot
    /// committed. False means a write intervened; retain RecordFeedLag.
    pub fn mark_current(&self, scope: RecordFeedScope, ticket: RecordFeedTicket) -> Result<bool> {
        let mut state = self.lock()?;
        let valid = state.pending == 0 && state.serial == ticket.0;
        if valid {
            state
                .current
                .retain(|(old, _)| old.project != scope.project || old.root != scope.root);
            if state.current.len() == MAX_CURRENT {
                state.current.remove(0);
            }
            state.current.push((scope, ticket.0));
        }
        Ok(valid)
    }
    pub fn is_current(
        &self,
        scope: &RecordFeedScope,
        ticket: Option<RecordFeedTicket>,
    ) -> Result<bool> {
        let state = self.lock()?;
        // A write to this scope's project drops its claim, so a claim no newer
        // than the ticket's snapshot is still current for that snapshot.
        Ok(ticket.is_some_and(|ticket| {
            state.pending == 0
                && state
                    .current
                    .iter()
                    .any(|(root, serial)| root == scope && *serial <= ticket.0)
        }))
    }
    /// Whether this root's feed, at its summary's store epoch, is current for `ticket`.
    pub fn is_root_current(
        &self,
        project: &se_types::ProjectId,
        summary: &se_types::code::IndexSummary,
        ticket: Option<RecordFeedTicket>,
    ) -> Result<bool> {
        let Some(epoch) = &summary.epoch else {
            return Ok(false);
        };
        let scope = RecordFeedScope {
            project: project.clone(),
            root: summary.root.clone(),
            epoch: epoch.clone(),
        };
        self.is_current(&scope, ticket)
    }
    /// Withdraw the written project's claims, or every claim for a registry write.
    #[cfg(any(feature = "listener", test))]
    pub fn before_write(
        self: &Arc<Self>,
        project: Option<&se_types::ProjectId>,
    ) -> Result<RecordFeedWrite> {
        let mut state = self.lock()?;
        state
            .current
            .retain(|(scope, _)| project.is_some_and(|project| scope.project != *project));
        let serial = state.serial.checked_add(1).ok_or_else(|| {
            SeError::invalid(
                "Atlas record feed serial",
                "a new owner after serial exhaustion",
            )
        })?;
        let pending = state.pending.checked_add(1).ok_or_else(|| {
            SeError::invalid("Atlas record feed writers", "bounded pending writes")
        })?;
        state.serial = serial;
        state.pending = pending;
        Ok(RecordFeedWrite {
            fence: Arc::clone(self),
            release: true,
        })
    }
}
#[cfg(any(feature = "listener", test))]
impl Drop for RecordFeedWrite {
    fn drop(&mut self) {
        // Poison remains a refusal on subsequent observations. Never restore an
        // earlier current claim, even when the write failed or was abandoned.
        if self.release
            && let Ok(mut state) = self.fence.state.lock()
        {
            state.pending -= 1;
        }
        // One coalesced event remains pending when no waiter is armed. A
        // cancelled request's retained completion observer still wakes the owner.
        #[cfg(feature = "listener")]
        self.fence.changed.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn outstanding_and_intervening_writes_refuse_freshness() -> Result<()> {
        let fence = Arc::new(RecordFeedFence::default());
        let scope = RecordFeedScope {
            project: se_types::ProjectId::from_parts(1, [1; 10])?,
            root: se_types::code::RootId::from_parts(1, [2; 10])?,
            epoch: se_types::code::CacheEpoch::from_parts(1, [3; 10])?,
        };
        let mut second = scope.clone();
        second.root = se_types::code::RootId::from_parts(1, [4; 10])?;
        let initial = fence
            .ticket()?
            .ok_or_else(|| SeError::invalid("test fence", "no writer"))?;
        assert!(!fence.is_current(&scope, Some(initial))?);
        assert!(fence.mark_current(scope.clone(), initial)?);
        assert!(!fence.is_current(&second, Some(initial))?);
        assert!(fence.mark_current(second.clone(), initial)?);
        let mut replacement = scope.clone();
        replacement.epoch = se_types::code::CacheEpoch::from_parts(1, [5; 10])?;
        assert!(!fence.is_current(&replacement, Some(initial))?);
        let write = fence.before_write(None)?;
        assert!(!fence.is_current(&scope, Some(initial))?);
        assert!(!fence.is_current(&second, Some(initial))?);
        assert!(fence.ticket()?.is_none());
        assert!(!fence.mark_current(scope.clone(), initial)?);
        drop(write);
        assert!(!fence.mark_current(scope.clone(), initial)?);
        let fresh = fence
            .ticket()?
            .ok_or_else(|| SeError::invalid("test fence", "writer settled"))?;
        assert!(!fence.is_current(&scope, Some(fresh))?);
        assert!(fence.mark_current(scope.clone(), fresh)?);
        assert!(fence.is_current(&scope, Some(fresh))?);
        fence.before_write(None)?.uncertain();
        assert!(fence.ticket()?.is_none());
        assert!(!fence.mark_current(scope, fresh)?);
        Ok(())
    }
}
