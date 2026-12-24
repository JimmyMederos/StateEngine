//! Agents whose external seat ended while their helpers may still run, and
//! when those helpers stop. Every change to a seat goes through the registry
//! lock, so a seat that attaches in time always cancels the stop.
use super::*;
use std::sync::OnceLock;

/// What the process coordinator does about a seat that ended.
pub(crate) struct SeatWatch {
    /// How long a dropped seat may take to reconnect before its helpers stop.
    pub grace: Duration,
    /// Runs the coordinator's sweep. Called with no registry lock held.
    pub sweep: Box<dyn Fn() + Send + Sync>,
}

/// The installed watch. A registry without one, as in a host that manages no
/// processes, has no helpers to stop.
#[derive(Default)]
pub(super) struct Watch(OnceLock<SeatWatch>);

pub(super) type Orphans = BTreeMap<(ProjectId, AgentId), Instant>;

impl Watch {
    /// When helpers of a seat ending now are due to stop: at once if its Owner
    /// revoked it, otherwise after the reconnect grace.
    pub(super) fn due(&self, revoked_by_owner: bool) -> Option<Instant> {
        let watch = self.0.get()?;
        let now = Instant::now();
        Some(match revoked_by_owner {
            true => now,
            false => now.checked_add(watch.grace).unwrap_or(now),
        })
    }

    pub(super) fn sweep(&self) {
        if let Some(watch) = self.0.get() {
            (watch.sweep)();
        }
    }
}

impl ExternalRegistry {
    /// Install the coordinator's watch, once, before the host serves.
    pub(crate) fn install_watch(&self, watch: SeatWatch) -> Result<()> {
        self.watch.0.set(watch).map_err(|_| {
            SeError::invalid(
                "external seat watch",
                "one process coordinator installed for this host generation",
            )
        })
    }

    /// Ask for a sweep because an agent's seat or idle time changed.
    pub(crate) fn request_sweep(&self) {
        self.watch.sweep();
    }

    /// The agents in `project` whose helpers are waiting to stop.
    pub(crate) fn orphans(&self, project: &ProjectId) -> Result<Vec<AgentId>> {
        let guard = self.state.lock().map_err(|_| poisoned())?;
        Ok(guard
            .orphans
            .keys()
            .filter(|(owner, _)| owner == project)
            .map(|(_, agent)| agent.clone())
            .collect())
    }

    /// When `agent`'s helpers are due to stop; `None` once a seat attached.
    pub(crate) fn orphan_due(
        &self,
        project: &ProjectId,
        agent: &AgentId,
    ) -> Result<Option<Instant>> {
        let guard = self.state.lock().map_err(|_| poisoned())?;
        Ok(guard
            .orphans
            .get(&(project.clone(), agent.clone()))
            .copied())
    }

    /// Start the reconnect grace of an agent whose seat an exited host lost.
    /// A grace that already runs keeps its time.
    pub(crate) fn adopt_orphan(&self, project: &ProjectId, agent: &AgentId) -> Result<()> {
        let Some(due) = self.watch.due(false) else {
            return Ok(());
        };
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        let key = (project.clone(), agent.clone());
        if !guard.active.contains_key(&key) {
            guard.orphans.entry(key).or_insert(due);
        }
        Ok(())
    }

    /// Forget an agent whose helpers have stopped or never needed to.
    pub(crate) fn clear_orphan(&self, project: &ProjectId, agent: &AgentId) -> Result<()> {
        let mut guard = self.state.lock().map_err(|_| poisoned())?;
        guard.orphans.remove(&(project.clone(), agent.clone()));
        Ok(())
    }
}
