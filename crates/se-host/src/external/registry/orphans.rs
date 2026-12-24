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

impl RegistryState {
    /// Have the helpers of an agent without a seat stop at `due`. A time that is
    /// already running only moves closer, so a dropped connection or a restart
    /// never postpones what an Owner's revoke made due at once.
    pub(super) fn orphan(&mut self, key: (ProjectId, AgentId), due: Instant) {
        if !self.active.contains_key(&key) {
            let held = self.orphans.entry(key).or_insert(due);
            *held = due.min(*held);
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
        self.orphan_by(project, agent, false)
    }

    /// Stop what is left of a revoked seat's helpers on the next sweep, asked
    /// for here, because the Owner's own request could not stop them all.
    pub(crate) fn mark_orphan_now(&self, project: &ProjectId, agent: &AgentId) -> Result<()> {
        self.orphan_by(project, agent, true)?;
        self.request_sweep();
        Ok(())
    }

    fn orphan_by(&self, project: &ProjectId, agent: &AgentId, revoked: bool) -> Result<()> {
        if let Some(due) = self.watch.due(revoked) {
            let mut guard = self.state.lock().map_err(|_| poisoned())?;
            guard.orphan((project.clone(), agent.clone()), due);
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{external::lifecycle, runtime::test_support::*};
    use se_store::DirectStore;
    use std::sync::atomic::AtomicUsize;

    const GRACE: Duration = Duration::from_secs(60);

    /// Counts the sweeps `registry` asks for from here on.
    fn watched(registry: &ExternalRegistry) -> Result<Arc<AtomicUsize>> {
        let sweeps = Arc::new(AtomicUsize::new(0));
        let asked = Arc::clone(&sweeps);
        registry.install_watch(SeatWatch {
            grace: GRACE,
            sweep: Box::new(move || {
                asked.fetch_add(1, Ordering::Relaxed);
            }),
        })?;
        Ok(sweeps)
    }

    /// Protects: settling the end of a seat this host holds no lease for queues
    /// its helpers and asks for a sweep. An Owner's revoke makes them due at
    /// once, and no later grace postpones that.
    #[test]
    fn a_seat_without_a_lease_leaves_its_helpers_to_a_sweep() -> Check {
        let project = ProjectId::from_parts(1, [1; 10])?;
        let agent = AgentId::from_parts(1, [2; 10])?;
        let (registry, pending) = (ExternalRegistry::default(), crate::PendingWrites::new(4));
        let sweeps = watched(&registry)?;
        let started = Instant::now();
        for (by_owner, due_at_once) in [(false, false), (true, true), (false, true)] {
            let seat = session::session()?;
            registry.ensure_revoke_identity(&project, &agent, &seat, by_owner)?;
            let asked = sweeps.load(Ordering::Relaxed);
            for _ in 0..2 {
                let removed =
                    registry.settle_pending_revocation(&pending, &project, &agent, &seat, false)?;
                assert!(removed.is_none());
            }
            let due = registry.orphan_due(&project, &agent)?;
            let due = due.ok_or("the ended seat left its helpers to nobody")?;
            assert_eq!(due < started + GRACE, due_at_once, "{by_owner}");
            assert_eq!(sweeps.load(Ordering::Relaxed), asked + 1);
        }
        registry.adopt_orphan(&project, &agent)?;
        let due = registry.orphan_due(&project, &agent)?;
        assert!(due.is_some_and(|due| due < started + GRACE));
        Ok(())
    }

    /// A coordinator whose helpers do not stop in time.
    struct Stuck;
    impl crate::CustodyExecutor for Stuck {
        fn external_seat_revoked<'a>(
            &'a self,
            _: &'a ProjectId,
            _: &'a AgentId,
            _: &'a crate::client::lease::Deadline,
        ) -> crate::HostFuture<'a, ()> {
            Box::pin(async { Err(SeError::invalid("helpers", "helpers that stop")) })
        }
        fn execute<'a>(
            &'a self,
            _: se_core::ports::CustodyPlan,
            _: se_store::Admission,
            _: &'a crate::client::lease::Deadline,
        ) -> crate::HostFuture<'a, se_core::ops::AnyOutput> {
            Box::pin(async { Err(SeError::invalid("fixture", "a revoke only")) })
        }
        fn shutdown<'a>(
            &'a self,
            _: &'a crate::client::lease::Deadline,
        ) -> crate::HostFuture<'a, crate::CustodyShutdown> {
            Box::pin(async { Ok(crate::CustodyShutdown::default()) })
        }
    }

    /// Protects: an Owner's revoke that reports success while helpers still run
    /// leaves them due at once with a sweep asked for, even when the seat's end
    /// was settled earlier and nothing waited for them any more.
    #[test]
    fn a_revoke_that_cannot_stop_the_helpers_leaves_them_due_at_once() -> Check {
        let f = Fixture::new()?;
        seed(&f)?;
        let (mut store, lease) = direct(&f)?;
        let profile = vec![process::default_profile(&f.a)];
        let saved = f.batch(f.owner_project(), Some(request("revoked-seat")?), profile)?;
        store.append(saved, &*lease)?;
        store.close()?;
        drop(lease);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let router = host.router()?;
            let custody = router.execution.custody.set(Arc::new(Stuck));
            custody.map_err(|_| "the fixture host already had a coordinator")?;
            let external = &router.execution.external;
            let pending = &router.execution.pending_writes;
            let sweeps = watched(external)?;
            let seat = session::session()?;
            external.ensure_revoke_identity(&f.project, &f.a, &seat, true)?;
            external.settle_pending_revocation(pending, &f.project, &f.a, &seat, true)?;
            external.clear_orphan(&f.project, &f.a)?;
            let asked = sweeps.load(Ordering::Relaxed);
            let (project, bound) = (f.project.clone(), bound()?);
            let revoked =
                lifecycle::revoke_seat(&router, project, f.a.as_str(), "judge", &bound).await?;
            assert!(revoked.revoked && revoked.session_id == seat);
            let due = external.orphan_due(&f.project, &f.a)?;
            assert!(due.is_some_and(|due| due <= Instant::now()), "{due:?}");
            assert_eq!(sweeps.load(Ordering::Relaxed), asked + 1);
            drop(router);
            release_host(&f, host).await
        })
    }
}
