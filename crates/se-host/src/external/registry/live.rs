//! What the registry holds that a host stop would end, and the one moment it
//! can promise to take on nothing more.
use super::*;
use crate::runtime::LiveWork;

impl RegistryState {
    pub(super) fn agent_lock(
        &mut self,
        project: &ProjectId,
        agent: &AgentId,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let locks = &mut self.agent_locks;
        locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        Arc::clone(locks.entry((project.clone(), agent.clone())).or_default())
    }

    pub(super) fn require_open(&self) -> Result<()> {
        if !self.closing {
            return Ok(());
        }
        Err(SeError::new(se_types::Detail::StateConflict(
            se_types::details::StateConflict {
                subject: "external seat".into(),
                reason: "this host is stopping, so it takes no new claim or seat".into(),
                next_step: "Wait a few seconds, start a host with `se up` if none runs, then connect the bridge again.".into(),
            },
        ))
        .with_committed(se_types::ErrorCommitted::No))
    }

    /// Every live seat and pending claim, and every agent whose seat is being
    /// approved, revoked or settled: a claim is consumed before its lease is
    /// recorded, and only that agent's lock shows the step between. A
    /// revocation without a proved outcome stays until it is settled.
    fn live_work(&self, now_us: i64) -> Vec<LiveWork> {
        let seated =
            |lease: &&ActiveLease| lease.cleanup_reason.is_some() || lease.expires_at_us > now_us;
        let seats = self
            .active
            .values()
            .filter(seated)
            .map(|lease| LiveWork::ExternalSeat {
                project: lease.project_id.clone(),
                agent: lease.agent_id.clone(),
            });
        let claims = self.pending.values().map(|claim| LiveWork::PendingClaim {
            project: claim.project_id.clone(),
            agent: claim.agent_id.clone(),
            claim: claim.claim_id.clone(),
        });
        let held = self
            .agent_locks
            .iter()
            .filter_map(|(key, lock)| lock.try_lock().err().map(|_| key.clone()));
        let revoking = self
            .pending_revocations
            .values()
            .map(|revocation| (revocation.project_id.clone(), revocation.agent_id.clone()));
        let changing = held
            .chain(revoking)
            .filter(|key| self.active.get(key).filter(seated).is_none())
            .map(|(project, agent)| LiveWork::SeatChange { project, agent });
        seats.chain(claims).chain(changing).collect()
    }
}

impl ExternalRegistry {
    /// Everything live here. When that is nothing, new claims and seats are
    /// refused from the same moment, until [`Self::reopen`].
    pub(crate) fn close_if_idle(&self, now_us: i64) -> Result<Vec<LiveWork>> {
        let mut state = self.state.lock().map_err(|_| poisoned())?;
        prune_expired(&mut state);
        let live = state.live_work(now_us);
        if live.is_empty() {
            state.closing = true;
        }
        Ok(live)
    }

    /// Take claims and seats again: the host that closed goes on after all.
    pub(crate) fn reopen(&self) -> Result<()> {
        self.state.lock().map_err(|_| poisoned())?.closing = false;
        Ok(())
    }
}
