//! What the registry holds that a host stop would end.
use super::*;
use crate::runtime::LiveWork;

impl ExternalRegistry {
    /// Every live seat and pending claim, and every agent whose seat is being
    /// approved, revoked or settled now: a claim is consumed before its lease
    /// is recorded, and only that agent's lock shows the step between.
    pub(crate) fn live_work(&self, now_us: i64) -> Result<Vec<LiveWork>> {
        let mut state = self.state.lock().map_err(|_| poisoned())?;
        prune_expired(&mut state);
        let seats = state
            .active
            .values()
            .filter(|lease| lease.reconcile_required || lease.expires_at_us > now_us)
            .map(|lease| LiveWork::ExternalSeat {
                project: lease.project_id.clone(),
                agent: lease.agent_id.clone(),
            });
        let claims = state.pending.values().map(|claim| LiveWork::PendingClaim {
            project: claim.project_id.clone(),
            agent: claim.agent_id.clone(),
            claim: claim.claim_id.clone(),
        });
        let mut live: Vec<_> = seats.chain(claims).collect();
        let changing = state
            .agent_locks
            .iter()
            .filter(|(key, lock)| !state.active.contains_key(key) && lock.try_lock().is_err())
            .map(|((project, agent), _)| LiveWork::SeatChange {
                project: project.clone(),
                agent: agent.clone(),
            });
        live.extend(changing);
        Ok(live)
    }
}
