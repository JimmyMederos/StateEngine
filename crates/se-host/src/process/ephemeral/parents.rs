//! Helpers stop when their parent is gone: at once when its session ends or
//! its Owner revokes its external seat, and after a reconnect grace when the
//! seat's bridge dropped. The TTL sweep keeps that grace, so nothing runs
//! while no seat is waiting.
use super::*;
use crate::external::{SeatWatch, lifecycle};
use se_core::ops::agent_stop::{AgentStopResult, DESCENDANTS_NOTE};
use se_store::SessionSurface;
use se_types::{Detail, SeError, details};
use std::{collections::BTreeSet, time::Instant};

const CASCADE_BUDGET: Duration = Duration::from_secs(15);

/// Temporary agents that outlived the parent that was to end them.
#[derive(Clone, Debug, Default)]
pub(in crate::process) struct HelpersLeft {
    running: Vec<AgentId>,
    /// Why nothing can be said about them, when they could not be read.
    unread: Option<String>,
}

impl HelpersLeft {
    fn unread(error: SeError) -> Self {
        Self {
            running: Vec::new(),
            unread: Some(error.to_string()),
        }
    }
}

/// What an agent's own sessions say about whether its helpers keep a parent.
enum Presence {
    Live,
    /// Its newest session was an external seat, and that seat has ended.
    SeatEnded,
    Away,
}

impl LaunchCoordinator {
    /// Run the sweep whenever an external seat ends.
    pub(in crate::process) fn watch_external_seats(self: &Arc<Self>) -> Result<()> {
        let coordinator = Arc::downgrade(self);
        self.capability_admission.external.install_watch(SeatWatch {
            grace: Duration::from_millis(u64::from(
                self.options
                    .parent_grace_ms
                    .unwrap_or(ProcessOptions::DEFAULT_PARENT_GRACE_MS),
            )),
            sweep: Box::new(move || {
                if let Some(coordinator) = coordinator.upgrade() {
                    coordinator.arm_ephemeral_ttl(Duration::ZERO);
                }
            }),
        })
    }

    /// When a non-owner agent's session ends (outside host shutdown), stop its
    /// active ephemeral descendants at every level, all at once, so each
    /// helper's own `SessionEnded` path finishes without retiring live helpers
    /// mid-task during `se down`. The whole subtree shares this one budget and
    /// costs about one grace window, however deep it is.
    /// Never propagates errors, so `retire_files` and native release always
    /// keep enough budget to settle the parent; the helpers it could not end
    /// are returned for the parent's own stop receipt.
    pub(in crate::process) async fn cascade_parent_ended(
        &self,
        project: &ProjectId,
        parent: &AgentId,
        parent_lifecycle: &LifecycleId,
        deadline: &Deadline,
    ) -> HelpersLeft {
        if self.stopping.load(Ordering::Acquire) {
            return HelpersLeft::default();
        }
        let bound = match cascade_budget(deadline) {
            Ok(bound) => bound,
            Err(error) => return HelpersLeft::unread(error),
        };
        let active = match self.all_active_ephemeral_agents(project, &bound).await {
            Ok(active) => active,
            Err(error) => {
                self.capability_admission.external.request_sweep();
                return HelpersLeft::unread(error);
            }
        };
        // A managed session holds a temporary external agent's idle time too.
        if active
            .iter()
            .any(|record| record.idle_ttl && &record.agent == parent)
        {
            self.capability_admission.external.request_sweep();
        }
        let helpers = descendants(active, parent);
        HelpersLeft {
            running: self
                .stop_helpers(project, &helpers, Some(parent_lifecycle), &bound)
                .await,
            unread: None,
        }
    }

    /// Name on a stopped parent's receipt each temporary descendant that its
    /// end did not stop and that still runs now.
    pub(in crate::process) async fn report_helpers_left(
        &self,
        project: &ProjectId,
        left: &HelpersLeft,
        row: &mut AgentStopResult,
        deadline: &Deadline,
    ) {
        if let Some(reason) = &left.unread {
            cold_stop::note(
                &mut row.witness.detail,
                &format!("{DESCENDANTS_NOTE}could not be checked: {reason}"),
            );
        }
        let running: Vec<_> = left
            .running
            .iter()
            // An unreadable registry proves no exit, so the helper stays named.
            .filter(|helper| self.is_running(project, helper).unwrap_or(true))
            .cloned()
            .collect();
        if running.is_empty() {
            return;
        }
        let unnamed = running.clone();
        let named = self
            .store
            .read(self.owner_project_admission(project), deadline, move |cx| {
                running
                    .iter()
                    .map(|helper| se_core::ops::receipt::named_agent(cx.read, helper))
                    .collect::<Result<Vec<_>>>()
            })
            .await;
        // The IDs are the fact; a failed name read must not drop them.
        row.remaining_descendants = named.unwrap_or_else(|_| {
            unnamed
                .into_iter()
                .map(|id| se_types::Named {
                    name: id.to_string(),
                    id,
                })
                .collect()
        });
        let names: Vec<_> = row
            .remaining_descendants
            .iter()
            .map(|helper| format!("{} ({})", helper.name, helper.id))
            .collect();
        cold_stop::note(
            &mut row.witness.detail,
            &format!("{DESCENDANTS_NOTE}still run: {}", names.join(", ")),
        );
    }

    /// Stop every helper at once, and return those that could not be stopped.
    async fn stop_helpers(
        &self,
        project: &ProjectId,
        helpers: &[EphemeralAgentRecord],
        parent_lifecycle: Option<&LifecycleId>,
        deadline: &Deadline,
    ) -> Vec<AgentId> {
        let stops = helpers.iter().map(|child| async {
            let stopped = self
                .stop_ephemeral_jobs(
                    project,
                    &child.agent,
                    parent_lifecycle,
                    owned::OneShotExit::ParentEnded,
                    deadline,
                )
                .await;
            if let Err(failure) = &stopped {
                diagnostic!(
                    "Parent-ended cascade could not stop ephemeral child {}: {}",
                    child.agent,
                    failure.body
                );
            }
            stopped.is_err().then(|| child.agent.clone())
        });
        futures_util::future::join_all(stops)
            .await
            .into_iter()
            .flatten()
            .collect()
    }

    /// Stop the helpers of an external agent whose seat is not coming back.
    /// The caller holds its seat lock, so no new seat attaches meanwhile. On
    /// failure the registry keeps the agent, and a later sweep tries again.
    pub(in crate::process) async fn stop_external_helpers(
        &self,
        project: &ProjectId,
        parent: &AgentId,
        deadline: &Deadline,
    ) -> Result<()> {
        // A stopping host ends every helper itself.
        if self.stopping.load(Ordering::Acquire) {
            return Ok(());
        }
        let bound = cascade_budget(deadline)?;
        let active = self.all_active_ephemeral_agents(project, &bound).await?;
        let helpers = descendants(active, parent);
        let left = self.stop_helpers(project, &helpers, None, &bound).await;
        if !left.is_empty() {
            return Err(error(
                "external parent cascade",
                format!("not every temporary helper of external agent {parent} stopped"),
            ));
        }
        self.capability_admission
            .external
            .clear_orphan(project, parent)
    }

    /// Refuse a launch, just before its process starts, when the calling
    /// session ended after the launch was admitted: that ending has already
    /// looked for helpers to stop, and nothing would stop this one.
    pub(in crate::process) async fn require_calling_seat(
        &self,
        target: &AgentId,
        admission: &Admission,
        deadline: &Deadline,
    ) -> Result<()> {
        let (Actor::Agent(caller), Some(session), Scope::Project(project)) =
            (&admission.actor, &admission.session, &admission.scope)
        else {
            return Ok(());
        };
        // An agent that replaces its own session has ended it on purpose.
        if caller == target
            || lifecycle::session_is_active_on_store(
                &self.store,
                &self.human,
                project,
                session,
                deadline,
            )
            .await?
        {
            return Ok(());
        }
        Err(SeError::new(Detail::StateConflict(details::StateConflict {
            subject: "calling session".into(),
            reason: format!(
                "session {session} ended or was revoked before agent {target} started, so it was not started"
            ),
            next_step: "Reconnect or relaunch the calling agent, then start the work again with a new key.".into(),
            stop_conflict: None,
        })))
    }

    /// Close a temporary external agent for good: revoke its live seat, then
    /// stop its helpers. The guard keeps new seats out until the caller has
    /// retired the agent. Also names the session of a live seat it revoked.
    pub(in crate::process) async fn close_external_agent(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        deadline: &Deadline,
    ) -> Result<(tokio::sync::OwnedMutexGuard<()>, Option<SessionId>)> {
        let seat = self.lock_seat(project, agent, deadline).await?;
        let revoked = lifecycle::revoke_live_seat(
            &self.store,
            &self.capability_admission.external,
            &self.human,
            (project, agent),
            se_core::external_seat::TAKEN_BACK,
            deadline,
        )
        .await?;
        if let Some(warning) = revoked.as_ref().and_then(|r| r.observer_warning.as_ref()) {
            diagnostic!("External seat of {agent} revoked with observer warning: {warning}");
        }
        self.stop_external_helpers(project, agent, deadline).await?;
        Ok((seat, revoked.map(|revoked| revoked.session_id)))
    }

    /// Retire a temporary external agent whose idle lifetime has run out.
    pub(super) async fn expire_idle_external(
        &self,
        project: &ProjectId,
        child: EphemeralAgentRecord,
        deadline: &Deadline,
    ) -> Result<()> {
        let _seat = self.lock_seat(project, &child.agent, deadline).await?;
        // A seat approved since the sweep listed this agent restarted its idle
        // time, and that seat's end asks for its own sweep.
        let still_idle = self
            .all_active_ephemeral_agents(project, deadline)
            .await?
            .iter()
            .any(|now| now.agent == child.agent && now.lifetime_from_us == child.lifetime_from_us);
        if !still_idle {
            return Ok(());
        }
        self.stop_external_helpers(project, &child.agent, deadline)
            .await?;
        self.expire_ephemeral_agent(project, child, deadline).await
    }

    /// Retry seats whose end could not be recorded when they dropped. One that
    /// only a host restart can settle is left alone.
    pub(super) async fn settle_failed_seats(&self, now_us: i64, deadline: &Deadline) -> Result<()> {
        let external = &self.capability_admission.external;
        for lease in external.expired_leases(None, now_us)? {
            if !lease.approval_observer_lost {
                self.settle_seat(&lease.project_id, &lease.agent_id, deadline)
                    .await?;
            }
        }
        Ok(())
    }

    /// A host that exited recorded no end for the seats it held. Record it now,
    /// so idle time counts from a stored fact, and give the agents that lost a
    /// seat the same grace a dropped bridge gets. Says whether anything changed.
    pub(super) async fn adopt_seatless_parents(
        &self,
        project: &ProjectId,
        active: &[EphemeralAgentRecord],
        deadline: &Deadline,
    ) -> Result<bool> {
        let helpers: BTreeSet<_> = active
            .iter()
            .filter(|record| !record.idle_ttl)
            .map(|record| &record.agent)
            .collect();
        let roots: BTreeSet<_> = active
            .iter()
            .filter_map(|record| match &record.created_by {
                _ if record.idle_ttl => Some(&record.agent),
                Some(Actor::Agent(parent)) if !helpers.contains(parent) => Some(parent),
                Some(
                    Actor::Agent(_)
                    | Actor::Human(_)
                    | Actor::Guest
                    | Actor::Remote(_)
                    | Actor::Chief(_),
                )
                | None => None,
            })
            .collect();
        let mut changed = false;
        for root in roots {
            changed |= self.settle_seat(project, root, deadline).await?;
            if matches!(
                self.presence(project, root, deadline).await?,
                Presence::SeatEnded
            ) {
                self.capability_admission
                    .external
                    .adopt_orphan(project, root)?;
            }
        }
        Ok(changed)
    }

    /// Stop the helpers of each external agent whose grace has run out, and
    /// return how long until the next one's does.
    pub(super) async fn sweep_orphans(
        &self,
        project: &ProjectId,
        deadline: &Deadline,
    ) -> Result<Option<Duration>> {
        let (mut next, mut first_failure) = (None, None);
        for parent in self.capability_admission.external.orphans(project)? {
            match self.settle_orphan(project, &parent, deadline).await {
                Ok(wait) => next = sooner(next, wait),
                Err(failure) => {
                    first_failure.get_or_insert(failure);
                }
            }
        }
        first_failure.map_or(Ok(next), Err)
    }

    async fn settle_orphan(
        &self,
        project: &ProjectId,
        parent: &AgentId,
        deadline: &Deadline,
    ) -> Result<Option<Duration>> {
        let external = &self.capability_admission.external;
        let _seat = self.lock_seat(project, parent, deadline).await?;
        let Some(due) = external.orphan_due(project, parent)? else {
            return Ok(None);
        };
        let active = self.all_active_ephemeral_agents(project, deadline).await?;
        if !self.any_running(project, &descendants(active, parent))?
            || matches!(
                self.presence(project, parent, deadline).await?,
                Presence::Live
            )
        {
            external.clear_orphan(project, parent)?;
            return Ok(None);
        }
        let wait = due.saturating_duration_since(Instant::now());
        if !wait.is_zero() {
            return Ok(Some(wait));
        }
        self.stop_external_helpers(project, parent, deadline)
            .await?;
        Ok(None)
    }

    /// Whether any of these helpers still has a lifecycle in this host. One
    /// whose launch has only started counts.
    fn any_running(&self, project: &ProjectId, helpers: &[EphemeralAgentRecord]) -> Result<bool> {
        let helpers: BTreeSet<_> = helpers.iter().map(|record| &record.agent).collect();
        self.has_unsettled_job(project, |agent| helpers.contains(agent))
    }

    fn is_running(&self, project: &ProjectId, helper: &AgentId) -> Result<bool> {
        self.has_unsettled_job(project, |agent| agent == helper)
    }

    fn has_unsettled_job(
        &self,
        project: &ProjectId,
        wanted: impl Fn(&AgentId) -> bool,
    ) -> Result<bool> {
        Ok(self
            .jobs
            .0
            .lock()
            .map_err(|_| error("external parent cascade", "launch registry is poisoned"))?
            .values()
            .any(|job| {
                !job.settled.load(Ordering::Acquire)
                    && &job.target.0 == project
                    && wanted(&job.target.1)
            }))
    }

    async fn presence(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        deadline: &Deadline,
    ) -> Result<Presence> {
        let target = agent.clone();
        self.store
            .read(self.owner_project_admission(project), deadline, move |cx| {
                let control = se_core::scope::require_present(
                    cx.read
                        .control_target(target)
                        .map_err(|e| store_error(&e))?,
                    "parent agent",
                    "Restore this agent's record before its helpers are settled.",
                )?;
                if !control.sessions.is_empty() {
                    return Ok(Presence::Live);
                }
                let Read::Present { value: latest } = control.latest_session else {
                    return Ok(Presence::Away);
                };
                let prepared = latest.original.as_deref().unwrap_or(&latest.current);
                let external = matches!(
                    prepared.body,
                    EventBody::SessionPrepared {
                        surface: Some(SessionSurface::External),
                        ..
                    }
                );
                Ok(match external {
                    true => Presence::SeatEnded,
                    false => Presence::Away,
                })
            })
            .await
    }

    async fn settle_seat(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        deadline: &Deadline,
    ) -> Result<bool> {
        lifecycle::reconcile_external_for_launch_on_store(
            &self.store,
            &self.capability_admission.external,
            &self.human,
            project,
            agent,
            deadline,
            None,
        )
        .await
    }

    async fn lock_seat(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        deadline: &Deadline,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>> {
        let lock = self
            .capability_admission
            .external
            .agent_lock(project, agent)?;
        crate::runtime::pool::within(deadline, lock.lock_owned()).await
    }
}

/// At most half of the caller's remaining time, so it can still settle itself.
fn cascade_budget(deadline: &Deadline) -> Result<Deadline> {
    let share = deadline.remaining()? / 2;
    deadline.stage(share.min(CASCADE_BUDGET))
}

/// `parent`'s temporary descendants among `active`, at most
/// `MAX_DELEGATION_DEPTH` levels down.
fn descendants(active: Vec<EphemeralAgentRecord>, parent: &AgentId) -> Vec<EphemeralAgentRecord> {
    let mut rest = active;
    let (mut above, mut levels) = (vec![Actor::Agent(parent.clone())], Vec::new());
    while !above.is_empty() && levels.len() < se_store::MAX_DELEGATION_DEPTH as usize {
        let (level, others): (Vec<_>, Vec<_>) = rest.into_iter().partition(|record| {
            record
                .created_by
                .as_ref()
                .is_some_and(|by| above.contains(by))
        });
        rest = others;
        above = level
            .iter()
            .map(|record| Actor::Agent(record.agent.clone()))
            .collect();
        levels.push(level);
    }
    levels.into_iter().flatten().collect()
}
