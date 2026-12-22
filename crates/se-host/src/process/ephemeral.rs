//! Host-owned cascade stop and TTL expiry sweeps for ephemeral agents.
use super::*;
use crate::client::lease::Deadline;
use se_core::{ops::process_commit, store_error::store_error};
use se_repository::managed_worktree::Cleanup;
use se_store::{
    Actor, Admission, EphemeralAgentRecord, EventBody, RetirementReason, Scope, Snapshot,
};
use se_types::{AgentId, LifecycleId, ProjectId, Read, Result, SessionId};
use std::{sync::atomic::Ordering, time::Duration};

pub(super) const SWEEP_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const PAGE_SIZE: u32 = 100;

/// Single deadline-driven TTL sweep. The generation prevents disarming when
/// a new TTL child registers during a sweep.
struct TtlTimerState {
    next_deadline: Option<tokio::time::Instant>,
    generation: u64,
    task: tokio::task::JoinSet<()>,
}

pub(super) struct TtlTimer {
    state: std::sync::Mutex<TtlTimerState>,
    wake: Arc<tokio::sync::Notify>,
}

impl TtlTimer {
    pub(super) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(TtlTimerState {
                next_deadline: None,
                generation: 0,
                task: tokio::task::JoinSet::new(),
            }),
            wake: Arc::new(tokio::sync::Notify::new()),
        }
    }
    pub(super) fn wake_for_shutdown(&self) {
        self.wake.notify_one();
    }

    pub(super) async fn join(&self, deadline: &Deadline) -> Result<()> {
        use std::task::{Poll, ready};
        crate::runtime::pool::within(
            deadline,
            std::future::poll_fn(|cx| {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| error("TTL timer", "poisoned"))?;
                while let Some(joined) = ready!(state.task.poll_join_next(cx)) {
                    joined.map_err(|failure| error("ephemeral TTL shutdown", failure))?;
                }
                Poll::Ready(Ok(()))
            }),
        )
        .await?
    }
}

/// What stopping a temporary agent's running work did.
#[derive(Default)]
pub(super) struct StoppedJobs {
    pub any: bool,
    /// Its worktree, as a completion committed by this stop reported it.
    pub worktree: Option<se_core::ops::delegate::DelegateWorktreeReport>,
}

impl LaunchCoordinator {
    /// Arm or shorten the host's single deadline-driven TTL sweeper.
    /// Spawns a background task only when none is currently active; if a timer
    /// is already sleeping or sweeping, bumps `generation`, records the
    /// earliest deadline, and notifies the waiter.
    pub(super) fn arm_ephemeral_ttl(self: &Arc<Self>, delay: Duration) {
        let Ok(mut state) = self.ephemeral_ttl.state.lock() else {
            return;
        };
        if self.stopping.load(Ordering::Acquire) {
            return;
        }
        let target = tokio::time::Instant::now() + delay;
        state.generation = state.generation.wrapping_add(1);
        if let Some(existing) = state.next_deadline {
            state.next_deadline = Some(existing.min(target));
            self.ephemeral_ttl.wake.notify_one();
        } else {
            state.next_deadline = Some(target);
            let finished: Vec<_> = std::iter::from_fn(|| state.task.try_join_next()).collect();
            state.task.spawn(run_ephemeral_ttl_loop(
                Arc::downgrade(self),
                Arc::clone(&self.ephemeral_ttl.wake),
            ));
            drop(state);
            for failure in finished.into_iter().filter_map(std::result::Result::err) {
                diagnostic!("Ephemeral TTL task failed: {failure}");
            }
        }
    }

    /// When a non-owner agent's session ends (outside host shutdown), stop its
    /// active ephemeral descendants at every level, all at once, so each
    /// helper's own `SessionEnded` path finishes without retiring live helpers
    /// mid-task during `se down`. The whole subtree shares this one budget and
    /// costs about one grace window, however deep it is.
    /// Caps cascade work at half of the parent's remaining stop budget (at most
    /// 15s) and never propagates errors, so `retire_files` and native release
    /// always keep enough budget to settle the parent.
    pub(super) async fn cascade_parent_ended(
        &self,
        project: &ProjectId,
        parent: &AgentId,
        parent_lifecycle: &LifecycleId,
        deadline: &Deadline,
    ) {
        if self.stopping.load(Ordering::Acquire) {
            return;
        }
        let Ok(remaining) = deadline.remaining() else {
            return;
        };
        let cap = (remaining / 2).min(Duration::from_secs(15));
        if cap.is_zero() {
            return;
        }
        let Ok(bound) = deadline.stage(cap) else {
            return;
        };
        let Ok(children) = self.all_active_ephemeral_agents(project, &bound).await else {
            return;
        };
        let below = descendants(children, Actor::Agent(parent.clone()));
        let stops = below.iter().map(|child| async {
            let stopped = self
                .stop_ephemeral_jobs(
                    project,
                    &child.agent,
                    Some(parent_lifecycle),
                    owned::OneShotExit::ParentEnded,
                    &bound,
                )
                .await;
            if let Err(failure) = stopped {
                diagnostic!(
                    "Parent-ended cascade could not stop ephemeral child {}: {}",
                    child.agent,
                    failure.body
                );
            }
        });
        futures_util::future::join_all(stops).await;
    }

    /// Startup and deadline-driven sweep: stop and retire ephemeral agents whose
    /// TTL has elapsed, returning the earliest remaining wait duration among any
    /// still-active TTL agents (or `None` when none remain). Paginates all
    /// projects and matching agents, isolates per-project errors, and never
    /// retires an agent with unwitnessed live work.
    pub(super) async fn sweep_ephemeral_expired(
        &self,
        deadline: &Deadline,
    ) -> Result<Option<Duration>> {
        if self.stopping.load(Ordering::Acquire) {
            return Ok(None);
        }
        let now_us = crate::runtime::start::now_unix_micros()?;
        let projects = self.all_active_projects(deadline).await?;
        let mut first_failure = None;
        let mut next_delay: Option<Duration> = None;
        for project in projects {
            if self.stopping.load(Ordering::Acquire) {
                break;
            }
            deadline.remaining()?;
            match self.sweep_project_expired(&project, now_us, deadline).await {
                Ok(Some(delay)) => {
                    next_delay = Some(next_delay.map_or(delay, |current| current.min(delay)));
                }
                Ok(None) => {}
                Err(failure) => {
                    first_failure.get_or_insert(failure);
                }
            }
        }
        match first_failure {
            Some(failure) => Err(failure),
            None => Ok(next_delay),
        }
    }

    async fn sweep_project_expired(
        &self,
        project: &ProjectId,
        now_us: i64,
        deadline: &Deadline,
    ) -> Result<Option<Duration>> {
        let active = self.all_active_ephemeral_agents(project, deadline).await?;
        let mut first_failure = None;
        let mut next_delay: Option<Duration> = None;
        for child in active {
            if self.stopping.load(Ordering::Acquire) {
                break;
            }
            if child.one_shot
                && let Some(session_id) = &child.latest_session
            {
                match self
                    .finish_ended_one_shot(project, &child.agent, session_id, None, deadline)
                    .await
                {
                    Ok(true) => continue,
                    Ok(false) => {}
                    // One worker that cannot finish yet must not hold up the rest.
                    Err(failure) => {
                        first_failure.get_or_insert(failure);
                        continue;
                    }
                }
            }
            let Some(ttl_seconds) = child.ttl_seconds else {
                continue;
            };
            let ttl_us = i64::from(ttl_seconds).saturating_mul(1_000_000);
            let elapsed_us = now_us.saturating_sub(child.registered_at_us);
            if elapsed_us <= ttl_us {
                let remaining_us = ttl_us.saturating_sub(elapsed_us);
                let wait = Duration::from_micros(u64::try_from(remaining_us).unwrap_or(0))
                    .saturating_add(Duration::from_millis(100));
                next_delay = Some(next_delay.map_or(wait, |current: Duration| current.min(wait)));
                continue;
            }
            deadline.remaining()?;
            if let Err(failure) = self.expire_ephemeral_agent(project, child, deadline).await {
                first_failure.get_or_insert(failure);
            }
        }
        match first_failure {
            Some(failure) => Err(failure),
            None => Ok(next_delay),
        }
    }

    async fn all_active_projects(&self, deadline: &Deadline) -> Result<Vec<ProjectId>> {
        let registry = Admission {
            scope: Scope::Registry,
            actor: Actor::Human(self.capability_admission.owner.clone()),
            session: None,
            generation: self.store.generation.get(),
        };
        let mut after = None;
        let mut ids = Vec::new();
        loop {
            deadline.remaining()?;
            let cursor = after.clone();
            let (mut batch, next) = self
                .store
                .read(registry.clone(), deadline, move |cx| {
                    let budget =
                        crate::read_budget(cursor, PAGE_SIZE, 256 * 1024, Duration::from_secs(2));
                    let page = cx.read.projects(budget).map_err(|e| store_error(&e))?;
                    let next = page.next().cloned();
                    let mut batch = Vec::new();
                    for record in page.into_items() {
                        if let EventBody::ProjectRegistered { project, .. }
                        | EventBody::ProjectUpdated { project, .. }
                        | EventBody::ProjectMoved { project, .. } = record.current.body
                        {
                            batch.push(project);
                        }
                    }
                    Ok((batch, next))
                })
                .await?;
            ids.append(&mut batch);
            match next {
                Some(cursor) => after = Some(cursor),
                None => return Ok(ids),
            }
        }
    }

    async fn all_active_ephemeral_agents(
        &self,
        project: &ProjectId,
        deadline: &Deadline,
    ) -> Result<Vec<EphemeralAgentRecord>> {
        let admission = self.owner_project_admission(project);
        let mut after_seq = None;
        let mut items = Vec::new();
        loop {
            deadline.remaining()?;
            let cursor = after_seq;
            let (mut batch, next) = self
                .store
                .read(admission.clone(), deadline, move |cx| {
                    cx.read
                        .active_ephemeral_agents(cursor, PAGE_SIZE)
                        .map_err(|e| store_error(&e))
                })
                .await?;
            items.append(&mut batch);
            match next {
                Some(seq) => after_seq = Some(seq),
                None => return Ok(items),
            }
        }
    }

    /// Crash-recovery re-derivation (`B3`): if a one-shot temporary agent's
    /// latest session has already committed `SessionEnded` (with no live
    /// sessions or processes remaining) but `retired_seq` is still NULL, commit
    /// the exact same idempotent completion notice + `AgentRetired { Completed }`
    /// batch. The store lets only an activated session end, so that state alone
    /// proves the child ran. Returns `Ok(true)` if the child was finalized.
    /// `expired` is the reason for a session whose own ending names none.
    async fn finish_ended_one_shot(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        session: &SessionId,
        expired: Option<RetirementReason>,
        deadline: &Deadline,
    ) -> Result<bool> {
        let admission = self.owner_project_admission(project);
        let target_agent = agent.clone();
        let target_session = session.clone();
        let owner = self.capability_admission.owner.clone();
        let project_id = project.clone();
        let recovered = self
            .store
            .read(admission, deadline, move |cx| {
                let Read::Present { value: control } = cx
                    .read
                    .control_target(target_agent.clone())
                    .map_err(|e| store_error(&e))?
                else {
                    return Ok(None);
                };
                if control.retired || !control.sessions.is_empty() || !control.processes.is_empty()
                {
                    return Ok(None);
                }
                let Read::Present {
                    value: session_head,
                } = cx
                    .read
                    .session(target_session.clone())
                    .map_err(|e| store_error(&e))?
                else {
                    return Ok(None);
                };
                let EventBody::SessionEnded { reason, .. } = &session_head.current.body else {
                    return Ok(None);
                };
                let outcome = match reason {
                    se_store::StoredText::Present(text) => text.clone(),
                    _ => "session ended".to_owned(),
                };
                let Some(retirement_reason) = classify_ended_reason(&outcome).or(expired) else {
                    return Ok(None);
                };
                let prepared = session_head
                    .original
                    .as_deref()
                    .unwrap_or(&session_head.current);
                let capture_enabled = matches!(
                    prepared.body,
                    EventBody::SessionPrepared {
                        consent: se_store::Consent::Capture,
                        ..
                    }
                );
                let capture = capture_outcome(cx.read, &target_session, capture_enabled)?;
                let name = match &control.principal.current.body {
                    EventBody::PrincipalRegistered { name, .. }
                    | EventBody::PrincipalRenamed { name, .. } => name.clone(),
                    _ => target_agent.as_str().to_owned(),
                };
                let (provider, model) = match control.profile {
                    Read::Present { value } => match value.current.body {
                        EventBody::ProfileSaved { profile, .. } => {
                            (Some(profile.provider), profile.model)
                        }
                        _ => (None, None),
                    },
                    _ => (None, None),
                };
                Ok(Some(super::delegate::OneShotCompletion {
                    project: project_id,
                    agent: se_types::Named {
                        id: target_agent,
                        name,
                    },
                    owner,
                    child_session: target_session,
                    provider,
                    model,
                    outcome,
                    capture,
                    reason: retirement_reason,
                }))
            })
            .await?;
        let Some(info) = recovered else {
            return Ok(false);
        };
        self.commit_one_shot_completion(info, deadline).await?;
        Ok(true)
    }

    pub(super) async fn has_unresolved_live_work(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        deadline: &Deadline,
    ) -> Result<bool> {
        let admission = self.owner_project_admission(project);
        let target = agent.clone();
        self.store
            .read(admission, deadline, move |cx| {
                match cx
                    .read
                    .control_target(target)
                    .map_err(|e| store_error(&e))?
                {
                    Read::Present { value } => {
                        Ok(!value.sessions.is_empty() || !value.processes.is_empty())
                    }
                    Read::Absent { .. } => Ok(false),
                    other => {
                        se_core::scope::require_present(
                            other,
                            "ephemeral retirement control check",
                            "Restore control target metadata before retiring this agent.",
                        )?;
                        Ok(true)
                    }
                }
            })
            .await
    }

    pub(super) fn owner_project_admission(&self, project: &ProjectId) -> Admission {
        Admission {
            scope: Scope::Project(project.clone()),
            actor: Actor::Human(self.capability_admission.owner.clone()),
            session: None,
            generation: self.store.generation.get(),
        }
    }

    /// Filter jobs by `(project, agent)` and `exclude_lifecycle` BEFORE locking
    /// any `job.state` mutex so a parent's retirement never self-deadlocks.
    pub(super) async fn stop_ephemeral_jobs(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        exclude_lifecycle: Option<&LifecycleId>,
        exit_kind: owned::OneShotExit,
        deadline: &Deadline,
    ) -> Result<StoppedJobs> {
        let matching: Vec<_> = self
            .jobs
            .0
            .lock()
            .map_err(|_| error("ephemeral cascade stop", "launch registry is poisoned"))?
            .values()
            .filter(|job| {
                !job.settled.load(Ordering::Acquire)
                    && &job.target.0 == project
                    && &job.target.1 == agent
                    && exclude_lifecycle != Some(&job.lifecycle)
            })
            .cloned()
            .collect();
        let mut stopped = StoppedJobs::default();
        for job in matching {
            let mut work = crate::runtime::pool::within(deadline, job.state.lock()).await?;
            if !work.custody.released && !work.retirement.session_retired {
                work.one_shot_exit = exit_kind;
                work.admission = work.cleanup_admission.clone();
                if !work.session.active() {
                    self.cleanup_failed(&mut work, deadline).await?;
                } else {
                    let witness = self.stop_native(&mut work, deadline).await?;
                    work.custody.record_witness(witness.clone());
                    self.finish(&mut work, witness, deadline).await?;
                }
                self.settle(&job);
                stopped.any = true;
                stopped.worktree = work.worktree.take().or(stopped.worktree);
            }
            work.wake.event.notify_waiters();
            work.wake.event.notify_one();
        }
        Ok(stopped)
    }

    async fn expire_ephemeral_agent(
        &self,
        project: &ProjectId,
        child: EphemeralAgentRecord,
        deadline: &Deadline,
    ) -> Result<()> {
        let agent = child.agent;
        self.stop_ephemeral_jobs(project, &agent, None, owned::OneShotExit::Expired, deadline)
            .await?;
        if self
            .has_unresolved_live_work(project, &agent, deadline)
            .await?
        {
            return Err(error(
                "ephemeral TTL sweep",
                format!("expired ephemeral agent {agent} still has live or unresolved work"),
            ));
        }
        // The worker may have started a session since the sweep listed it.
        let latest_session = self.latest_session(project, &agent, deadline).await?;
        // Expiry alone is silent, but a worktree must never be left unreported.
        if self.has_worktree(project, &agent, deadline).await?
            && let Some(session) = &latest_session
            && self
                .finish_ended_one_shot(
                    project,
                    &agent,
                    session,
                    Some(RetirementReason::Expired),
                    deadline,
                )
                .await?
        {
            return Ok(());
        }
        let admission = self.owner_project_admission(project);
        let target = agent.clone();
        let retired = self
            .store
            .read(admission.clone(), deadline, move |cx| {
                cx.read
                    .principal_retired(target)
                    .map_err(|e| store_error(&e))
            })
            .await?;
        if retired {
            return Ok(());
        }
        // No session ever ran in it, so there is no notice to carry this.
        if let Some(left) = self
            .settle_worktree(project, &agent, Cleanup::IfUntouched, deadline)
            .await?
            .filter(|report| !report.is_removed())
        {
            diagnostic!("Expired temporary agent {agent}: {}", left.text());
        }
        self.store
            .commit(admission, deadline, None, move |kernel, cx| {
                process_commit::retire_agent(
                    kernel,
                    agent,
                    RetirementReason::Expired,
                    latest_session,
                    cx,
                )
            })
            .await?;
        Ok(())
    }
}

/// `parent`'s temporary descendants among `active`, at most
/// `MAX_DELEGATION_DEPTH` levels down.
fn descendants(active: Vec<EphemeralAgentRecord>, parent: Actor) -> Vec<EphemeralAgentRecord> {
    let (mut rest, mut above, mut levels) = (active, vec![parent], Vec::new());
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

async fn run_ephemeral_ttl_loop(
    coordinator: std::sync::Weak<LaunchCoordinator>,
    wake: Arc<tokio::sync::Notify>,
) {
    let mut last_warning: Option<String> = None;
    loop {
        let mut changed = std::pin::pin!(wake.notified());
        changed.as_mut().enable();
        let (target, gen_before) = {
            let Some(current) = coordinator.upgrade() else {
                return;
            };
            let Ok(state) = current.ephemeral_ttl.state.lock() else {
                return;
            };
            let Some(target) = state.next_deadline else {
                return;
            };
            if current.stopping.load(Ordering::Acquire) {
                return;
            }
            (target, state.generation)
        };
        tokio::select! {
            biased;
            () = changed => continue,
            () = tokio::time::sleep_until(target) => {}
        }
        let Some(current) = coordinator.upgrade() else {
            return;
        };
        if current.stopping.load(Ordering::Acquire) {
            return;
        }
        let swept = async {
            let deadline = Deadline::idle()?.stage(Duration::from_secs(30))?;
            current.sweep_ephemeral_expired(&deadline).await
        }
        .await;
        let delay = match swept {
            Ok(Some(delay)) => {
                last_warning = None;
                Some(delay)
            }
            Ok(None) => None,
            Err(failure) => {
                let msg = failure.body.to_string();
                if last_warning.as_deref() != Some(msg.as_str()) {
                    diagnostic!("Ephemeral TTL sweep incomplete: {msg}");
                    last_warning = Some(msg);
                }
                Some(SWEEP_RETRY_INTERVAL)
            }
        };
        let candidate = delay.map(|delay| tokio::time::Instant::now() + delay);
        let Ok(mut state) = current.ephemeral_ttl.state.lock() else {
            return;
        };
        state.next_deadline = if state.generation == gen_before {
            candidate
        } else {
            [state.next_deadline, candidate].into_iter().flatten().min()
        };
        if state.next_deadline.is_none() {
            return;
        }
    }
}

fn classify_ended_reason(outcome: &str) -> Option<RetirementReason> {
    if outcome == process_commit::ENDED_BY_REBOOT
        || outcome == "launch preparation failed"
        || outcome == se_core::ops::agent_launch::ATTENDED_RECONNECT_FAILED
    {
        return None;
    }
    Some(if outcome.starts_with("parent session ended") {
        RetirementReason::ParentEnded
    } else if outcome.starts_with("delegation cancelled") {
        RetirementReason::Cancelled
    } else if outcome.starts_with("ephemeral TTL expired") {
        RetirementReason::Expired
    } else {
        RetirementReason::Completed
    })
}

fn capture_outcome<R: Snapshot>(
    read: &mut R,
    session: &SessionId,
    capture_enabled: bool,
) -> Result<se_core::ops::delegate::CaptureOutcome> {
    use se_core::ops::delegate::CaptureOutcome;
    if !capture_enabled {
        return Ok(CaptureOutcome::Disabled);
    }
    let mut after = None;
    let mut capture = CaptureOutcome::Incomplete;
    loop {
        let budget = crate::read_budget(after.clone(), 64, 256 * 1024, Duration::from_secs(2));
        let page = read
            .history(
                se_store::HistoryQuery {
                    agent: None,
                    kinds: vec![
                        se_store::EventKind::CaptureVerified,
                        se_store::EventKind::CaptureFailed,
                    ],
                    families: Vec::new(),
                    session: Some(session.clone()),
                    transcript: se_store::TranscriptFilter::All,
                    since: None,
                    direction: se_store::HistoryDirection::OldestFirst,
                },
                budget,
            )
            .map_err(|e| store_error(&e))?;
        let next = page.next().cloned();
        for event in page.into_items() {
            match event.body {
                EventBody::CaptureVerified { .. } => capture = CaptureOutcome::Verified,
                EventBody::CaptureFailed { .. } => capture = CaptureOutcome::Incomplete,
                _ => {}
            }
        }
        match next {
            Some(cursor) => after = Some(cursor),
            None => return Ok(capture),
        }
    }
}

#[cfg(all(test, feature = "listener", target_os = "linux"))]
mod tests {
    use super::*;
    use crate::runtime::test_support::*;

    #[test]
    fn sleeping_ttl_timer_releases_the_coordinator_and_is_joined_on_shutdown() -> Check {
        let f = Fixture::new()?;
        seed(&f)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let coordinator =
                LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
            let delay = Duration::from_secs(24 * 60 * 60);
            coordinator.arm_ephemeral_ttl(delay);
            tokio::task::yield_now().await;
            assert_eq!(Arc::strong_count(&coordinator), 1);
            coordinator.stopping.store(true, Ordering::Release);
            coordinator.ephemeral_ttl.wake_for_shutdown();
            tokio::time::timeout(
                Duration::from_secs(1),
                coordinator.ephemeral_ttl.join(&bound()?),
            )
            .await??;
            drop(coordinator);
            release_host(&f, host).await
        })
    }
}
