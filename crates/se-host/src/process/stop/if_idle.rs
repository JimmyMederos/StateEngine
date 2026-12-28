//! Atomic fail-closed idle verification for conditional `agent.stop` (`if_idle: true`).
//!
//! Guards serialize against concurrent launches, takeovers, and external seat changes
//! using non-blocking lock acquisition so any in-flight mutation immediately refuses
//! with `state-conflict` (`stop_conflict.reason = "at_work"`, `committed = "no"`).
use super::super::{LaunchCoordinator, launch::Work, owned::SessionPhase, supervisor::Job};
use crate::{
    client::lease::Deadline, external::registry::ExternalAgentIdleState, harness::binding::LiveIdle,
};
use se_core::ops::{
    process_commit,
    stop_plan::{
        check_expected_session, expected_session_conflict, live_session_id, stop_at_work_conflict,
    },
};
use se_store::{Admission, ControlTarget, EventBody, ProcessState, Snapshot};
use se_types::{AgentId, ProjectId, Result, SeError, SessionId};
use std::sync::atomic::Ordering;
use tokio::sync::OwnedMutexGuard;

/// Serialization guards held across the idle check and stop execution when `if_idle: true`.
pub(in crate::process) struct IfIdleGuards {
    _launch_guard: OwnedMutexGuard<()>,
    _external_guard: OwnedMutexGuard<()>,
}

impl LaunchCoordinator {
    /// Acquire per-agent launch and external-seat locks without blocking.
    /// Contention or an already-admitted launch refuses immediately with `at_work`.
    pub(in crate::process) fn acquire_if_idle_guards(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        expected_session_id: Option<&SessionId>,
    ) -> Result<IfIdleGuards> {
        let Some(launch_guard) = self.try_lock_agent_launch(project, agent)? else {
            return Err(self.busy_conflict_with_session(
                project,
                agent,
                expected_session_id,
                "a launch or takeover is in progress",
            ));
        };
        let external_lock = self
            .capability_admission
            .external
            .agent_lock(project, agent)?;
        let Ok(external_guard) = external_lock.try_lock_owned() else {
            return Err(self.busy_conflict_with_session(
                project,
                agent,
                expected_session_id,
                "an external seat change is in progress",
            ));
        };
        if self.has_in_flight_launch(project, agent)? {
            return Err(self.busy_conflict_with_session(
                project,
                agent,
                expected_session_id,
                "a launch or takeover is queued or in progress",
            ));
        }
        Ok(IfIdleGuards {
            _launch_guard: launch_guard,
            _external_guard: external_guard,
        })
    }

    fn busy_conflict_with_session(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        expected_session_id: Option<&SessionId>,
        cause: &str,
    ) -> SeError {
        let live = self.live_session_hint(project, agent);
        if let (Some(expected), Some(actual)) = (expected_session_id, live.as_ref())
            && expected != actual
        {
            return expected_session_conflict(
                "the agent is running a different session than expected_session_id",
                Some(actual.clone()),
            );
        }
        stop_at_work_conflict(live, cause)
    }

    fn live_session_hint(&self, project: &ProjectId, agent: &AgentId) -> Option<SessionId> {
        if let Ok(Some(job)) = self.find_job(project, agent)
            && !job.settled.load(Ordering::Acquire)
        {
            return Some(job.session.clone());
        }
        if let Ok(now_us) = crate::runtime::start::now_unix_micros()
            && let Ok(Some(lease)) = self
                .capability_admission
                .external
                .active_lease(project, agent, now_us)
        {
            return Some(lease.session_id);
        }
        None
    }

    /// Fail-closed pre-stop checks for external seats, embedded bindings, and cold processes,
    /// executed before any store retirement or cold recovery can mutate state.
    pub(in crate::process) fn check_if_idle_before_stop(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        expected_session_id: Option<&SessionId>,
        current: &ControlTarget,
        has_retained_job: bool,
    ) -> Result<()> {
        let now_us = crate::runtime::start::now_unix_micros().map_err(|_| {
            stop_at_work_conflict(live_session_id(current), "host clock is unreadable")
        })?;
        let ext_state = self
            .capability_admission
            .external
            .agent_idle_state(project, agent, now_us)
            .map_err(|_| {
                stop_at_work_conflict(
                    live_session_id(current),
                    "external seat registry is unreadable",
                )
            })?;
        check_external_idle_state(ext_state, expected_session_id, current)?;
        for rec in &current.sessions {
            if let Some((session, _)) = process_commit::embedded_session(rec) {
                return Err(stop_at_work_conflict(
                    Some(session.clone()),
                    "embedded or observed session activity cannot be verified as idle",
                ));
            }
        }
        if !has_retained_job && !current.processes.is_empty() {
            return Err(stop_at_work_conflict(
                live_session_id(current),
                "live process has no retained harness binding; cannot verify idle state",
            ));
        }
        Ok(())
    }

    /// Pre-lock readiness check so an in-flight startup refuses immediately without
    /// calling `interrupt_startup` or blocking on `job.lock()`.
    pub(in crate::process) fn check_if_idle_job_ready(&self, job: &Job) -> Result<()> {
        match &*job.ready.borrow() {
            None => Err(stop_at_work_conflict(
                Some(job.session.clone()),
                "launch is still starting",
            )),
            Some(Err(_)) if !job.settled.load(Ordering::Acquire) => Err(stop_at_work_conflict(
                Some(job.session.clone()),
                "failed launch cleanup is in progress",
            )),
            Some(Ok(_)) | Some(Err(_)) => Ok(()),
        }
    }

    /// Atomic fail-closed idle check under `_launch_guard`, `_external_guard`, and `job.lock()`.
    pub(in crate::process) async fn check_if_idle_work(
        &self,
        job: &Job,
        work: &Work,
        expected_session_id: Option<&SessionId>,
        admission: &Admission,
        deadline: &Deadline,
    ) -> Result<()> {
        self.check_work_phase_and_mail(job, work)?;
        self.check_work_binding_and_approvals(work, deadline)
            .await?;
        self.check_work_store_state(work, expected_session_id, admission, deadline)
            .await
    }

    fn check_work_phase_and_mail(&self, job: &Job, work: &Work) -> Result<()> {
        let session = Some(work.meta.session.clone());
        if self.has_in_flight_launch(&work.meta.project.id, &work.meta.agent.id)? {
            return Err(stop_at_work_conflict(
                session,
                "a launch or takeover is in progress",
            ));
        }
        match &*job.ready.borrow() {
            None => return Err(stop_at_work_conflict(session, "launch is still starting")),
            Some(Err(_)) => {
                return Err(stop_at_work_conflict(
                    session,
                    "failed launch cleanup is in progress",
                ));
            }
            Some(Ok(_)) => {}
        }
        match work.session {
            SessionPhase::Prepared | SessionPhase::AwaitingSetup(_) => {
                return Err(stop_at_work_conflict(
                    session,
                    "session is still starting or awaiting setup",
                ));
            }
            SessionPhase::Inactive | SessionPhase::SetupExpired => {
                return Err(stop_at_work_conflict(
                    session,
                    "session retirement is still settling",
                ));
            }
            SessionPhase::Active => {}
        }
        if work.mail.flight.is_some() {
            return Err(stop_at_work_conflict(session, "mail delivery is in flight"));
        }
        if work.mail.turn.is_failed() {
            return Err(stop_at_work_conflict(
                session,
                "live session stream failed; cannot verify idle state",
            ));
        }
        Ok(())
    }

    async fn check_work_binding_and_approvals(
        &self,
        work: &Work,
        deadline: &Deadline,
    ) -> Result<()> {
        let session = Some(work.meta.session.clone());
        match self.approvals.has_pending_for_session(
            &work.meta.project.id,
            &work.meta.agent.id,
            &work.meta.session,
        ) {
            Ok(true) => {
                return Err(stop_at_work_conflict(
                    session,
                    "pending tool approval awaits a decision",
                ));
            }
            Ok(false) => {}
            Err(_) => {
                return Err(stop_at_work_conflict(
                    session,
                    "pending tool approval state is unreadable",
                ));
            }
        }
        if work.binding.is_none() && work.grapt.is_none() {
            return Err(stop_at_work_conflict(
                session,
                "live provider binding is unavailable; cannot verify idle state",
            ));
        }
        if let Some(binding) = &work.binding {
            match binding.live_idle() {
                LiveIdle::Idle => {}
                LiveIdle::AtWork(cause) | LiveIdle::Uncertain(cause) => {
                    return Err(stop_at_work_conflict(session, cause));
                }
            }
            match binding.pending_approvals() {
                Ok(pending) if pending.is_empty() => {}
                Ok(_) => {
                    return Err(stop_at_work_conflict(
                        session,
                        "pending tool approval awaits a decision",
                    ));
                }
                Err(_) => {
                    return Err(stop_at_work_conflict(
                        session,
                        "live tool approval state is unreadable",
                    ));
                }
            }
        }
        if work.meta.provider == se_store::Provider::Grapt {
            let Some(managed) = &work.grapt else {
                return Err(stop_at_work_conflict(
                    session,
                    "Grapt control handle is unavailable",
                ));
            };
            let control = managed.current().map(|c| c.control.clone()).map_err(|_| {
                stop_at_work_conflict(session.clone(), "Grapt control state is unreadable")
            })?;
            match control.is_idle(deadline).await {
                Ok(true) => {}
                Ok(false) => {
                    return Err(stop_at_work_conflict(
                        session,
                        "Grapt session has active execution",
                    ));
                }
                Err(_) => {
                    return Err(stop_at_work_conflict(
                        session,
                        "Grapt live activity state is unreadable",
                    ));
                }
            }
        }
        Ok(())
    }

    async fn check_work_store_state(
        &self,
        work: &Work,
        expected_session_id: Option<&SessionId>,
        admission: &Admission,
        deadline: &Deadline,
    ) -> Result<()> {
        let agent = work.meta.agent.id.clone();
        let expected = expected_session_id.cloned();
        let lifecycle = work.meta.lifecycle.clone();
        let session_for_read = work.meta.session.clone();
        self.store
            .read(admission.clone(), deadline, move |cx| {
                let current = se_core::scope::require_present(
                    cx.read
                        .control_target(agent)
                        .map_err(|e| se_core::store_error::store_error(&e))?,
                    "stop idle verification",
                    "Restore the current control grant or use the owner's terminal.",
                )?;
                if let Some(expected_session) = &expected {
                    check_expected_session(expected_session, &current)?;
                }
                let head = cx
                    .read
                    .process(lifecycle)
                    .map_err(|e| se_core::store_error::store_error(&e))?;
                let state = match head {
                    se_types::Read::Present { value } => match &value.current.body {
                        EventBody::ProcessRegistered { initial, .. } => *initial,
                        EventBody::ProcessTransition { to, .. } => *to,
                        _ => {
                            return Err(stop_at_work_conflict(
                                Some(session_for_read),
                                "durable process state is unreadable",
                            ));
                        }
                    },
                    _ => {
                        return Err(stop_at_work_conflict(
                            Some(session_for_read),
                            "durable process state is unreadable",
                        ));
                    }
                };
                match state {
                    ProcessState::Running | ProcessState::Exited | ProcessState::Historical => {
                        Ok(())
                    }
                    ProcessState::Reserved | ProcessState::Starting => Err(stop_at_work_conflict(
                        Some(session_for_read),
                        "process is still starting",
                    )),
                    ProcessState::StopRequested | ProcessState::StopUnproved => {
                        Err(stop_at_work_conflict(
                            Some(session_for_read),
                            "a stop is already in progress",
                        ))
                    }
                    ProcessState::LeaderExited | ProcessState::Lost => Err(stop_at_work_conflict(
                        Some(session_for_read),
                        "live process state is uncertain; cannot verify idle state",
                    )),
                }
            })
            .await
    }
}

fn check_external_idle_state(
    ext_state: ExternalAgentIdleState,
    expected_session_id: Option<&SessionId>,
    current: &ControlTarget,
) -> Result<()> {
    match ext_state {
        ExternalAgentIdleState::PendingClaim => Err(stop_at_work_conflict(
            live_session_id(current),
            "a pending external claim awaits approval",
        )),
        ExternalAgentIdleState::PendingRevocation { session_id } => {
            check_expected_match(expected_session_id, &session_id)?;
            Err(stop_at_work_conflict(
                Some(session_id),
                "external seat revocation is in progress",
            ))
        }
        ExternalAgentIdleState::Settling { session_id } => {
            check_expected_match(expected_session_id, &session_id)?;
            Err(stop_at_work_conflict(
                Some(session_id),
                "external seat cleanup is in progress",
            ))
        }
        ExternalAgentIdleState::Active { session_id, busy } => {
            check_expected_match(expected_session_id, &session_id)?;
            if busy {
                return Err(stop_at_work_conflict(
                    Some(session_id),
                    "the active external seat reports working activity",
                ));
            }
            Ok(())
        }
        ExternalAgentIdleState::None => {
            if let Some(session_id) = live_external_store_session(current) {
                return Err(stop_at_work_conflict(
                    Some(session_id),
                    "live external seat activity cannot be verified",
                ));
            }
            Ok(())
        }
    }
}

fn check_expected_match(expected: Option<&SessionId>, actual: &SessionId) -> Result<()> {
    if let Some(expected) = expected
        && expected != actual
    {
        return Err(expected_session_conflict(
            "the agent is running a different session than expected_session_id",
            Some(actual.clone()),
        ));
    }
    Ok(())
}

fn live_external_store_session(control: &ControlTarget) -> Option<SessionId> {
    control.sessions.iter().find_map(|rec| {
        let orig = rec.original.as_deref().unwrap_or(&rec.current);
        match &orig.body {
            EventBody::SessionPrepared {
                session,
                surface: Some(se_store::SessionSurface::External),
                ..
            } => Some(session.clone()),
            _ => None,
        }
    })
}
