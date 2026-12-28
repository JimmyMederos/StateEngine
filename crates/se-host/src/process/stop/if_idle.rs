//! Atomic fail-closed idle verification for conditional `agent.stop` (`if_idle: true`).
//!
//! Guards serialize against concurrent launches, takeovers, and external seat changes
//! using non-blocking lock acquisition so any in-flight mutation immediately refuses
//! with `state-conflict` (`stop_conflict.reason = "at_work"`, `committed = "no"`).
use super::super::{
    LaunchCoordinator,
    launch::Work,
    owned::{Launch, SessionPhase},
    supervisor::Job,
};
use super::outcome::StopOutcomeError;
use crate::{
    client::lease::Deadline, external::registry::ExternalAgentIdleState, harness::binding::LiveIdle,
};
use se_core::ops::{
    process_commit,
    stop_plan::{
        StopEventFact, check_expected_session, classify_stop_event, expected_session_conflict,
        live_session_id, stop_at_work_conflict,
    },
};
use se_store::{
    Admission, ControlTarget, ProcessIdentityRecord, ProcessState, ProjectionRecord, Snapshot,
};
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

    /// True only when `job` is unsettled and matches the live lifecycle and
    /// live sessions recorded in `current`.
    pub(in crate::process) fn job_matches_current(job: &Job, current: &ControlTarget) -> bool {
        if job.settled.load(Ordering::Acquire) {
            return false;
        }
        let process_matches = current.processes.iter().any(|rec| {
            matches!(
                classify_stop_event(&rec.current.body),
                StopEventFact::Process { identity, .. }
                    if identity.record == job.lifecycle
                        && identity.session.as_ref() == Some(&job.session)
            )
        });
        if !process_matches {
            return false;
        }
        current.sessions.iter().all(|rec| {
            matches!(
                classify_stop_event(&rec.current.body),
                StopEventFact::LiveSession { session, .. } if session == &job.session
            )
        })
    }

    /// True when every recorded live session in `current` is an external seat session.
    pub(in crate::process) fn all_live_sessions_external(current: &ControlTarget) -> bool {
        !current.sessions.is_empty()
            && current.sessions.iter().all(|rec| {
                let orig = rec.original.as_deref().unwrap_or(&rec.current);
                matches!(
                    classify_stop_event(&orig.body),
                    StopEventFact::LiveSession { external: true, .. }
                )
            })
    }

    /// Fail-closed pre-stop checks for external seats, embedded bindings, and cold lifecycles,
    /// executed before any store retirement or cold recovery can mutate state.
    pub(in crate::process) fn check_if_idle_before_stop(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        expected_session_id: Option<&SessionId>,
        current: &ControlTarget,
        has_matching_unsettled_job: bool,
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
        let verified_idle_external =
            check_external_idle_state(ext_state, expected_session_id, current)?;
        for rec in &current.sessions {
            if let Some((session, _)) = process_commit::embedded_session(rec) {
                return Err(stop_at_work_conflict(
                    Some(session.clone()),
                    "embedded or observed session activity cannot be verified as idle",
                ));
            }
        }
        if !has_matching_unsettled_job {
            if !current.processes.is_empty() {
                return Err(stop_at_work_conflict(
                    live_session_id(current),
                    "live process has no retained harness binding; cannot verify idle state",
                ));
            }
            for rec in &current.sessions {
                let live = match classify_stop_event(&rec.current.body) {
                    StopEventFact::LiveSession { session, .. } => Some(session),
                    StopEventFact::EndedSession(_)
                    | StopEventFact::Process { .. }
                    | StopEventFact::Other => None,
                };
                if live != verified_idle_external.as_ref() {
                    return Err(stop_at_work_conflict(
                        live.cloned().or_else(|| live_session_id(current)),
                        "live session has no retained harness binding; cannot verify idle state",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Resolve a cold `if_idle` stop when no matching retained job is present,
    /// preserving ownership-released `StopUnproved` recovery semantics and idle
    /// external seat reporting without running `cold_stop_job` mutations.
    pub(in crate::process) async fn resolve_if_idle_cold_job(
        self: &std::sync::Arc<Self>,
        current: &ControlTarget,
        row: &mut se_core::ops::agent_stop::AgentStopResult,
        deadline: &Deadline,
    ) -> std::result::Result<Option<std::sync::Arc<Job>>, StopOutcomeError> {
        use super::super::cold_stop::{
            ColdIdleDisposition, already_stopped, cold_idle_disposition,
        };
        let cold_unreadable = || {
            StopOutcomeError::from(se_core::scope::unreadable(
                "cold stop custody",
                "this host has no retained native reference; protected-record recovery is required before claiming an exit",
            ))
        };
        if current.processes.is_empty() && current.sessions.is_empty() {
            return match cold_idle_disposition(current)? {
                ColdIdleDisposition::AlreadyStopped => {
                    already_stopped(row, "No managed lifecycle or live session is active.")?;
                    Ok(None)
                }
                ColdIdleDisposition::ReleasedOwnership => self
                    .cold_stop_released_only(current, &row.target.project.id, deadline)
                    .await
                    .map_err(StopOutcomeError::from)?
                    .map_or_else(|| Err(cold_unreadable()), |job| Ok(Some(job))),
                ColdIdleDisposition::CannotVerify(cause) => Err(StopOutcomeError::Precondition(
                    stop_at_work_conflict(None, cause),
                )),
            };
        }
        if current.processes.is_empty() && Self::all_live_sessions_external(current) {
            return Err(cold_unreadable());
        }
        Err(StopOutcomeError::Precondition(stop_at_work_conflict(
            live_session_id(current),
            "live lifecycle has no retained harness binding; cannot verify idle state",
        )))
    }

    /// Pre-lock readiness check so an in-flight startup or provider recovery refuses
    /// immediately without calling `interrupt_startup` or blocking on `job.lock()`.
    pub(in crate::process) fn check_if_idle_job_ready(&self, job: &Job) -> Result<()> {
        if job.settled.load(Ordering::Acquire) {
            return Ok(());
        }
        if job.fresh_launch {
            return match &*job.ready.borrow() {
                None => Err(stop_at_work_conflict(
                    Some(job.session.clone()),
                    "launch is still starting",
                )),
                Some(Err(_)) => Err(stop_at_work_conflict(
                    Some(job.session.clone()),
                    "failed launch cleanup is in progress",
                )),
                Some(Ok(_)) => Ok(()),
            };
        }
        if job.provider_recovering.load(Ordering::Acquire) {
            return Err(stop_at_work_conflict(
                Some(job.session.clone()),
                "provider control recovery is in progress",
            ));
        }
        Ok(())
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
            .await?;
        // Re-check live state after async store/Grapt reads to narrow any race
        // window with unsolicited provider turn starts or newly queued mail.
        self.recheck_work_live_idle_sync(job, work)
    }

    /// Synchronous live idle re-check run immediately before durable stop admission.
    pub(in crate::process) fn recheck_work_live_idle_sync(
        &self,
        job: &Job,
        work: &Work,
    ) -> Result<()> {
        self.check_work_phase_and_mail(job, work)?;
        self.check_work_approvals_and_binding_sync(work)
    }

    fn check_work_phase_and_mail(&self, job: &Job, work: &Work) -> Result<()> {
        let session = Some(work.meta.session.clone());
        if self.has_in_flight_launch(&work.meta.project.id, &work.meta.agent.id)? {
            return Err(stop_at_work_conflict(
                session,
                "a launch or takeover is in progress",
            ));
        }
        match &work.launch {
            Launch::Fresh(_) => match &*job.ready.borrow() {
                None => return Err(stop_at_work_conflict(session, "launch is still starting")),
                Some(Err(_)) => {
                    return Err(stop_at_work_conflict(
                        session,
                        "failed launch cleanup is in progress",
                    ));
                }
                Some(Ok(_)) => {}
            },
            Launch::RecoverProvider => {
                return Err(stop_at_work_conflict(
                    session,
                    "provider control recovery is in progress",
                ));
            }
            Launch::Recovered => {}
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
        if job.mail_pending.load(Ordering::Acquire) {
            return Err(stop_at_work_conflict(
                session,
                "pending mail delivery awaits processing",
            ));
        }
        if work.mail.turn.is_failed() {
            return Err(stop_at_work_conflict(
                session,
                "live session stream failed; cannot verify idle state",
            ));
        }
        Ok(())
    }

    fn check_work_approvals_and_binding_sync(&self, work: &Work) -> Result<()> {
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
        Ok(())
    }

    async fn check_work_binding_and_approvals(
        &self,
        work: &Work,
        deadline: &Deadline,
    ) -> Result<()> {
        self.check_work_approvals_and_binding_sync(work)?;
        let session = Some(work.meta.session.clone());
        if work.meta.provider == se_store::Provider::Grapt {
            let Some(managed) = &work.grapt else {
                return Err(stop_at_work_conflict(
                    session,
                    "Grapt control handle is unavailable",
                ));
            };
            let qualified = managed.current().map_err(|_| {
                stop_at_work_conflict(session.clone(), "Grapt control state is unreadable")
            })?;
            qualified
                .require_session_idle(&managed.session, deadline)
                .await
                .map_err(|_| {
                    stop_at_work_conflict(
                        session,
                        "Grapt session has active work, pending permission, or unverified binding",
                    )
                })?;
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
                        .control_target(agent.clone())
                        .map_err(|e| se_core::store_error::store_error(&e))?,
                    "stop idle verification",
                    "Restore the current control grant or use the owner's terminal.",
                )?;
                if let Some(expected_session) = &expected {
                    check_expected_session(expected_session, &current)?;
                }
                // Use control_process (not self-only process) so authorized
                // creators and captains can inspect the target agent's lifecycle.
                let head = cx
                    .read
                    .control_process(agent.clone(), lifecycle.clone())
                    .map_err(|e| se_core::store_error::store_error(&e))?;
                let (identity, state) = match head {
                    se_types::Read::Present { value } => {
                        match classify_stop_event(&value.current.body) {
                            StopEventFact::Process { identity, state } => (identity.clone(), state),
                            StopEventFact::LiveSession { .. }
                            | StopEventFact::EndedSession(_)
                            | StopEventFact::Other => {
                                return Err(stop_at_work_conflict(
                                    Some(session_for_read),
                                    "durable process state is unreadable",
                                ));
                            }
                        }
                    }
                    se_types::Read::Absent { .. }
                    | se_types::Read::Unknown { .. }
                    | se_types::Read::Unreadable { .. } => {
                        return Err(stop_at_work_conflict(
                            Some(session_for_read),
                            "durable process state is unreadable",
                        ));
                    }
                };
                if identity.record != lifecycle
                    || identity.principal != se_store::Actor::Agent(agent)
                {
                    return Err(stop_at_work_conflict(
                        Some(session_for_read),
                        "durable process identity differs",
                    ));
                }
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
) -> Result<Option<SessionId>> {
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
            Ok(Some(session_id))
        }
        ExternalAgentIdleState::None => {
            if let Some(session_id) = live_external_store_session(current) {
                return Err(stop_at_work_conflict(
                    Some(session_id),
                    "live external seat activity cannot be verified",
                ));
            }
            Ok(None)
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
        match classify_stop_event(&orig.body) {
            StopEventFact::LiveSession {
                session,
                external: true,
            } => Some(session.clone()),
            StopEventFact::LiveSession {
                external: false, ..
            }
            | StopEventFact::EndedSession(_)
            | StopEventFact::Process { .. }
            | StopEventFact::Other => None,
        }
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::process::owned::LifecycleMetadata;
    use crate::runtime::test_support::{bound, coordinator_options, prepared_host, release_host};
    use se_types::{Code, ErrorCommitted, IdempotencyKey, LifecycleId, Named, Read};

    fn sample_recovered_work(
        f: &crate::runtime::test_support::Fixture,
        admission: Admission,
    ) -> Result<Work> {
        let meta = LifecycleMetadata {
            project: Named {
                id: f.project.clone(),
                name: "proj".into(),
            },
            agent: Named {
                id: f.a.clone(),
                name: "worker".into(),
            },
            owner: f.owner.clone(),
            session: SessionId::from_parts(1_700_000_000_000, [0x42; 10])?,
            lifecycle: LifecycleId::from_parts(1_700_000_000_000, [0x43; 10])?,
            request: IdempotencyKey::new("recovered-idle-test")?,
            conversation: Read::Absent {
                checked: "test".into(),
            },
            model: None,
            provider: se_store::Provider::Acp,
            capture: false,
            attended: false,
            ephemeral_one_shot: false,
        };
        let mut work = Work::recovered(meta, admission);
        work.session = SessionPhase::Active;
        Ok(work)
    }

    #[test]
    fn recovered_idle_job_passes_readiness_while_recover_provider_and_mail_pending_refuse()
    -> crate::runtime::test_support::Check {
        let f = crate::process::live_work::tests::rooted_agent()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let coordinator =
                LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
            let admission = coordinator.owner_project_admission(&f.project);

            // 1. Launch::Recovered with ready=None is NOT treated as "still starting".
            let recovered_work = sample_recovered_work(&f, admission.clone())?;
            let recovered_job = Job::new(recovered_work, [0; 32], None);
            assert!(!recovered_job.fresh_launch);
            assert!(!recovered_job.provider_recovering.load(Ordering::Acquire));
            coordinator.check_if_idle_job_ready(&recovered_job)?;

            // With mail_pending still true (initial default), phase/mail check refuses.
            {
                let mut locked = recovered_job.lock().await;
                let work = locked.control()?;
                let err = coordinator
                    .check_work_phase_and_mail(&recovered_job, work)
                    .err()
                    .ok_or("mail_pending must refuse if_idle")?;
                assert_eq!(err.code(), Code::StateConflict);
                assert_eq!(err.committed(), ErrorCommitted::No);

                // Once monitor clears mail_pending, recovered idle job passes phase/mail check.
                recovered_job.mail_pending.store(false, Ordering::Release);
                coordinator.check_work_phase_and_mail(&recovered_job, work)?;
            }

            // 2. Launch::RecoverProvider refuses pre-lock and under job lock.
            let mut recovering_work = sample_recovered_work(&f, admission)?;
            recovering_work.launch = Launch::RecoverProvider;
            let recovering_job = Job::new(recovering_work, [0; 32], None);
            let pre_err = coordinator
                .check_if_idle_job_ready(&recovering_job)
                .err()
                .ok_or("RecoverProvider must refuse pre-lock")?;
            assert_eq!(pre_err.code(), Code::StateConflict);
            assert_eq!(pre_err.committed(), ErrorCommitted::No);
            {
                let mut locked = recovering_job.lock().await;
                let work = locked.control()?;
                let lock_err = coordinator
                    .check_work_phase_and_mail(&recovering_job, work)
                    .err()
                    .ok_or("RecoverProvider must refuse under job lock")?;
                assert_eq!(lock_err.code(), Code::StateConflict);
                assert_eq!(lock_err.committed(), ErrorCommitted::No);
            }

            assert!(coordinator.shutdown(&bound()?).await?.complete);
            drop(coordinator);
            release_host(&f, host).await
        })
    }
}
