//! Guarded durable `StopRequested` admission for conditional `agent.stop` (`if_idle: true`).
//!
//! Atomically latches conditional stop on in-process harness bindings and re-verifies
//! live idle state, pending approvals, and pending mail *inside* the SQLite write
//! transaction immediately before `process_commit::advance`. Any pre-commit refusal
//! rolls back the transaction, releases the harness latch, and leaves `work.custody.key`
//! untouched so ongoing mail delivery is never disabled.
use super::super::{LaunchCoordinator, launch::Work, supervisor::Job};
use super::outcome::StopOutcomeError;
use crate::{client::lease::Deadline, harness::binding::LiveIdle};
use se_core::ops::{process_commit, stop_plan::stop_at_work_conflict};
use se_store::{ProcessIdentityRecord, ProcessState, ProjectionRecord};
use se_types::{AgentId, IdempotencyKey, ProjectId, Result, SessionId};
use std::sync::{Arc, atomic::Ordering};

/// Durable `StopRequested` commit coordinates passed to `admit_stop_requested_guarded`.
pub(in crate::process) struct StopRequestedCommit {
    pub previous: ProjectionRecord,
    pub identity: ProcessIdentityRecord,
    pub from: ProcessState,
    pub stop_key: Option<IdempotencyKey>,
}

impl LaunchCoordinator {
    pub(in crate::process) async fn stop_native_guarded(
        &self,
        work: &mut Work,
        if_idle_job: Option<&Arc<Job>>,
        stop_key: Option<&IdempotencyKey>,
        deadline: &Deadline,
    ) -> std::result::Result<se_proc::StopWitness, StopOutcomeError> {
        if let Some(witness) = work.custody.reconciled_witness() {
            return Ok(witness.clone());
        }
        if let super::StopObservation::Complete(witness) =
            self.exit_observation(work, deadline).await?
        {
            return Ok(*witness);
        }
        let previous = self.head(work, deadline).await?;
        let (identity, from) = match &previous.current.body {
            se_store::EventBody::ProcessRegistered { identity, initial } => {
                (identity.as_ref().clone(), *initial)
            }
            se_store::EventBody::ProcessTransition { identity, to, .. } => {
                (identity.as_ref().clone(), *to)
            }
            _ => {
                return Err(StopOutcomeError::from(se_core::scope::unreadable(
                    "stop CAS",
                    "wrong process projection",
                )));
            }
        };
        let fresh = from == ProcessState::StopRequested
            && work.custody.admitted_here.as_ref() == Some(&previous.current.header.event);
        if work.custody.fence.is_some()
            && !fresh
            && matches!(
                from,
                ProcessState::StopRequested | ProcessState::StopUnproved
            )
        {
            return Err(StopOutcomeError::from(se_types::SeError::new(
                se_types::Detail::StateConflict(se_types::details::StateConflict {
                    subject: "remote stop".into(),
                    reason: "this session's stop was already admitted and its exit is not yet observed".into(),
                    next_step: "Repeat this stop later to observe the exit, or ask the Owner of that machine to run se stop AGENT in a terminal there.".into(),
                    stop_conflict: None,
                }),
            )));
        }
        self.admit_stop_requested_guarded(
            work,
            StopRequestedCommit {
                previous,
                identity,
                from,
                stop_key: stop_key.cloned(),
            },
            if_idle_job,
            deadline,
        )
        .await?;
        self.revoke_credentials(work, deadline).await?;
        self.stop_owned(work, deadline)
            .await
            .map_err(StopOutcomeError::from)
    }

    /// Admit durable `StopRequested` using the already-read `previous` process head.
    /// When `if_idle_job` is `Some`, atomically latches conditional stop on the harness
    /// binding and re-verifies live idle state *inside* the SQLite write transaction.
    pub(in crate::process) async fn admit_stop_requested_guarded(
        &self,
        work: &mut Work,
        commit: StopRequestedCommit,
        if_idle_job: Option<&Arc<Job>>,
        deadline: &Deadline,
    ) -> std::result::Result<(), StopOutcomeError> {
        let StopRequestedCommit {
            previous,
            identity,
            from,
            stop_key,
        } = commit;
        if from == ProcessState::StopRequested {
            if let Some(key) = stop_key {
                work.custody.key = Some(key);
            }
            return Ok(());
        }
        let resolved_key = stop_key
            .clone()
            .or_else(|| work.custody.key.clone())
            .unwrap_or_else(|| work.meta.request.clone());
        let latched = match if_idle_job {
            Some(job) => self.latch_if_idle_binding(job, work)?,
            None => false,
        };
        let request = resolved_key.clone();
        let guard_job = if_idle_job.cloned();
        let guard_approvals = Arc::clone(&self.approvals);
        let guard_binding = work.binding.clone();
        let guard_project = work.meta.project.id.clone();
        let guard_agent = work.meta.agent.id.clone();
        let guard_session = work.meta.session.clone();
        let commit_result = self
            .store
            .commit_fenced(
                work.admission.clone(),
                deadline,
                &work.custody.fence,
                move |kernel, cx| {
                    if let Some(job) = &guard_job {
                        verify_idle_in_write_tx(
                            job,
                            &guard_approvals,
                            guard_binding.as_ref(),
                            &guard_project,
                            &guard_agent,
                            &guard_session,
                        )?;
                    }
                    process_commit::advance(
                        kernel,
                        process_commit::ProcessChange {
                            request,
                            phase: "stop-requested",
                            previous,
                            identity,
                            edge: (from, ProcessState::StopRequested),
                        },
                        cx,
                    )
                },
            )
            .await;
        match commit_result {
            Ok(_) => {
                if let Some(key) = stop_key {
                    work.custody.key = Some(key);
                }
                Ok(())
            }
            Err(err) => {
                if latched && let Some(binding) = &work.binding {
                    binding.release_idle_stop_latch();
                }
                if if_idle_job.is_some()
                    && err.code() == se_types::Code::StateConflict
                    && err.committed() == se_types::ErrorCommitted::No
                {
                    Err(StopOutcomeError::Precondition(err))
                } else {
                    Err(StopOutcomeError::from(err))
                }
            }
        }
    }
}

impl LaunchCoordinator {
    fn latch_if_idle_binding(
        &self,
        job: &Job,
        work: &Work,
    ) -> std::result::Result<bool, StopOutcomeError> {
        self.recheck_work_live_idle_sync(job, work)
            .map_err(StopOutcomeError::Precondition)?;
        let Some(binding) = &work.binding else {
            return Ok(false);
        };
        match binding.try_latch_idle_stop() {
            LiveIdle::Idle => Ok(true),
            LiveIdle::AtWork(cause) | LiveIdle::Uncertain(cause) => {
                Err(StopOutcomeError::Precondition(stop_at_work_conflict(
                    Some(work.meta.session.clone()),
                    cause,
                )))
            }
        }
    }
}

fn verify_idle_in_write_tx(
    job: &Job,
    approvals: &crate::approvals::ApprovalRegistry,
    binding: Option<&crate::harness::HarnessBinding>,
    project: &ProjectId,
    agent: &AgentId,
    session: &SessionId,
) -> Result<()> {
    if job.mail_pending.load(Ordering::Acquire) {
        return Err(stop_at_work_conflict(
            Some(session.clone()),
            "pending mail delivery awaits processing",
        ));
    }
    match approvals.has_pending_for_session(project, agent, session) {
        Ok(true) => {
            return Err(stop_at_work_conflict(
                Some(session.clone()),
                "pending tool approval awaits a decision",
            ));
        }
        Ok(false) => {}
        Err(_) => {
            return Err(stop_at_work_conflict(
                Some(session.clone()),
                "pending tool approval state is unreadable",
            ));
        }
    }
    if let Some(binding) = binding {
        match binding.live_idle() {
            LiveIdle::Idle => {}
            LiveIdle::AtWork(cause) | LiveIdle::Uncertain(cause) => {
                return Err(stop_at_work_conflict(Some(session.clone()), cause));
            }
        }
        match binding.pending_approvals() {
            Ok(pending) if pending.is_empty() => {}
            Ok(_) => {
                return Err(stop_at_work_conflict(
                    Some(session.clone()),
                    "pending tool approval awaits a decision",
                ));
            }
            Err(_) => {
                return Err(stop_at_work_conflict(
                    Some(session.clone()),
                    "live tool approval state is unreadable",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::process::owned::{LifecycleMetadata, SessionPhase};
    use crate::runtime::test_support::{bound, coordinator_options, prepared_host, release_host};
    use se_store::Snapshot;
    use se_types::{LifecycleId, Named, Read};

    #[test]
    fn late_at_work_refusal_keeps_custody_key_unset() -> crate::runtime::test_support::Check {
        let f = crate::process::live_work::tests::rooted_agent()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let coordinator =
                LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
            let admission = coordinator.owner_project_admission(&f.project);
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
            let mut work = Work::recovered(meta, admission.clone());
            work.session = SessionPhase::Active;
            let job = Arc::new(Job::new(work, [0; 32], None));
            let key = IdempotencyKey::new("late-refusal-key")?;
            {
                let mut locked = job.lock().await;
                let work = locked.control()?;
                assert!(work.custody.key.is_none());
                let agent_id = f.a.clone();
                let previous = coordinator
                    .store
                    .read(admission.clone(), &bound()?, move |cx| {
                        se_core::scope::require_present(
                            cx.read
                                .control_target(agent_id)
                                .map_err(|e| se_core::store_error::store_error(&e))?,
                            "test control target",
                            "none",
                        )
                        .map(|target| target.principal)
                    })
                    .await?;
                let identity = ProcessIdentityRecord {
                    record: work.meta.lifecycle.clone(),
                    principal: se_store::Actor::Agent(work.meta.agent.id.clone()),
                    session: Some(work.meta.session.clone()),
                    root_identity: se_store::RootIdentityState::NoChildCreated,
                    instance: se_store::RecordedIdentity::Absent {
                        reason: "test".into(),
                    },
                    custody: se_store::NativeCustody {
                        format_version: 1,
                        record: Vec::new(),
                    },
                    containment: se_store::ContainmentFact::NotLaunched,
                };
                let err = coordinator
                    .admit_stop_requested_guarded(
                        work,
                        StopRequestedCommit {
                            previous,
                            identity,
                            from: ProcessState::Running,
                            stop_key: Some(key),
                        },
                        Some(&job),
                        &bound()?,
                    )
                    .await
                    .err()
                    .ok_or("late mail_pending must refuse before StopRequested commit")?;
                assert!(matches!(err, StopOutcomeError::Precondition(_)));
                assert!(
                    work.custody.key.is_none(),
                    "late at_work refusal must not leave work.custody.key installed"
                );
            }
            assert!(coordinator.shutdown(&bound()?).await?.complete);
            drop(coordinator);
            release_host(&f, host).await
        })
    }
}
