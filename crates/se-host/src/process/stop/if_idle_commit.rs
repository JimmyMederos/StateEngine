//! Guarded durable `StopRequested` admission for conditional `agent.stop` (`if_idle: true`).
//!
//! Atomically latches conditional stop on in-process harness bindings and re-verifies
//! live idle state, pending approvals, and pending mail on a fresh store snapshot
//! immediately before submitting the fenced `StopRequested` CAS batch. Any pre-submit
//! failure (`FencedCommitError::BeforeSubmit`) or definitely uncommitted post-submit
//! refusal (`ErrorCommitted::No`) releases the harness latch and leaves `work.custody.key`
//! untouched so ongoing mail delivery is never disabled.
use super::super::{LaunchCoordinator, launch::Work, supervisor::Job};
use super::outcome::StopOutcomeError;
use crate::{
    client::lease::Deadline, harness::binding::LiveIdle, runtime::store::FencedCommitError,
};
use se_core::ops::{
    process_commit,
    stop_plan::{StopEventFact, classify_stop_event, stop_at_work_conflict},
};
use se_store::{ProcessIdentityRecord, ProcessState, ProjectionRecord};
use se_types::{AgentId, ErrorCommitted, IdempotencyKey, ProjectId, Result, SessionId};
use std::sync::{Arc, atomic::Ordering};

/// Durable `StopRequested` commit coordinates passed to `admit_stop_requested_guarded`.
pub(in crate::process) struct StopRequestedCommit {
    pub previous: ProjectionRecord,
    pub identity: ProcessIdentityRecord,
    pub from: ProcessState,
    pub stop_key: Option<IdempotencyKey>,
}

trait ConditionalLatch {
    fn release_latch(&self);
}

impl ConditionalLatch for crate::harness::HarnessBinding {
    fn release_latch(&self) {
        self.release_idle_stop_latch();
    }
}

/// Releases a pre-commit conditional-stop latch on early exit or future cancellation
/// unless explicitly disarmed after `StopRequested` commits or may have committed.
struct IdleStopLatchGuard<L: ConditionalLatch = crate::harness::HarnessBinding> {
    latch: Option<L>,
}

impl<L: ConditionalLatch> IdleStopLatchGuard<L> {
    fn arm(latch: Option<L>) -> Self {
        Self { latch }
    }

    fn disarm(&mut self) {
        self.latch = None;
    }
}

impl<L: ConditionalLatch> Drop for IdleStopLatchGuard<L> {
    fn drop(&mut self) {
        if let Some(latch) = self.latch.take() {
            latch.release_latch();
        }
    }
}

fn finish_stop_commit_result<T, L: ConditionalLatch>(
    work: &mut Work,
    stop_key: Option<IdempotencyKey>,
    is_if_idle: bool,
    latch_guard: &mut IdleStopLatchGuard<L>,
    commit_result: std::result::Result<T, FencedCommitError>,
) -> std::result::Result<(), StopOutcomeError> {
    match commit_result {
        Ok(_) => {
            latch_guard.disarm();
            if let Some(key) = stop_key {
                work.custody.key = Some(key);
            }
            Ok(())
        }
        Err(FencedCommitError::BeforeSubmit(err)) => {
            // Guaranteed never handed to the SQLite writer: keep latch_guard armed
            // so Drop releases the latch, and never install work.custody.key.
            if is_if_idle && err.code() == se_types::Code::StateConflict {
                Err(StopOutcomeError::Precondition(err))
            } else {
                Err(StopOutcomeError::from(err))
            }
        }
        Err(FencedCommitError::AfterSubmit(err)) => {
            if err.committed() != ErrorCommitted::No {
                // Batch was handed to the writer and StopRequested may have committed
                // durably; retain the conditional latch and custody key consistently.
                latch_guard.disarm();
                if let Some(key) = stop_key {
                    work.custody.key = Some(key);
                }
            }
            if is_if_idle
                && err.code() == se_types::Code::StateConflict
                && err.committed() == ErrorCommitted::No
            {
                Err(StopOutcomeError::Precondition(err))
            } else {
                Err(StopOutcomeError::from(err))
            }
        }
    }
}

impl LaunchCoordinator {
    pub(in crate::process) async fn stop_native_guarded(
        &self,
        work: &mut Work,
        if_idle_job: Option<&Arc<Job>>,
        stop_key: Option<&IdempotencyKey>,
        deadline: &Deadline,
    ) -> std::result::Result<se_proc::StopWitness, StopOutcomeError> {
        // An unconditional stop or retry must not inherit a stale conditional-stop
        // latch left by an earlier conditional stop attempt.
        if if_idle_job.is_none()
            && let Some(binding) = &work.binding
        {
            binding.release_idle_stop_latch();
        }
        if let Some(witness) = work.custody.reconciled_witness() {
            return Ok(witness.clone());
        }
        if let super::StopObservation::Complete(witness) =
            self.exit_observation(work, deadline).await?
        {
            return Ok(*witness);
        }
        let previous = self.head(work, deadline).await?;
        let (identity, from) = match classify_stop_event(&previous.current.body) {
            StopEventFact::Process { identity, state } => (identity.clone(), state),
            StopEventFact::LiveSession { .. }
            | StopEventFact::EndedSession(_)
            | StopEventFact::Other => {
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
    /// binding and re-verifies live idle state on a fresh snapshot immediately before
    /// submitting the fenced `StopRequested` CAS batch.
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
            if if_idle_job.is_some() {
                return Err(StopOutcomeError::Precondition(stop_at_work_conflict(
                    Some(work.meta.session.clone()),
                    "a stop is already in progress",
                )));
            }
            if let Some(key) = stop_key {
                work.custody.key = Some(key);
            }
            return Ok(());
        }
        let resolved_key = stop_key
            .clone()
            .or_else(|| work.custody.key.clone())
            .unwrap_or_else(|| work.meta.request.clone());
        let mut latch_guard = match if_idle_job {
            Some(job) => self.latch_if_idle_binding(job, work)?,
            None => IdleStopLatchGuard::arm(None),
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
            .commit_fenced_phased(
                work.admission.clone(),
                deadline,
                &work.custody.fence,
                move |kernel, cx| {
                    if let Some(job) = &guard_job {
                        verify_idle_before_stop_commit(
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
        finish_stop_commit_result(
            work,
            stop_key,
            if_idle_job.is_some(),
            &mut latch_guard,
            commit_result,
        )
    }

    fn latch_if_idle_binding(
        &self,
        job: &Job,
        work: &Work,
    ) -> std::result::Result<IdleStopLatchGuard, StopOutcomeError> {
        self.recheck_work_live_idle_sync(job, work)
            .map_err(StopOutcomeError::Precondition)?;
        let Some(binding) = &work.binding else {
            return Ok(IdleStopLatchGuard::arm(None));
        };
        match binding.try_latch_idle_stop() {
            LiveIdle::Idle => Ok(IdleStopLatchGuard::arm(Some(binding.clone()))),
            LiveIdle::AtWork(cause) | LiveIdle::Uncertain(cause) => {
                Err(StopOutcomeError::Precondition(stop_at_work_conflict(
                    Some(work.meta.session.clone()),
                    cause,
                )))
            }
        }
    }
}

fn verify_idle_before_stop_commit(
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
            "agent has undelivered mail in flight",
        ));
    }
    match approvals.has_pending_for_session(project, agent, session) {
        Ok(true) => {
            return Err(stop_at_work_conflict(
                Some(session.clone()),
                "pending approval or form request",
            ));
        }
        Ok(false) => {}
        Err(_) => {
            return Err(stop_at_work_conflict(
                Some(session.clone()),
                "pending approval state is unreadable",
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
        let pending = binding
            .pending_approvals()
            .map_err(|_| stop_at_work_conflict(Some(session.clone()), "approvals unreadable"))?;
        if !pending.is_empty() {
            return Err(stop_at_work_conflict(
                Some(session.clone()),
                "pending approval or form request",
            ));
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::process::owned::{LifecycleMetadata, SessionPhase};
    use crate::runtime::test_support::{
        Fixture, bound, coordinator_options, prepared_host, release_host,
    };
    use se_store::Snapshot;
    use se_types::{Code, LifecycleId, Named, Read, SeError};
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    struct TestLatch(Arc<AtomicBool>);
    impl ConditionalLatch for TestLatch {
        fn release_latch(&self) {
            self.0.store(false, Ordering::Release);
        }
    }

    fn armed_test_latch() -> (Arc<AtomicBool>, IdleStopLatchGuard<TestLatch>) {
        let latched = Arc::new(AtomicBool::new(true));
        let guard = IdleStopLatchGuard::arm(Some(TestLatch(Arc::clone(&latched))));
        (latched, guard)
    }

    fn sample_commit_work(f: &Fixture, admission: se_store::Admission) -> Result<Work> {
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

    fn sample_identity(work: &Work) -> ProcessIdentityRecord {
        ProcessIdentityRecord {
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
        }
    }

    fn assert_real_latch_lifecycle_cases(work: &mut Work, key: &IdempotencyKey) {
        // 1. Direct Drop cancellation releases the latch.
        let (cancelled_latch, cancelled_guard) = armed_test_latch();
        drop(cancelled_guard);
        assert!(!cancelled_latch.load(Ordering::Acquire));

        // 2. BeforeSubmit Unknown: releases latch on drop, leaves key unset.
        work.custody.key = None;
        let (pre_unknown_latch, mut pre_unknown_guard) = armed_test_latch();
        let pre_unknown = finish_stop_commit_result::<(), _>(
            work,
            Some(key.clone()),
            true,
            &mut pre_unknown_guard,
            Err(FencedCommitError::BeforeSubmit(
                SeError::invalid("read pool", "deadline").with_committed(ErrorCommitted::Unknown),
            )),
        );
        drop(pre_unknown_guard);
        assert!(matches!(pre_unknown, Err(StopOutcomeError::Execution(_))));
        assert!(!pre_unknown_latch.load(Ordering::Acquire));
        assert!(work.custody.key.is_none());

        // 3. AfterSubmit ErrorCommitted::No StateConflict: Precondition, releases latch, key unset.
        let (no_latch, mut no_guard) = armed_test_latch();
        let pre = finish_stop_commit_result::<(), _>(
            work,
            Some(key.clone()),
            true,
            &mut no_guard,
            Err(FencedCommitError::AfterSubmit(stop_at_work_conflict(
                Some(work.meta.session.clone()),
                "late turn",
            ))),
        );
        drop(no_guard);
        assert!(matches!(pre, Err(StopOutcomeError::Precondition(_))));
        assert!(!no_latch.load(Ordering::Acquire));
        assert!(work.custody.key.is_none());

        // 4. AfterSubmit Unknown: keeps latch set and installs custody key.
        let (unk_latch, mut unk_guard) = armed_test_latch();
        let unk = finish_stop_commit_result::<(), _>(
            work,
            Some(key.clone()),
            true,
            &mut unk_guard,
            Err(FencedCommitError::AfterSubmit(
                SeError::invalid("post-commit", "uncertain")
                    .with_committed(ErrorCommitted::Unknown),
            )),
        );
        drop(unk_guard);
        assert!(matches!(unk, Err(StopOutcomeError::Execution(_))));
        assert!(unk_latch.load(Ordering::Acquire));
        assert_eq!(work.custody.key.as_ref(), Some(key));

        // 5. AfterSubmit Yes: keeps latch set and installs custody key.
        work.custody.key = None;
        let (yes_latch, mut yes_guard) = armed_test_latch();
        let yes = finish_stop_commit_result::<(), _>(
            work,
            Some(key.clone()),
            true,
            &mut yes_guard,
            Err(FencedCommitError::AfterSubmit(
                SeError::invalid("post-commit", "committed").with_committed(ErrorCommitted::Yes),
            )),
        );
        drop(yes_guard);
        assert!(matches!(yes, Err(StopOutcomeError::Execution(_))));
        assert!(yes_latch.load(Ordering::Acquire));
        assert_eq!(work.custody.key.as_ref(), Some(key));

        // 6. Ok(()): disarms guard (latch stays set) and installs custody key.
        work.custody.key = None;
        let (ok_latch, mut ok_guard) = armed_test_latch();
        let ok = finish_stop_commit_result(work, Some(key.clone()), true, &mut ok_guard, Ok(()));
        drop(ok_guard);
        assert!(ok.is_ok());
        assert!(ok_latch.load(Ordering::Acquire));
        assert_eq!(work.custody.key.as_ref(), Some(key));
    }

    #[test]
    fn commit_refusal_keeps_custody_unset_while_uncertain_commit_retains_latch_and_key()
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
            let job = Arc::new(Job::new(
                sample_commit_work(&f, admission.clone())?,
                [0; 32],
                None,
            ));
            let key = IdempotencyKey::new("late-refusal-key")?;
            {
                let mut locked = job.lock().await;
                let work = locked.control()?;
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
                let identity = sample_identity(work);

                // Pre-existing StopRequested refuses if_idle without installing custody key.
                let already_stopping = coordinator
                    .admit_stop_requested_guarded(
                        work,
                        StopRequestedCommit {
                            previous: previous.clone(),
                            identity: identity.clone(),
                            from: ProcessState::StopRequested,
                            stop_key: Some(key.clone()),
                        },
                        Some(&job),
                        &bound()?,
                    )
                    .await
                    .err()
                    .ok_or("StopRequested head must refuse if_idle")?;
                assert!(matches!(
                    already_stopping,
                    StopOutcomeError::Precondition(_)
                ));
                assert!(work.custody.key.is_none());

                // Real commit_fenced_phased refusal leaves custody key unset.
                assert!(
                    coordinator
                        .admit_stop_requested_guarded(
                            work,
                            StopRequestedCommit {
                                previous,
                                identity,
                                from: ProcessState::Running,
                                stop_key: Some(key.clone()),
                            },
                            None,
                            &bound()?,
                        )
                        .await
                        .is_err()
                );
                assert!(work.custody.key.is_none());

                assert_real_latch_lifecycle_cases(work, &key);
            }
            assert!(coordinator.shutdown(&bound()?).await?.complete);
            drop(coordinator);
            release_host(&f, host).await
        })
    }

    async fn read_agent_head(
        coordinator: &LaunchCoordinator,
        admission: se_store::Admission,
        agent_id: AgentId,
        deadline: &Deadline,
    ) -> Result<ProjectionRecord> {
        coordinator
            .store
            .read(admission, deadline, move |cx| {
                se_core::scope::require_present(
                    cx.read
                        .control_target(agent_id)
                        .map_err(|e| se_core::store_error::store_error(&e))?,
                    "test control target",
                    "none",
                )
                .map(|target| target.principal)
            })
            .await
    }

    #[test]
    fn post_planning_cancellation_returns_before_submit_and_releases_live_latch()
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
            let mut work = sample_commit_work(&f, admission.clone())?;
            let previous = read_agent_head(&coordinator, admission.clone(), f.a.clone(), &bound()?).await?;
            let identity = sample_identity(&work);
            let key = IdempotencyKey::new("cancel-after-plan")?;
            let batch_key = key.clone();
            let planned_ok = Arc::new(AtomicBool::new(false));
            let planned_flag = Arc::clone(&planned_ok);
            let cancelled = Arc::new(AtomicBool::new(false));
            let cancel_tx = Arc::clone(&cancelled);
            let deadline = Deadline::new(Duration::from_secs(5), cancelled)?;

            // Arm the real latch guard BEFORE entering commit_fenced_phased.
            let (latch, mut guard) = armed_test_latch();
            let res = coordinator
                .store
                .commit_fenced_phased(admission, &deadline, &None, move |kernel, cx| {
                    let batch = process_commit::advance(
                        kernel,
                        process_commit::ProcessChange {
                            request: batch_key,
                            phase: "stop-requested",
                            previous,
                            identity,
                            edge: (ProcessState::Running, ProcessState::StopRequested),
                        },
                        cx,
                    )?;
                    assert!(!batch.events.is_empty());
                    assert!(batch.request.is_some());
                    planned_flag.store(true, Ordering::Release);
                    // Cancel deterministically right before returning Ok(batch).
                    cancel_tx.store(true, Ordering::Release);
                    Ok(batch)
                })
                .await;
            assert!(planned_ok.load(Ordering::Acquire));
            assert!(
                matches!(&res, Err(FencedCommitError::BeforeSubmit(err)) if err.code() == Code::Cancelled),
                "expected BeforeSubmit(Cancelled)"
            );
            let outcome = finish_stop_commit_result(&mut work, Some(key), true, &mut guard, res);
            drop(guard);
            assert!(matches!(outcome, Err(StopOutcomeError::Execution(_))));
            assert!(!latch.load(Ordering::Acquire));
            assert!(work.custody.key.is_none());

            assert!(coordinator.shutdown(&bound()?).await?.complete);
            drop(coordinator);
            release_host(&f, host).await
        })
    }

    #[test]
    fn submit_admit_owned_cancellation_returns_before_submit_and_releases_live_latch()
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
            let mut work = sample_commit_work(&f, admission.clone())?;
            let previous = read_agent_head(&coordinator, admission.clone(), f.a.clone(), &bound()?).await?;
            let identity = sample_identity(&work);
            let key = IdempotencyKey::new("cancel-in-admit-owned")?;
            let batch_key = key.clone();
            let batch = coordinator
                .store
                .plan(admission, &bound()?, None, move |kernel, cx| {
                    process_commit::advance(
                        kernel,
                        process_commit::ProcessChange {
                            request: batch_key,
                            phase: "stop-requested",
                            previous,
                            identity,
                            edge: (ProcessState::Running, ProcessState::StopRequested),
                        },
                        cx,
                    )
                })
                .await?;
            assert!(!batch.events.is_empty());
            assert!(batch.request.is_some());

            // Saturate all foreground pool permits so submit_lifecycle_fenced_phased blocks
            // inside WriterEnv::lifecycle_phased -> pool.admit_owned with a live deadline.
            let slots = coordinator.store.pool.foreground_admission();
            let available = slots.available_permits();
            assert!(available > 0);
            let held = slots
                .acquire_many_owned(u32::try_from(available)?)
                .await?;

            let cancelled = Arc::new(AtomicBool::new(false));
            let deadline = Deadline::new(Duration::from_secs(5), Arc::clone(&cancelled))?;
            let (latch, mut guard) = armed_test_latch();
            let res = {
                let fut = coordinator
                    .store
                    .submit_lifecycle_fenced_phased(batch, &deadline, None, None);
                tokio::pin!(fut);
                tokio::select! {
                    biased;
                    outcome = &mut fut => {
                        return Err(format!("expected Poll::Pending inside admit_owned, got {}", outcome.is_ok()).into());
                    }
                    () = tokio::task::yield_now() => {}
                }
                // Now cancel while parked in admit_owned and release held slots to wake immediately.
                cancelled.store(true, Ordering::Release);
                drop(held);
                fut.await
            };
            assert!(
                matches!(&res, Err(FencedCommitError::BeforeSubmit(err)) if err.code() == Code::Cancelled),
                "expected BeforeSubmit(Cancelled) from WriterEnv::lifecycle_phased admit_owned"
            );
            let outcome = finish_stop_commit_result(&mut work, Some(key), true, &mut guard, res);
            drop(guard);
            assert!(matches!(outcome, Err(StopOutcomeError::Execution(_))));
            assert!(!latch.load(Ordering::Acquire));
            assert!(work.custody.key.is_none());

            assert!(coordinator.shutdown(&bound()?).await?.complete);
            drop(coordinator);
            release_host(&f, host).await
        })
    }
}
