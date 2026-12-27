//! Bounded retained jobs keyed by the admitted original request. A cancelled
//! connection drops only its waiter; the job keeps process and commit custody.
use super::owned::{JobState, Locked, PendingLaunch, StateLock, Work};
use super::*;
use crate::client::lease::Deadline;
use se_core::ops::{
    LaunchPending, LaunchPendingState, LaunchReply, LaunchResult, agent_launch::LaunchPlan,
};
use se_core::scope::unreadable;
use se_store::Admission;
use se_types::{ErrorBody, Result, SeError};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, watch},
    time::{Instant, timeout_at},
};

#[derive(Clone, Debug)]
pub(super) struct CodexBinding {
    /// Raw login path used to key the durable server record.
    pub raw_login: PathBuf,
    /// Canonical physical login directory when proved at launch/recovery.
    pub canonical_login: Option<PathBuf>,
    /// Exact OS process identity of the shared Codex server bound to this job, when known.
    pub server: Option<se_proc::ProcessIdentity>,
}

/// Readiness leaves six seconds for retained cleanup and two for its
/// response, rather than spending the caller's whole clock first.
pub(super) const LAUNCH_CLEANUP_RESERVE: Duration = Duration::from_secs(8);

pub(super) struct LaunchHandoff {
    pub images: Option<crate::harness::grapt_process::ImagePair>,
    pub qualified_command: Option<super::launch_util::QualifiedCommand>,
    pub takeover: Option<(
        se_core::ops::agent_launch::TakeoverReport,
        tokio::sync::OwnedMutexGuard<()>,
    )>,
}

#[derive(Default)]
pub(super) struct Jobs(pub Mutex<BTreeMap<String, Arc<Job>>>);
type Reply = Option<std::result::Result<LaunchResult, ErrorBody>>;

pub(super) struct Job {
    intent: [u8; 32],
    pub target: (se_types::ProjectId, se_types::AgentId),
    pub session: se_types::SessionId,
    pub lifecycle: se_types::LifecycleId,
    /// Fixed for the lifecycle; lets a login's shared server count its agents.
    pub provider: se_store::Provider,
    /// Login and shared-server binding for this Codex job (for per-server accounting).
    pub codex_login: Mutex<Option<CodexBinding>>,
    pub recovered_exited: bool,
    /// Immutable metadata shared with Work; pending replies never wait on its lock.
    pending: Mutex<Option<Arc<PendingLaunch>>>,
    pub state: Arc<AsyncMutex<JobState>>,
    pub ready: watch::Sender<Reply>,
    pub settled: AtomicBool,
    pub progress: watch::Sender<()>,
    pub mail_pending: AtomicBool,
    pub mail_reoffer: AtomicBool,
    /// A Chief of Staff wake's re-offer: it runs only if, when the offer is
    /// reserved, the project is still attached to this Chief of Staff and
    /// the agent still leads it.
    pub chief_reoffer: Mutex<Option<se_store::ChiefRef>>,
    pub capture_pending: AtomicBool,
    pub wake: Arc<events::Wake>,
    pub task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub fault: Mutex<Option<String>>,
}
impl Job {
    pub(super) fn new(work: Work, intent: [u8; 32], codex_login: Option<CodexBinding>) -> Self {
        Self {
            intent,
            recovered_exited: work.custody.reconciled(),
            fault: Mutex::new(matches!(work.launch, owned::Launch::RecoverProvider).then(|| {
                format!(
                    "Restoring {:?} provider control for agent {} ({}) in its original session {}",
                    work.meta.provider, work.meta.agent.name, work.meta.agent.id, work.meta.session
                )
            })),
            target: (work.meta.project.id.clone(), work.meta.agent.id.clone()),
            session: work.meta.session.clone(),
            lifecycle: work.meta.lifecycle.clone(),
            provider: work.meta.provider,
            codex_login: Mutex::new(codex_login),
            pending: Mutex::new(match &work.launch {
                owned::Launch::Fresh(start) => Some(start.request.clone()),
                owned::Launch::Recovered | owned::Launch::RecoverProvider => None,
            }),
            wake: work.wake.clone(),
            state: Arc::new(AsyncMutex::new(JobState::Active(Box::new(work)))),
            ready: watch::channel(None).0,
            settled: AtomicBool::new(false),
            progress: watch::channel(()).0,
            mail_pending: AtomicBool::new(true),
            mail_reoffer: AtomicBool::new(false),
            chief_reoffer: Mutex::new(None),
            capture_pending: AtomicBool::new(false),
            task: Mutex::new(None),
        }
    }

    pub fn profile(&self) -> Result<Option<String>> {
        let pending = self
            .pending
            .lock()
            .map_err(|_| error("launch profile", "poisoned slot"))?;
        Ok(pending
            .as_ref()
            .map(|launch| launch.plan.resolved.name.clone()))
    }
    pub fn mark_settled(&self) -> bool {
        if self.settled.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.progress.send_replace(());
        true
    }

    pub async fn lock(&self) -> Locked<'_> {
        Locked {
            job: self,
            state: self.state.clone().lock_owned().await,
        }
    }

    fn evictable(&self) -> bool {
        self.settled.load(Ordering::Acquire)
            && self.task.lock().is_ok_and(|task| {
                task.as_ref()
                    .is_none_or(tokio::task::JoinHandle::is_finished)
            })
    }

    /// Inspection and release do not interrupt startup. Leave time to return a
    /// named refusal instead of spending the caller's IPC clock on its lock.
    pub(super) async fn control_state(&self, deadline: &Deadline) -> Result<Locked<'_>> {
        deadline.remaining()?;
        if let Ok(state) = self.state.clone().try_lock_owned() {
            return Ok(Locked { job: self, state });
        }
        let refused = || {
            let pending = self.wake.awaiting_window.load(Ordering::Acquire);
            SeError::new(se_types::Detail::LaunchFailed(
                se_types::details::LaunchFailed {
                    subject: "agent control".into(),
                    reason: if pending {
                        "This agent is still completing setup in its welcome or workspace trust window. No replacement or release was performed."
                    } else {
                        "This agent is busy finishing its launch or another control request. No replacement or release was performed."
                    }.into(),
                    next_step: if pending {
                        "Finish setup in the existing window, or stop this agent explicitly to cancel the pending launch before retrying."
                    } else {
                        "Retry after the current operation finishes; stop this agent explicitly to cancel a pending launch."
                    }.into(),
                },
            ))
        };
        if self.wake.awaiting_window.load(Ordering::Acquire) {
            return Err(refused());
        }
        let bound = deadline.stage(Duration::from_secs(1))?;
        timeout_at(Instant::from_std(bound.at()), self.lock())
            .await
            .map_err(|_| refused())
    }
}
enum AdmittedJob {
    New(Arc<Job>, StateLock),
    Running(Arc<Job>),
}

fn ready_reply(ready: &watch::Receiver<Reply>) -> Option<Result<LaunchReply>> {
    ready.borrow().clone().map(|result| {
        result
            .map(LaunchReply::from)
            .map_err(|body| SeError { body, cause: None })
    })
}

impl LaunchCoordinator {
    /// Includes prepared launches and unresolved cleanup, not just providers
    /// currently running. The host's one empty-host timer may arm only at zero.
    pub fn subscribe_activity(&self) -> watch::Receiver<u32> {
        self.activity.subscribe()
    }
    fn admit_job(
        &self,
        plan: LaunchPlan,
        admission: Admission,
        takeover: Option<se_core::ops::agent_launch::TakeoverReport>,
        #[cfg(feature = "remote")] permit: Option<crate::remote::auth::AdmissionPermit>,
    ) -> Result<AdmittedJob> {
        let key = format!(
            "{:?}/{:?}/{}",
            admission.scope, admission.actor, plan.input.idempotency_key
        );
        let intent = Sha256::digest(
            serde_json::to_vec(&plan.input.intent(&plan.agent.id)?)
                .map_err(|e| error("launch intent", e))?,
        )
        .into();
        let mut jobs = self
            .jobs
            .0
            .lock()
            .map_err(|_| SeError::invalid("launch supervisors", "unpoisoned registry"))?;
        if self.stopping.load(Ordering::Acquire) {
            return Err(unreadable(
                "launch admission",
                "shutdown began before lifecycle reservation",
            ));
        }
        let mismatch =
            || SeError::invalid("launch request key", "the original arguments and target");
        if let Some(job) = jobs.get(&key) {
            return (job.intent == intent)
                .then(|| AdmittedJob::Running(job.clone()))
                .ok_or_else(mismatch);
        }
        let target = (plan.project.id.clone(), plan.agent.id.clone());
        if jobs
            .values()
            .any(|job| job.target == target && !job.settled.load(Ordering::Acquire))
        {
            return Err(SeError::invalid(
                "launch target",
                "stop or finish the existing launch before starting a different request",
            ));
        }
        // Keep only a bounded result cache. Retained store receipts
        // remain authoritative after eviction; no duplicate C1 spawns.
        let bound = (self.options.maximum_sessions as usize)
            .saturating_mul(4)
            .max(16);
        if jobs.len() >= bound
            && let Some(old) = jobs
                .iter()
                .find(|(_, j)| j.evictable())
                .map(|(k, _)| k.clone())
        {
            jobs.remove(&old);
        }
        if jobs.len() >= bound {
            return Err(SeError::invalid(
                "launch capacity",
                "resolve retained active/cleanup jobs before launching more agents",
            ));
        }
        let work = Work::new(
            PendingLaunch {
                plan: Arc::new(plan),
                takeover,
            },
            admission,
        );
        #[cfg(feature = "remote")]
        let mut work = work;
        #[cfg(feature = "remote")]
        {
            work.remote_permit = permit;
        }
        let job = Arc::new(Job::new(work, intent, None));
        // Own startup before publishing the slot. A concurrent stop can
        // neither settle an unanswered launch nor race its first action.
        let startup = job
            .state
            .clone()
            .try_lock_owned()
            .map_err(|e| error("new launch", e))?;
        jobs.insert(key, job.clone());
        self.inc_activity();
        Ok(AdmittedJob::New(job, startup))
    }
    fn spawn_launch_task(
        self: &Arc<Self>,
        job: &Arc<Job>,
        startup: StateLock,
        retained_deadline: Deadline,
        launch_guard: tokio::sync::OwnedMutexGuard<()>,
        images: Option<crate::harness::grapt_process::ImagePair>,
        qualified_command: Option<super::launch_util::QualifiedCommand>,
    ) -> Result<()> {
        let (coordinator, owned) = (self.clone(), job.clone());
        let sign_in = crate::launch_sign_in::current(); // `None` for a host restore.
        let mut slot = job
            .task
            .lock()
            .map_err(|_| error("launch task", "poisoned task slot"))?;
        let task = self.store.pool.handle().spawn(async move {
            let completed = crate::runtime::tasks::caught(async {
                let deadline = retained_deadline;
                let mut locked = Locked { job: &owned, state: startup };
                let Some(state) = locked.active() else {
                    owned.ready.send_replace(Some(Err(error("launch", "lifecycle already closed").body)));
                    return;
                };
                let mut launch_guard = Some(launch_guard);
                let start = crate::launch_sign_in::scope(
                    sign_in,
                    Box::pin(coordinator.start(
                        state,
                        &mut launch_guard,
                        images,
                        qualified_command,
                        &deadline,
                    )),
                );
                let started = crate::runtime::tasks::caught(start, false).await
                    .unwrap_or_else(|()| Err(error("launch session task", "panicked with its original key and partial custody retained; reconcile before retry")));
                // Drop any still-held pre-C1 launch guard unconditionally on
                // every failure or panic path before cleanup/caching.
                drop(launch_guard);
                let mut timing = match &mut state.launch {
                    owned::Launch::Fresh(start) => start.startup_timing.take(),
                    owned::Launch::Recovered | owned::Launch::RecoverProvider => None,
                };
                match started {
                    Ok(output) => {
                        owned.ready.send_replace(Some(Ok(output)));
                        drop(locked);
                        coordinator.monitor_protected(owned.clone()).await;
                    }
                    Err(original) => {
                        if let Some(timing) = &mut timing {
                            timing.freeze();
                        }
                        match coordinator.retain_expired_window(state).await {
                            Ok(true) => {
                                owned.ready.send_replace(Some(Err(coordinator.expired_window_error(state).body)));
                                drop(locked);
                                coordinator.monitor_protected(owned.clone()).await;
                                return;
                            }
                            Ok(false) => (),
                            Err(failure) => {
                                state.cleanup.failure = Some(failure.body);
                            }
                        }
                        let cleanup = Deadline::idle().and_then(|value| value.stage(std::time::Duration::from_secs(6)));
                        let result = match cleanup { Ok(cleanup) => coordinator.cleanup_failed(state, &cleanup).await, Err(error) => Err(error) };
                        let cleaned = result.is_ok();
                        let failure = match result {
                            Ok(()) => original.body,
                            Err(cleanup) => {
                                state.cleanup.failure = Some(cleanup.body.clone());
                                if matches!(original.body.detail(), se_types::Detail::LaunchFailed(_)) {
                                    super::readiness::refused(&owned.target.1, "provider readiness with retained cleanup", format!("launch={original}; cleanup remains unproved: {cleanup}")).body
                                } else {
                                    se_core::scope::unreadable("launch failed with retained cleanup", &format!("launch={original}; cleanup={cleanup}; retry the original request identity to inspect its retained custody")).body
                                }
                            }
                        };
                        let failure = match timing {
                            Some(timing) => timing.report(failure, &owned.target.1),
                            None => failure,
                        };
                        owned.ready.send_replace(Some(Err(failure)));
                        if cleaned {
                            coordinator.settle(&owned);
                        } else {
                            drop(locked);
                            coordinator.monitor_protected(owned.clone()).await;
                        }
                    }
                }
            }, false).await;
            if completed.is_err() {
                let failure = error("session supervisor", "panicked; original lifecycle custody remains retained for explicit stop or reconciliation");
                if let Ok(mut fault) = owned.fault.lock() { *fault = Some("session supervisor panicked; explicit reconciliation required".into()); }
                owned.ready.send_replace(Some(Err(failure.body)));
            }
        });
        *slot = Some(task);
        Ok(())
    }
    pub(super) async fn launch_prepared(
        self: &Arc<Self>,
        plan: LaunchPlan,
        admission: Admission,
        deadline: &Deadline,
        handoff: LaunchHandoff,
        #[cfg(feature = "remote")] permit: Option<crate::remote::auth::AdmissionPermit>,
    ) -> Result<LaunchReply> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(unreadable(
                "launch admission",
                "the host is joining its owned processes; reconnect after shutdown completes",
            ));
        }
        let retained_deadline = deadline
            .retained()
            .stage(deadline.remaining()?.saturating_sub(LAUNCH_CLEANUP_RESERVE))?;
        let attended = !plan.input.detach && plan.profile.provider == se_store::Provider::Claude;
        let waiter = if attended {
            // The CLI's call budget also covers cold host startup. Return a
            // useful pending result before that client clock expires; this
            // does not shorten native custody or the human onboarding wait.
            deadline.stage(
                deadline
                    .remaining()?
                    .saturating_sub(Duration::from_secs(2))
                    .min(Duration::from_secs(15)),
            )?
        } else {
            deadline.clone()
        };
        // Serialize job-slot admission with any active takeover for this agent
        // through C1 reservation; the guard drops immediately after C1 (or on
        // any pre-C1 error/panic) inside the retained launch task.
        let (takeover, launch_guard) = match handoff.takeover {
            Some((report, guard)) => (Some(report), guard),
            None => (
                None,
                self.lock_agent_launch(&plan.project.id, &plan.agent.id, deadline)
                    .await?,
            ),
        };
        let admitted = self.admit_job(
            plan,
            admission,
            takeover,
            #[cfg(feature = "remote")]
            permit,
        )?;
        let job = match admitted {
            AdmittedJob::New(job, startup) => {
                self.spawn_launch_task(
                    &job,
                    startup,
                    retained_deadline,
                    launch_guard,
                    handoff.images,
                    handoff.qualified_command,
                )?;
                job
            }
            AdmittedJob::Running(job) => {
                drop(launch_guard);
                job
            }
        };
        self.wait_for_launch(&job, deadline, &waiter, attended)
            .await
    }

    async fn wait_for_launch(
        &self,
        job: &Job,
        deadline: &Deadline,
        waiter: &Deadline,
        attended: bool,
    ) -> Result<LaunchReply> {
        let mut ready = job.ready.subscribe();
        loop {
            if let Some(reply) = ready_reply(&ready) {
                return reply;
            }
            match timeout_at(Instant::from_std(waiter.at()), ready.changed()).await {
                Ok(changed) => changed.map_err(|e| error("launch supervisor result", e))?,
                Err(_) => {
                    // Completion can race either waiter. Prefer the witnessed outcome.
                    if let Some(reply) = ready_reply(&ready) {
                        return reply;
                    }
                    if !attended {
                        return Err(unreadable(
                            "launch request wait",
                            "the agent may still be starting or running. Retry the original request with the same key",
                        ));
                    }
                    deadline.remaining()?;
                    job.wake.require_startup()?;
                    let state = if job.wake.awaiting_window.load(Ordering::Acquire) {
                        LaunchPendingState::SetupNeeded
                    } else {
                        LaunchPendingState::Starting
                    };
                    let pending = job
                        .pending
                        .lock()
                        .map_err(|_| error("launch metadata", "poisoned slot"))?;
                    let Some(launch) = pending.as_ref() else {
                        return ready_reply(&ready).ok_or_else(|| {
                            error("launch pending metadata", "missing launch reply")
                        })?;
                    };
                    return Ok(LaunchReply::Pending(Box::new(LaunchPending::new(
                        &launch.plan,
                        state,
                        &self.options.home,
                        launch.takeover.clone(),
                    ))));
                }
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::runtime::test_support::{
        Check, bound, coordinator_options, prepared_host, present, release_host, request, revision,
        session,
    };
    use live_work::tests::{planned, rooted_agent};
    use se_core::ops::{
        AgentShow, AnyOutput, agent_status,
        agent_stop::StopTarget,
        stop_plan::{ControlAgent, ExpectedLifecycle, StopPlan},
    };
    use se_store::{EventBody, InputText, WriterClient};

    #[test]
    fn settled_launch_drops_plan_but_replays_and_joins_the_monitor() -> Check {
        let f = rooted_agent()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let c = LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
            let admission = c.owner_project_admission(&f.project);
            let (plan, _) = planned(&c, &admission, &f.a).await?;
            let AdmittedJob::New(job, startup) = c.admit_job(
                plan.clone(),
                admission.clone(),
                None,
                #[cfg(feature = "remote")]
                None,
            )?
            else {
                return Err("expected a new job".into());
            };
            assert!(job.state.try_lock().is_err());
            let original = SeError::invalid("fixture launch", "refused before reservation");
            let reason = original.body.message();
            let owned::Launch::Fresh(start) = &startup.active().ok_or("closed startup")?.launch
            else {
                return Err("missing plan".into());
            };
            let weak = Arc::downgrade(&start.request.plan);
            assert!(weak.upgrade().is_some());
            let locked = Locked {
                job: &job,
                state: startup,
            };
            job.ready.send_replace(Some(Err(original.body)));
            let (release, wait) = tokio::sync::oneshot::channel();
            let done = Arc::new(AtomicBool::new(false));
            let finished = done.clone();
            *job.task.lock().map_err(|_| "task slot poisoned")? = Some(tokio::spawn(async move {
                if wait.await.is_ok() {
                    finished.store(true, Ordering::Release);
                }
            }));
            c.settle(&job);
            drop(locked);
            assert!(weak.upgrade().is_none());
            assert!(!job.evictable());
            let replay = c
                .launch_prepared(
                    plan,
                    admission,
                    &bound()?,
                    LaunchHandoff {
                        images: None,
                        qualified_command: None,
                        takeover: None,
                    },
                    #[cfg(feature = "remote")]
                    None,
                )
                .await
                .err()
                .ok_or("lost original refusal")?;
            assert_eq!(replay.body.message(), reason);
            let deadline = bound()?;
            let drain = c.shutdown(&deadline);
            tokio::pin!(drain);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut drain)
                    .await
                    .is_err()
            );
            release.send(()).map_err(|_| "monitor disappeared")?;
            assert!(drain.await?.complete);
            assert!(done.load(Ordering::Acquire));
            release_host(&f, host).await
        })
    }

    fn recovered(plan: &LaunchPlan, admission: Admission) -> Work {
        use se_proc::{
            ContainmentGuarantee, EnumerationExtent, Population, RemainingScope, RootWitness,
            ScopeExitBasis, ScopeIdentity, ScopeObservation, StopWitness, UncontainedReason,
        };
        let mut work = Work::recovered(owned::LifecycleMetadata::from_launch(plan), admission);
        let scope = ScopeIdentity::LinuxPrepared { nonce: [8; 16] };
        work.custody.mark_reconciled(StopWitness {
            lifecycle: plan.lifecycle.clone(),
            root: RootWitness::UnpublishedScope,
            scope: scope.clone(),
            scope_exit: ScopeObservation {
                scope,
                remaining: RemainingScope {
                    population: Population::Empty,
                    known_live: vec![],
                    extent: EnumerationExtent::Complete,
                    observed_at_unix_ns: 1_700_000_000_000_000_000,
                },
                exit_basis: Some(ScopeExitBasis::ObservedEmpty),
            },
            observed_at_unix_ns: 1_700_000_000_000_000_000,
            guarantee: ContainmentGuarantee::Uncontained {
                reason: UncontainedReason::NoDelegation,
            },
        });
        work.custody.release = owned::Release::Released;
        work.retirement.session_retired = true;
        work.retirement.process_retired = true;
        work.session = owned::SessionPhase::Inactive;
        work.meta.capture = true;
        work.meta.provider = se_store::Provider::Acp;
        work.capture
            .set_failure(SeError::invalid("capture", "closed protocol").body, false);
        work
    }

    #[test]
    fn recovered_exit_survives_settlement_for_status_relaunch_and_scoped_capture_retry() -> Check {
        let f = rooted_agent()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(check_recovery(&f, &rt))
    }

    async fn check_recovery(
        f: &crate::runtime::test_support::Fixture,
        rt: &tokio::runtime::Runtime,
    ) -> Check {
        let host = prepared_host(f, rt).await?;
        let c = LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
        let admission = c.owner_project_admission(&f.project);
        let (plan, _) = planned(&c, &admission, &f.a).await?;
        let job = c.retain_recovered(recovered(&plan, admission.clone()))?;
        let locked = job.lock().await;
        c.settle(&job);
        drop(locked);
        let mut record = plan.control.principal.clone();
        record.current.body = EventBody::ProcessRegistered {
            identity: Box::new(se_store::ProcessIdentityRecord {
                record: plan.lifecycle.clone(),
                principal: se_store::Actor::Agent(f.a.clone()),
                session: Some(plan.session.clone()),
                root_identity: se_store::RootIdentityState::Unpublished,
                instance: se_store::RecordedIdentity::Absent {
                    reason: "preparation".into(),
                },
                custody: se_store::NativeCustody {
                    format_version: 1,
                    record: vec![],
                },
                containment: se_store::ContainmentFact::NotLaunched,
            }),
            initial: se_store::ProcessState::Starting,
        };
        assert!(
            c.close_recovered_exit(&plan, &record, true, &bound()?)
                .await?
        );
        let input = AgentShow {
            target_agent_id: Some(f.a.clone()),
        };
        let mut output = c
            .store
            .read(admission.clone(), &bound()?, move |cx| {
                agent_status::show(input, cx)
            })
            .await?;
        let mut row = present(output.agent)?;
        row.session.session_id = Some(plan.session.clone());
        output.agent = se_types::Read::Present { value: row };
        let AnyOutput::AgentShow(show) = c.observe_provider_output(output.into())? else {
            return Err("not agent status".into());
        };
        assert!(
            matches!(present(show.value.agent)?.provider_activity,Some(se_types::Read::Absent {checked}) if checked.contains("settled"))
        );
        let newer = session::session()?;
        for (key, event) in [
            ("prepare-newer", session::prepared(f, &newer, &f.a)),
            (
                "retire-newer",
                EventBody::SessionRevoked {
                    session: newer,
                    expected: revision(1)?,
                    reason: InputText::Inline("cancelled".into()),
                },
            ),
        ] {
            c.store
                .writer
                .submit(f.batch(admission.clone(), Some(request(key)?), vec![event])?)?
                .await?;
        }
        let target = ControlAgent {
            target: StopTarget {
                project: plan.project,
                agent: plan.agent,
                session_id: Some(plan.session.clone()),
                launch_id: None,
                provider: se_types::Provider::Acp,
                process: None,
            },
            control: plan.control,
            expected: Some(ExpectedLifecycle {
                session: plan.session,
                lifecycle: plan.lifecycle,
            }),
            expected_session_id: None,
        };
        let stop = StopPlan {
            input: serde_json::from_value(
                serde_json::json!({"target_agent_id":f.a,"idempotency_key":"retry-capture"}),
            )?,
            projects: vec![],
            targets: vec![target],
        };
        let retry = c.stop_selected(stop, admission, None, &bound()?).await?;
        assert_eq!(retry.result, "capture-incomplete", "{retry:?}");
        assert!(job.state.lock().await.capture_owed());
        drop(c);
        release_host(f, host).await
    }
}
