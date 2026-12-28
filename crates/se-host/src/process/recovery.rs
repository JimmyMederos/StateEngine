//! Reconcile the protected inventory once, before listener readiness. A bad
//! observation fences its own agent; it never grants a new launch or signal.
mod metadata;
mod provider;
use super::{
    owned::{LifecycleMetadata, SessionPhase, Work},
    supervisor::Job,
    *,
};
use crate::client::lease::Deadline;
use se_core::ops::process_commit;
use se_core::scope::{require_present, unreadable};
use se_proc::{CheckpointKind, ProcessRuntime, RecoveryOutcome};
use se_store::{Actor, Admission, EventBody, OwnerGuardProcess, ProcessState, Scope, Snapshot};
use se_types::{Read, RecoveryPendingReason, Result};

#[derive(Default)]
pub struct Reconciliation {
    pub adopted: u32,
    pub exited: u32,
    pub unproved: Vec<String>,
}
fn retained_failure(
    previous: &se_store::ProjectionRecord,
) -> Option<process_commit::Reconciliation> {
    if let EventBody::ProcessTransition {
        to: ProcessState::StopUnproved | ProcessState::Lost,
        outcome,
        recovery_reason,
        ..
    } = &previous.current.body
    {
        return Some(process_commit::Reconciliation {
            detail: outcome.clone(),
            recovery_reason: *recovery_reason,
        });
    }
    None
}

struct RecoveredProcess {
    previous: se_store::ProjectionRecord,
    process: se_proc::OwnedProcess,
    record: Box<se_proc::ProcessRecord>,
    state: ProcessState,
}

impl LaunchCoordinator {
    /// Restore cleanup custody and report whether the manifest recorded
    /// an initial task for a staying helper.
    pub(super) async fn restore_cleanup(
        &self,
        work: &mut Work,
        deadline: &Deadline,
    ) -> Result<bool> {
        let lease = self.capability_admission.lease()?;
        let meta = work.meta.clone();
        let reader = self.store.reader.clone();
        let generation = self.store.generation;
        let (pin, files, initial_task) = self
            .store
            .pool
            .run_owned(deadline, move || {
                let state = &lease.files.0;
                if let Some(restored) = files::restore(state, &meta)? {
                    return Ok((Some(restored.pin), restored.files, restored.initial_task));
                }
                // C1 can precede publication of the cleanup manifest. Only the
                // exact protected pin may have been published in that interval.
                let directory = files::directory(state.root(), &meta.session)?;
                let Some(held) = state
                    .child_directory(&directory)
                    .map_err(|e| error("launch cleanup inventory", e))?
                else {
                    return Ok((None, Vec::new(), false));
                };
                let entries = held
                    .list_names(&directory)
                    .map_err(|e| error("launch cleanup inventory", e))?;
                if entries.len() > 16 {
                    return Err(error(
                        "launch cleanup inventory",
                        "finite recovery bound exceeded; preserve the original inventory",
                    ));
                }
                for entry in entries {
                    if entry.file_name().is_none_or(|name| name != "pin")
                        && !files::retain_recovery_artifact(&held, &entry)?
                    {
                        return Err(error(
                            "launch cleanup inventory",
                            "unmanifested files remain; preserve them for owner reconciliation",
                        ));
                    }
                }
                if state
                    .readback(&directory.join("pin"))
                    .map_err(|e| error("retained pin presence", e))?
                    .is_none()
                {
                    return Ok((None, Vec::new(), false));
                }
                let secret = se_proc::read_session_pin(state, meta.session.as_str())
                    .map_err(|e| error("retained launch pin", e))?;
                use sha2::{Digest, Sha256};
                let digest = Sha256::digest(secret.expose()).into();
                crate::runtime::executor::with_phase(
                    reader.read_phase().map_err(store_error)?,
                    |phase| {
                        let owner = se_core::scope::require_present(
                            phase
                                .runtime_owner()
                                .map_err(|e| se_core::store_error::store_error(&e))?,
                            "pin recovery generation",
                            "Keep current writer ownership.",
                        )?;
                        if owner.generation != generation {
                            return Err(error("pin recovery generation", "owner changed"));
                        }
                        let credential = se_core::scope::require_present(
                            phase
                                .credential(digest)
                                .map_err(|e| se_core::store_error::store_error(&e))?,
                            "retained session pin",
                            "Keep its exact committed credential hash.",
                        )?;
                        if credential.session != meta.session
                            || credential.agent != meta.agent.id
                            || credential.project != meta.project.id
                            || credential.purpose != "session"
                        {
                            return Err(error("retained pin credential", "identity differs"));
                        }
                        Ok((Some(digest), Vec::new(), false))
                    },
                )
            })
            .await?;
        work.cleanup.pin_hash = pin;
        work.cleanup.pin_file_hash = pin;
        work.cleanup.files = files;
        work.cleanup.known = true;
        Ok(initial_task)
    }
    fn spawn_monitor(self: &Arc<Self>, job: &Arc<Job>, subject: &'static str) -> Result<()> {
        let mut slot = job
            .task
            .lock()
            .map_err(|_| error(subject, "poisoned task slot"))?;
        if job.settled.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        let (coordinator, owned) = (self.clone(), job.clone());
        *slot = Some(self.store.pool.handle().spawn(async move {
            coordinator.monitor_protected(owned).await;
        }));
        Ok(())
    }
    fn record_exited_debt(
        &self,
        retained: &OwnerGuardProcess,
        outcome: &Result<RecoveryOutcome>,
        report: &mut Reconciliation,
    ) -> Result<()> {
        let lifecycle = &retained.identity.record;
        let reason = match outcome {
            Err(error) => error.to_string(),
            Ok(RecoveryOutcome::Unproved { error, .. }) => format!("{error:?}"),
            _ => "native outcome does not confirm the committed exit".into(),
        };
        let credential_debt = retained
            .identity
            .session
            .as_ref()
            .map(|session| {
                format!("session {session}: session/http credential revocation remains unproved")
            })
            .unwrap_or_else(|| {
                "session binding absent; credential cleanup scope is unknown".into()
            });
        self.retain_orphan(lifecycle)?;
        report.unproved.push(format!(
            "{lifecycle}: committed exit retained; cleanup unproved: {reason}; {credential_debt}"
        ));
        Ok(())
    }
    async fn adopt_recovered(
        self: &Arc<Self>,
        mut work: Work,
        recovered: RecoveredProcess,
        deadline: &Deadline,
        report: &mut Reconciliation,
    ) -> Result<()> {
        let lifecycle = work.meta.lifecycle.clone();
        let process = Arc::new(recovered.process);
        let (native, owned, wake) = (self.native.clone(), process.clone(), work.wake.clone());
        let watch_failure = match self
            .on_pool(deadline, move || {
                native
                    .watch_exit(&owned, wake)
                    .map_err(|e| error("recovered exit subscription", e))
            })
            .await
        {
            Ok(watch) => {
                work.custody.exit_watch = Some(watch);
                None
            }
            Err(error) => Some(error),
        };
        work.process = Some(process);
        work.execution = owned::Execution::Observed((*recovered.record).clone());
        let (root, at) = (recovered.record.root.clone(), deadline.at());
        match self
            .on_pool(deadline, move || super::launch_util::view(&root, at))
            .await
        {
            Ok(view) => work.process_view = Some(view),
            Err(error) => work.cleanup.failure = Some(error.body),
        }
        let mut failure = watch_failure;
        if let Err(error) = self.retire_unactivated(&mut work, deadline).await {
            failure = Some(error);
        }
        if let Some(error) = &failure {
            report.unproved.push(format!("{lifecycle}: {error}"));
            work.cleanup.failure = Some(error.body.clone());
        }
        let stopping = matches!(
            recovered.state,
            ProcessState::StopRequested | ProcessState::StopUnproved
        );
        let target = if failure.is_some() || stopping {
            ProcessState::StopUnproved
        } else {
            ProcessState::Running
        };
        let identity = native_record::identity_meta(
            &work.meta,
            CheckpointKind::Process(*recovered.record.clone()),
            Some((&recovered.record.root, recovered.record.argv_sha256)),
            Some(recovered.record.guarantee),
            &self.options.epoch.owner.fields().boot,
        )?;
        // A second restart does not retry an unproved stop. Keep its cause
        // even when the new host can observe the root again.
        let result = if let Some(error) = &failure {
            process_commit::Reconciliation {
                detail: error.to_string(),
                recovery_reason: Some(RecoveryPendingReason::OwnershipUnproved),
            }
        } else if stopping {
            retained_failure(&recovered.previous).unwrap_or_else(|| {
                process_commit::Reconciliation {
                    detail: "The previous stop has no exit witness.".into(),
                    recovery_reason: Some(RecoveryPendingReason::OwnershipUnproved),
                }
            })
        } else {
            process_commit::Reconciliation {
                detail: "successor host verified and retained native custody".into(),
                recovery_reason: None,
            }
        };
        self.commit_reconcile(
            recovered.previous,
            identity,
            target,
            result,
            work.admission.clone(),
            deadline,
        )
        .await?;
        let serving = work.session.active() && !work.retirement.session_retired;
        if failure.is_none() && serving && !stopping {
            work.launch = owned::Launch::RecoverProvider;
        }
        let job = self.retain_recovered(work)?;
        if failure.is_none() {
            self.spawn_monitor(&job, "recovered monitor")?;
        }
        report.adopted = report.adopted.saturating_add(1);
        Ok(())
    }
    async fn retire_unactivated(&self, work: &mut Work, deadline: &Deadline) -> Result<()> {
        if !work.session.active() && !work.retirement.session_retired {
            self.retire_session(work, "prepared launch interrupted before C3", deadline)
                .await?;
        }
        Ok(())
    }
    async fn restore_work_state(
        &self,
        work: &mut Work,
        previous: &se_store::ProjectionRecord,
        state: ProcessState,
        deadline: &Deadline,
    ) {
        if let Err(error) = self.restore_capture_status(work, deadline).await {
            work.capture.set_failure(error.body, false);
        }
        match self.restore_cleanup(work, deadline).await {
            Ok(true) => work.restore_initial_task(previous, state),
            Ok(false) => {}
            Err(error) => work.cleanup.failure = Some(error.body),
        }
        if work.meta.provider == se_store::Provider::Grapt
            && let Err(error) = self.restore_grapt_work(work, deadline).await
        {
            work.cleanup.failure = Some(error.body);
        }
    }
    async fn load_retained_process(
        &self,
        retained: &OwnerGuardProcess,
        admission: &Admission,
        deadline: &Deadline,
    ) -> Result<(se_store::ProjectionRecord, Result<RecoveryOutcome>)> {
        let id = retained.identity.record.clone();
        let previous = self
            .store
            .read(admission.clone(), deadline, move |cx| {
                require_present(
                    cx.read.process(id).map_err(store_error)?,
                    "retained process",
                    "Keep its recorded identity for owner reconciliation.",
                )
            })
            .await?;
        if previous.revision != retained.revision {
            return Err(unreadable(
                "startup custody",
                "inventory revision changed before reconciliation",
            ));
        }
        let outcome = match se_proc::decode_checkpoint(
            retained.identity.custody.format_version,
            &retained.identity.custody.record,
        )
        .map_err(|e| error("startup native checkpoint", e))
        {
            Ok(checkpoint) => self.observe_recovery(checkpoint, retained, deadline).await,
            Err(error) => Err(error),
        };
        Ok((previous, outcome))
    }
    fn monitor_recovered_exit(
        self: &Arc<Self>,
        mut work: Work,
        witness: se_proc::StopWitness,
        report: &mut Reconciliation,
    ) -> Result<()> {
        work.custody.mark_reconciled(witness.clone());
        work.custody.method =
            Some(crate::reboot::exit_reason(&witness, "native-reconciliation").into());
        // Trusted capture opens at listener publication. Keep the
        // exited lifecycle until its monitor can capture the tail;
        // startup must not retire it behind the readiness fence.
        let job = self.retain_recovered(work)?;
        self.spawn_monitor(&job, "recovered exit monitor")?;
        report.exited = report.exited.saturating_add(1);
        Ok(())
    }

    async fn reconcile_one(
        self: &Arc<Self>,
        retained: OwnerGuardProcess,
        deadline: &Deadline,
        report: &mut Reconciliation,
    ) -> Result<()> {
        let admission = Admission {
            scope: Scope::Project(retained.project.clone()),
            actor: Actor::Human(self.human.clone()),
            session: None,
            generation: self.store.generation.get(),
        };
        let lifecycle = retained.identity.record.clone();
        // Read the exact immutable source under the new owner, rather than
        // converting the boot inventory itself into authority.
        let (previous, outcome) = self
            .load_retained_process(&retained, &admission, deadline)
            .await?;
        // A committed exit is terminal. A failed or contradictory new probe
        // leaves cleanup debt; it cannot resurrect the process through Lost.
        if retained.state == ProcessState::Exited
            && !matches!(&outcome, Ok(RecoveryOutcome::Exited(_)))
        {
            return self.record_exited_debt(&retained, &outcome, report);
        }
        let mut work = match self
            .recovery_metadata(&retained, admission.clone(), deadline)
            .await
        {
            Ok((meta, phase, retired)) => {
                let mut work = Work::recovered(meta, admission.clone());
                work.session = phase;
                work.retirement.session_retired = retired;
                work
            }
            Err(error) => {
                let failure =
                    retained_failure(&previous).unwrap_or_else(|| process_commit::Reconciliation {
                        detail: error.to_string(),
                        recovery_reason: Some(RecoveryPendingReason::Unknown),
                    });
                self.mark_recovery_unproved(
                    previous,
                    retained.identity,
                    failure,
                    admission,
                    deadline,
                )
                .await?;
                self.retain_orphan(&lifecycle)?;
                report
                    .unproved
                    .push(format!("{lifecycle}: metadata unavailable: {error}"));
                return Ok(());
            }
        };
        self.restore_work_state(&mut work, &previous, retained.state, deadline)
            .await;
        let mut reason = match outcome {
            Ok(RecoveryOutcome::Recovered { process, record }) => {
                let recovered = RecoveredProcess {
                    previous,
                    process,
                    record,
                    state: retained.state,
                };
                return self
                    .adopt_recovered(work, recovered, deadline, report)
                    .await;
            }
            Ok(RecoveryOutcome::Exited(witness)) => {
                self.monitor_recovered_exit(work, *witness, report)?;
                return Ok(());
            }
            Ok(RecoveryOutcome::Unproved { error, .. }) => format!("StopUnproved: {error:?}"),
            Ok(RecoveryOutcome::PendingScope { process, .. }) => {
                work.process = Some(Arc::new(process));
                "StopUnproved: native scope recovered without a published provider root".into()
            }
            Ok(RecoveryOutcome::ReleasedOwnership(_)) => {
                "StopUnproved: recorded ownership was released; no signal authority was acquired"
                    .into()
            }
            Err(error) => format!("StopUnproved: native observation unavailable: {error}"),
        };
        self.mark_recovery_unproved(
            previous,
            retained.identity,
            process_commit::Reconciliation {
                detail: reason.clone(),
                recovery_reason: Some(RecoveryPendingReason::OwnershipUnproved),
            },
            admission,
            deadline,
        )
        .await?;
        if let Err(failure) = self.retire_unactivated(&mut work, deadline).await {
            reason.push_str(&format!("; prepared credential cleanup remains: {failure}"));
        }
        work.cleanup.failure =
            Some(se_core::scope::unreadable("retained native custody", &reason).body);
        self.retain_recovered(work)?;
        report.unproved.push(format!("{lifecycle}: {reason}"));
        Ok(())
    }
    /// The caller must pass the inventory taken from HostedRuntime after the
    /// writer and this executor have been installed, and before serving.
    pub async fn reconcile(
        self: &Arc<Self>,
        inventory: Vec<OwnerGuardProcess>,
        deadline: &Deadline,
    ) -> Result<Reconciliation> {
        let mut report = Reconciliation::default();
        for retained in inventory {
            self.reconcile_one(retained, deadline, &mut report).await?;
        }
        Ok(report)
    }
    /// The reboot-aware recovery decision, run on the worker pool.
    pub(super) async fn observe_recovery(
        &self,
        checkpoint: se_proc::Checkpoint,
        retained: &OwnerGuardProcess,
        deadline: &Deadline,
    ) -> Result<RecoveryOutcome> {
        let (native, machine) = (self.native.clone(), self.owner.machine.clone());
        let (generation, retained) = (self.options.epoch.generation, retained.clone());
        let job =
            move || crate::reboot::recover(&native, machine, generation, checkpoint, &retained);
        self.store.pool.run_owned(deadline, job).await
    }
    fn retain_orphan(&self, lifecycle: &se_types::LifecycleId) -> Result<()> {
        let mut orphans = self
            .orphans
            .lock()
            .map_err(|_| super::error("orphan custody", "poisoned registry"))?;
        if orphans.insert(lifecycle.clone()) {
            self.inc_activity();
        }
        Ok(())
    }
    async fn commit_reconcile(
        &self,
        previous: se_store::ProjectionRecord,
        identity: se_store::ProcessIdentityRecord,
        target: ProcessState,
        reason: process_commit::Reconciliation,
        admission: Admission,
        deadline: &Deadline,
    ) -> Result<()> {
        self.store
            .commit(admission, deadline, None, move |kernel, cx| {
                process_commit::reconcile(kernel, previous, identity, target, reason, cx)
            })
            .await?;
        Ok(())
    }
    async fn mark_recovery_unproved(
        &self,
        previous: se_store::ProjectionRecord,
        identity: se_store::ProcessIdentityRecord,
        reason: process_commit::Reconciliation,
        admission: Admission,
        deadline: &Deadline,
    ) -> Result<()> {
        // Session metadata failure also leaves a witnessed exit intact.
        if matches!(
            &previous.current.body,
            EventBody::ProcessTransition {
                to: ProcessState::Exited,
                ..
            }
        ) {
            return Ok(());
        }
        self.commit_reconcile(
            previous,
            identity,
            ProcessState::StopUnproved,
            reason,
            admission,
            deadline,
        )
        .await
    }
    pub(super) fn retain_recovered(&self, work: Work) -> Result<Arc<Job>> {
        let key = format!("recovered/{}", work.meta.lifecycle);
        let codex_login = if work.meta.provider == se_store::Provider::Codex {
            match self.codex.agent_login(&work.meta.session) {
                Ok(se_types::Read::Present { value }) => Some(super::supervisor::CodexBinding {
                    canonical_login: se_proc::canonicalize_path(&value).ok(),
                    raw_login: value,
                    server: None,
                }),
                _ => None,
            }
        } else {
            None
        };
        let job = Arc::new(Job::new(work, [0; 32], codex_login));
        let mut jobs = self
            .jobs
            .0
            .lock()
            .map_err(|_| error("recovered custody registry", "poisoned"))?;
        if jobs.contains_key(&key) {
            return Err(error("recovered lifecycle", "already retained"));
        }
        jobs.insert(key, job.clone());
        let was_orphan = self
            .orphans
            .lock()
            .map_err(|_| super::error("orphan custody", "poisoned registry"))?
            .remove(&job.lifecycle);
        if !was_orphan {
            self.inc_activity();
        }
        Ok(job)
    }
}
