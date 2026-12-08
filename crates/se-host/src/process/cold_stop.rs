//! A cold stop must re-observe recorded exit; absence of a warm supervisor is
//! never its witness. Explicit released ownership remains unwitnessed.
use super::{owned::Work, supervisor::Job, *};
use crate::client::lease::Deadline;
use se_store::{
    Actor, Admission, ControlTarget, EventBody, OwnerGuardProcess, ProcessState, Scope,
};
use se_types::{Read, Result};
use std::sync::atomic::Ordering;
impl LaunchCoordinator {
    pub(super) async fn cold_stop_job(
        self: &Arc<Self>,
        control: &ControlTarget,
        project: &se_types::ProjectId,
        deadline: &Deadline,
    ) -> Result<Option<Arc<Job>>> {
        let Some((row, target)) = self.cold_stop_inventory(control, project)? else {
            return Ok(None);
        };
        let admission = Admission {
            scope: Scope::Project(project.clone()),
            actor: Actor::Human(self.human.clone()),
            session: None,
            generation: self.store.generation.get(),
        };
        let checkpoint = se_proc::decode_checkpoint(
            row.identity.custody.format_version,
            &row.identity.custody.record,
        )
        .map_err(|e| error("cold stop checkpoint", e))?;
        let released = released_ownership(&checkpoint);
        if released.is_none() && row.state != ProcessState::Exited {
            let lifecycle = row.identity.record.clone();
            self.reconcile(vec![row], deadline).await?;
            return self.find_lifecycle_job(project, &target, &lifecycle);
        }
        let mut work = self
            .assemble_recovered_work(&row, admission, released, deadline)
            .await?;
        if work.custody.released {
            let job = self.retain_recovered(work)?;
            job.settled.store(true, Ordering::Release);
            self.activity
                .send_modify(|count| *count = count.saturating_sub(1));
            return Ok(Some(job));
        }
        self.restore_capture_status(&mut work, deadline).await?;
        if work.meta.provider == se_store::Provider::SeCode
            && !(work.retirement.session_retired && work.capture.flushed)
        {
            self.restore_secode_work(&mut work, deadline).await?;
        }
        let outcome = self.observe_recovery(checkpoint, &row, deadline).await?;
        self.apply_recovery_outcome(&mut work, outcome, deadline)
            .await;
        let complete = work.custody.released;
        let job = self.retain_recovered(work)?;
        if complete {
            job.settled.store(true, Ordering::Release);
            self.activity
                .send_modify(|count| *count = count.saturating_sub(1));
        }
        Ok(Some(job))
    }
    fn cold_stop_inventory(
        &self,
        control: &ControlTarget,
        project: &se_types::ProjectId,
    ) -> Result<Option<(OwnerGuardProcess, se_types::AgentId)>> {
        let head = match &control.latest_process {
            Read::Present { value } => value.clone(),
            Read::Absent { .. } => return Ok(None),
            Read::Unreadable { reason, .. } => return Err(error("cold stop inventory", reason)),
            Read::Unknown { what } => return Err(error("cold stop inventory", what)),
        };
        let (identity, state) = match &head.current.body {
            EventBody::ProcessRegistered { identity, initial } => {
                (identity.as_ref().clone(), *initial)
            }
            EventBody::ProcessTransition { identity, to, .. } => (identity.as_ref().clone(), *to),
            _ => return Err(error("cold stop inventory", "wrong process projection")),
        };
        let target = match &identity.principal {
            Actor::Agent(agent) => agent.clone(),
            _ => return Err(error("cold stop inventory", "not an agent lifecycle")),
        };
        let row = OwnerGuardProcess {
            project: project.clone(),
            revision: head.revision,
            state,
            identity,
        };
        Ok(Some((row, target)))
    }
    async fn assemble_recovered_work(
        &self,
        row: &OwnerGuardProcess,
        admission: Admission,
        released: Option<se_proc::UnwitnessedRelease>,
        deadline: &Deadline,
    ) -> Result<Work> {
        let (meta, active, retired, activated) = self
            .recovery_metadata(row, admission.clone(), deadline)
            .await?;
        let mut work = Work::recovered(meta, admission);
        work.session.active = active;
        work.session.activated = activated;
        work.retirement.session_retired = retired;
        if let Some(release) = released {
            work.custody.ownership_release = Some(release);
            work.custody.released = true;
        }
        Ok(work)
    }
    async fn apply_recovery_outcome(
        &self,
        work: &mut Work,
        outcome: se_proc::RecoveryOutcome,
        deadline: &Deadline,
    ) {
        match outcome {
            se_proc::RecoveryOutcome::Exited(witness) => {
                work.custody.reconciled = true;
                work.custody.witness = Some((*witness).clone());
                work.custody.method =
                    Some(crate::reboot::exit_reason(&witness, "native-reconciliation").into());
                if let Err(error) = self.finish(work, *witness, deadline).await {
                    work.cleanup.failure = Some(error.body);
                }
            }
            se_proc::RecoveryOutcome::Recovered { process, record } => {
                // Contradicting a terminal record grants no new stop mutation.
                // Keep native custody for outside diagnosis, never signal it.
                work.process = Some(Arc::new(process));
                work.record = Some(*record);
                work.cleanup.failure = Some(error("cold exit contradiction", "the exact original process is live despite its recorded exit; owner diagnosis is required").body);
            }
            se_proc::RecoveryOutcome::Unproved { error: reason, .. } => {
                work.cleanup.failure = Some(error("cold exit proof", format!("{reason:?}")).body)
            }
            _ => {
                work.cleanup.failure =
                    Some(error("cold exit proof", "no current outside exit witness").body)
            }
        }
    }
}
fn released_ownership(checkpoint: &se_proc::Checkpoint) -> Option<se_proc::UnwitnessedRelease> {
    match &checkpoint.checkpoint {
        se_proc::CheckpointKind::Released { release, .. } => Some(release.clone()),
        se_proc::CheckpointKind::Process(record) => record.ownership_release.clone(),
        _ => None,
    }
}
