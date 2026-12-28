//! A cold stop must re-observe recorded exit; absence of a warm supervisor is
//! never its witness. Explicit released ownership remains unwitnessed.
use super::{owned::Work, supervisor::Job, *};
use crate::client::lease::Deadline;
use se_core::ops::{
    AgentCommand,
    agent_stop::{AgentStopResult, StopCapture, StopResume, StopWitness},
    stop_plan::ControlAgent,
};
use se_store::{
    Actor, Admission, ControlTarget, EventBody, OwnerGuardProcess, ProcessState, Scope,
};
use se_types::{Read, Result, SeError};
/// Cold conditional-stop classification when no live processes or sessions are
/// listed in `ControlTarget`, preventing `if_idle` from manufacturing a witnessed
/// `already-stopped` exit for an ownership-released `StopUnproved` lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ColdIdleDisposition {
    AlreadyStopped,
    ReleasedOwnership,
    CannotVerify(&'static str),
}

pub(super) fn cold_idle_disposition(control: &ControlTarget) -> Result<ColdIdleDisposition> {
    let head = match &control.latest_process {
        Read::Absent { .. } => return Ok(ColdIdleDisposition::AlreadyStopped),
        Read::Unknown { .. } | Read::Unreadable { .. } => {
            return Ok(ColdIdleDisposition::CannotVerify(
                "latest process state is unreadable",
            ));
        }
        Read::Present { value } => value,
    };
    let (identity, state) = match se_core::ops::stop_plan::classify_stop_event(&head.current.body) {
        se_core::ops::stop_plan::StopEventFact::Process { identity, state } => (identity, state),
        se_core::ops::stop_plan::StopEventFact::LiveSession { .. }
        | se_core::ops::stop_plan::StopEventFact::EndedSession(_)
        | se_core::ops::stop_plan::StopEventFact::Other => {
            return Ok(ColdIdleDisposition::CannotVerify(
                "latest process projection is unreadable",
            ));
        }
    };
    let checkpoint =
        se_proc::decode_checkpoint(identity.custody.format_version, &identity.custody.record)
            .map_err(|e| error("cold stop checkpoint", e))?;
    Ok(cold_idle_disposition_for_checkpoint(state, &checkpoint))
}

fn cold_idle_disposition_for_checkpoint(
    state: ProcessState,
    checkpoint: &se_proc::Checkpoint,
) -> ColdIdleDisposition {
    if released_ownership(checkpoint).is_some() {
        return ColdIdleDisposition::ReleasedOwnership;
    }
    if matches!(state, ProcessState::Exited | ProcessState::Historical) {
        return ColdIdleDisposition::AlreadyStopped;
    }
    ColdIdleDisposition::CannotVerify("latest process lifecycle has not exited")
}

impl LaunchCoordinator {
    /// Read-only cold recovery for an ownership-released `StopUnproved` lifecycle:
    /// preserves the unwitnessed release receipt without running `reconcile` or `finish`.
    pub(super) async fn cold_stop_released_only(
        self: &Arc<Self>,
        control: &ControlTarget,
        project: &se_types::ProjectId,
        deadline: &Deadline,
    ) -> Result<Option<Arc<Job>>> {
        let Some((row, _)) = self.cold_stop_inventory(control, project)? else {
            return Ok(None);
        };
        let checkpoint = se_proc::decode_checkpoint(
            row.identity.custody.format_version,
            &row.identity.custody.record,
        )
        .map_err(|e| error("cold stop checkpoint", e))?;
        let Some(released) = released_ownership(&checkpoint) else {
            return Ok(None);
        };
        let admission = Admission {
            scope: Scope::Project(project.clone()),
            actor: Actor::Human(self.human.clone()),
            session: None,
            generation: self.store.generation.get(),
        };
        let work = self
            .assemble_recovered_work(&row, admission, Some(released), deadline)
            .await?;
        let job = self.retain_recovered(work)?;
        {
            let _locked = job.lock().await;
            self.settle(&job);
        }
        Ok(Some(job))
    }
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
        if work.custody.released() {
            let job = self.retain_recovered(work)?;
            {
                let _locked = job.lock().await;
                self.settle(&job);
            }
            return Ok(Some(job));
        }
        self.restore_capture_status(&mut work, deadline).await?;
        if work.meta.provider == se_store::Provider::Grapt
            && !(work.retirement.session_retired && work.capture.flushed())
        {
            self.restore_grapt_work(&mut work, deadline).await?;
        }
        let outcome = self.observe_recovery(checkpoint, &row, deadline).await?;
        self.apply_recovery_outcome(&mut work, outcome, deadline)
            .await;
        let complete = work.custody.released();
        let job = self.retain_recovered(work)?;
        if complete {
            let _locked = job.lock().await;
            self.settle(&job);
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
            Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
                return Err(error("cold stop inventory", "not an agent lifecycle"));
            }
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
        let (meta, phase, retired) = self
            .recovery_metadata(row, admission.clone(), deadline)
            .await?;
        let mut work = Work::recovered(meta, admission);
        work.session = phase;
        work.retirement.session_retired = retired;
        if let Some(release) = released {
            work.custody.release = owned::Release::Restored(Box::new(release));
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
                work.custody.mark_reconciled((*witness).clone());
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
                work.execution = owned::Execution::Recorded(*record);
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

pub(super) fn empty_row(target: ControlAgent, home: &std::path::Path) -> AgentStopResult {
    let latest = match &target.control.latest_session {
        se_types::Read::Present { value } => Some(value),
        _ => None,
    };
    let window = target.control.sessions.iter().chain(latest).any(|session| {
        matches!(
            &session.original.as_deref().unwrap_or(&session.current).body,
            EventBody::SessionPrepared {
                surface: Some(se_store::SessionSurface::Window),
                ..
            }
        )
    });
    let profile = match target.control.profile {
        se_types::Read::Present { value } => match value.current.body {
            EventBody::ProfileSaved { profile, .. } => Some(profile),
            _ => None,
        },
        _ => None,
    };
    let resume = AgentCommand::launch_in_home(
        &target.target.agent.id,
        home,
        &target.target.project.id,
        false,
    )
    .filter(|_| target.target.provider != se_types::Provider::Grapt)
    .map(|command| command.with_detach(!window));
    AgentStopResult {
        resume: StopResume {
            state: "unavailable".into(),
            reason: Some(if target.target.provider == se_types::Provider::Grapt {
                AgentCommand::GRAPT_RESUME_UNAVAILABLE.into()
            } else if resume.is_none() {
                AgentCommand::HOME_UNAVAILABLE.into()
            } else {
                "No original conversation has been proven by this stop.".into()
            }),
            conversation_id: None,
            provider: target.target.provider,
            model: profile.and_then(|p| p.model),
            command: resume
                .as_ref()
                .map(|value| value.command.clone())
                .unwrap_or_default(),
            argv: resume.map(|value| value.argv).unwrap_or_default(),
        },
        target: target.target,
        result: "unwitnessed".into(),
        event_id: None,
        method: None,
        witness: StopWitness {
            state: "unwitnessed".into(),
            method: None,
            observed_at: None,
            detail: None,
        },
        population: "unknown".into(),
        population_reason: None,
        ownership_release: None,
        remaining: Vec::new(),
        enumeration: "unavailable".into(),
        remaining_descendants: Vec::new(),
        capture: StopCapture {
            flushed: false,
            last_event_id: None,
        },
    }
}
pub(crate) fn fill_stopped(
    row: &mut AgentStopResult,
    work: &super::launch::Work,
    already: bool,
    home: &std::path::Path,
) -> Result<()> {
    let witness = work.custody.witness().ok_or_else(|| {
        se_core::scope::unreadable("stop receipt", "no retained outside exit witness")
    })?;
    row.result = if already {
        "already-stopped"
    } else {
        "stopped"
    }
    .into();
    row.event_id = if already {
        None
    } else {
        work.custody.published.clone()
    };
    row.method = if already {
        None
    } else {
        work.custody.method.clone()
    };
    row.witness = witnessed(witness)?;
    row.population = "empty".into();
    row.population_reason = None;
    row.remaining.clear();
    row.enumeration = match witness.scope_exit.remaining.extent {
        se_proc::EnumerationExtent::Complete => "complete",
        _ => "best-effort",
    }
    .into();
    if let Some(error) = &work.custody.failure {
        let error = SeError {
            body: error.clone(),
            cause: None,
        };
        note(
            &mut row.witness.detail,
            &format!("graceful stop failed before the native fallback: {error}"),
        );
    }
    if let Some(cleanup) = &work.custody.unconfirmed_cleanup {
        note(
            &mut row.witness.detail,
            &format!("native exit is witnessed, but {cleanup}"),
        );
    }
    row.capture = StopCapture {
        flushed: work.capture.flushed(),
        last_event_id: work.capture.last_event.clone(),
    };
    if let Some(failure) = work.capture.failure() {
        capture_incomplete(row, work, failure, home);
        return Ok(());
    }
    resume_after_stop(row, work);
    Ok(())
}
/// Append `text` to a stop detail, separating it from any earlier note.
pub(super) fn note(detail: &mut Option<String>, text: &str) {
    match detail {
        Some(earlier) if !earlier.is_empty() => {
            earlier.push_str("; ");
            earlier.push_str(text);
        }
        _ => *detail = Some(text.to_owned()),
    }
}
fn witnessed(witness: &se_proc::StopWitness) -> Result<StopWitness> {
    Ok(StopWitness {
        state: "witnessed".into(),
        method: Some(
            match witness.scope_exit.exit_basis {
                Some(se_proc::ScopeExitBasis::RemovedPinnedLinuxCgroup) => {
                    "pidfd-exit+cgroup-removed"
                }
                _ => {
                    if cfg!(windows) {
                        "job-empty"
                    } else {
                        "start-identity-exit+pgid-empty"
                    }
                }
            }
            .into(),
        ),
        observed_at: Some(se_core::ops::receipt::timestamp(
            i64::try_from(witness.observed_at_unix_ns / 1000).map_err(|_| {
                SeError::invalid("exit witness time", "representable Unix microseconds")
            })?,
        )?),
        detail: Some(format!(
            "scope={:?}; guarantee={:?}; root={:?}",
            witness.scope, witness.guarantee, witness.root
        )),
    })
}
/// Native exit is witnessed but capture failed: resume is withheld and the
/// remedy names what the provider needs.
fn capture_incomplete(
    row: &mut AgentStopResult,
    work: &super::launch::Work,
    failure: &se_types::ErrorBody,
    home: &std::path::Path,
) {
    row.result = "capture-incomplete".into();
    row.resume.state = "capture-incomplete".into();
    let remedy = if work.meta.provider == se_store::Provider::Grapt {
        "Restore the original authenticated service and retry stop to capture its pending records."
    } else if work.meta.provider == se_store::Provider::Acp && work.capture.acp_crash_resumable() {
        "The live protocol connection ended before final capture. Preserve captured history and run se launch <agent> --resume to reload and verify the saved conversation (when the harness supports session/load), or omit --resume for a separate conversation."
    } else if work.meta.provider == se_store::Provider::Acp {
        "The closed protocol source cannot supply another terminal reply. Preserve captured history and use se launch <agent> for a separate conversation without replaying the interrupted input."
    } else {
        "Restore the original transcript and retry stop to capture its pending records."
    };
    row.resume.reason = Some(format!(
        "Native exit is witnessed; capture failed: {}. {remedy} Conversation retention does not establish resume readiness.",
        failure.message()
    ));
    row.resume.conversation_id = None;
    row.resume.argv.clear();
    row.resume.command.clear();
    if work.capture.service_lost {
        row.resume.state = "service-lost".into();
        let next =
            AgentCommand::launch_in_home(&work.meta.agent.id, home, &work.meta.project.id, true);
        row.resume.reason = Some("The original service and client scopes exited. Final capture and uncertain input remain unproved; preserve the original profile and captured history. Use se launch <agent> to start a different conversation without replaying the old input; ordinary down can close the lost service.".into());
        if let Some(next) = next {
            row.resume.command = next.command;
            row.resume.argv = next.argv;
        }
    }
}
fn resume_after_stop(row: &mut AgentStopResult, work: &super::launch::Work) {
    row.resume.model = work.meta.model.clone();
    if work.meta.provider == se_store::Provider::Grapt {
        row.resume.state = "compatible-service-required".into();
        row.resume.reason = Some(AgentCommand::GRAPT_RESUME_UNAVAILABLE.into());
        row.resume.conversation_id = match &work.meta.conversation {
            se_types::Read::Present { value } => Some(value.to_string()),
            _ => None,
        };
        row.resume.argv.clear();
        row.resume.command.clear();
        return;
    }
    match (&work.meta.conversation, work.session.activated()) {
        (se_types::Read::Present { value }, true) if !row.resume.argv.is_empty() => {
            row.resume.state = "ready".into();
            row.resume.reason = None;
            row.resume.conversation_id = Some(value.to_string());
        }
        _ if row.resume.argv.is_empty() => {
            row.resume.state = "unavailable".into();
            row.resume.reason = Some(AgentCommand::HOME_UNAVAILABLE.into());
            row.resume.conversation_id = None;
        }
        _ => {
            row.resume.state = "unavailable".into();
            row.resume.reason=Some("The launch never activated a proven original conversation; omit --resume for a fresh attempt.".into());
            row.resume.conversation_id = None;
        }
    }
}

pub(super) fn already_stopped(row: &mut AgentStopResult, detail: &str) -> Result<()> {
    row.result = "already-stopped".into();
    row.population = "empty".into();
    row.enumeration = "not-applicable".into();
    row.witness = StopWitness {
        state: "witnessed".into(),
        method: Some("not-applicable".into()),
        observed_at: Some(se_core::ops::receipt::timestamp(
            crate::runtime::start::now_unix_micros()?,
        )?),
        detail: Some(detail.into()),
    };
    Ok(())
}
/// Receipt fields carry public failure text rather than an error envelope.
/// Keep its recovery advice too, without exposing a private error cause chain.
pub(super) fn refusal_detail(error: &SeError, cx: &se_types::RenderCx<'_>) -> String {
    match error.body.remedy(cx) {
        Ok(remedy) => format!("{error}\nNext: {}", remedy.text),
        Err(render) => format!("{error}\nRecovery instructions could not be rendered: {render}"),
    }
}

/// The stop's deadline ended while another holder kept the agent's lifecycle.
/// A startup stop admitted here was recorded and signalled. Without one, an
/// earlier attempt may still have recorded a stop, so only the missing exit
/// proof is stated. Neither case is unreadable.
pub(super) fn lifecycle_busy(startup_stop_admitted: bool) -> SeError {
    super::settling(
        "stop preparation",
        if startup_stop_admitted {
            "the startup stop was recorded and the launch was told to cancel, but the agent's lifecycle is still held, so its exit is not proved yet"
        } else {
            "this stop could not take the agent's lifecycle before its deadline, because its launch is still settling or another control request holds it; the exit is not proved yet"
        },
        "Retry the same stop with its original request key to confirm the exit; `se agent show AGENT` shows the lifecycle's state.",
    )
}

pub(super) fn fill_embedded_retired(
    row: &mut AgentStopResult,
    external: &[super::embedded_stop::EmbeddedRetirement],
) {
    let changed = external.iter().any(|binding| binding.changed);
    row.result = if changed {
        "stopped"
    } else {
        "already-stopped"
    }
    .into();
    row.target.session_id = external.last().map(|binding| binding.session.clone());
    row.event_id = external
        .iter()
        .rev()
        .find(|binding| binding.changed)
        .map(|binding| binding.event.clone());
    row.method = Some("engine-binding-retirement".into());
    row.witness.state = "binding-retired".into();
    row.witness.method = row.method.clone();
    row.enumeration = "external-service-not-inventoried".into();
}

#[cfg(all(test, target_os = "linux"))]
mod cold_idle_tests {
    use super::*;
    use se_proc::{
        Checkpoint, CheckpointKind, CheckpointPrincipal, ContainmentGuarantee, EntryMethod,
        EnumerationExtent, GenerationId, HostInstanceId, LifecycleState, Population, ProcessRecord,
        RemainingScope, RootPublication, ScopeIdentity, UncontainedReason, UnwitnessedRelease,
    };
    use se_types::{AgentId, LifecycleId};
    use std::num::NonZeroU64;

    fn sample_checkpoint(released: bool) -> Result<Checkpoint> {
        let me = se_proc::current_process_identity(se_types::MachineId::new("cold-idle-test")?)
            .map_err(|e| error("test self", e))?;
        let lifecycle = LifecycleId::from_parts(1_700_000_000_000, [9; 10])?;
        let generation = GenerationId::new(1).map_err(|e| error("test generation", e))?;
        let scope = ScopeIdentity::LinuxTracked {
            process_group: me.pid,
            root: me.clone(),
        };
        let release = released.then(|| UnwitnessedRelease {
            lifecycle: lifecycle.clone(),
            generation,
            revision: NonZeroU64::MIN,
            scope: scope.clone(),
            remaining: RemainingScope {
                population: Population::Empty,
                extent: EnumerationExtent::Complete,
                known_live: Vec::new(),
                observed_at_unix_ns: 1,
            },
            released_at_unix_ns: 1,
        });
        let record = ProcessRecord {
            format_version: 1,
            lifecycle: lifecycle.clone(),
            host: HostInstanceId([5; 16]),
            owner: me.clone(),
            generation,
            root: me,
            macos_boot_session: None,
            scope,
            tracked_obligations: None,
            guarantee: ContainmentGuarantee::Uncontained {
                reason: UncontainedReason::NoDelegation,
            },
            entry: EntryMethod::LinuxProcessGroup,
            state: LifecycleState::StopUnproved,
            ownership_release: release,
            exit_status: None,
            observed_at_unix_ns: 1,
            argv_sha256: [0; 32],
        };
        Ok(Checkpoint {
            format_version: 1,
            lifecycle,
            principal: CheckpointPrincipal::Agent(AgentId::from_parts(1_700_000_000_000, [8; 10])?),
            session: None,
            root_identity: RootPublication::Identified,
            checkpoint: CheckpointKind::Process(record),
        })
    }

    #[test]
    fn cold_idle_disposition_preserves_released_ownership_instead_of_already_stopped() -> Result<()>
    {
        let released = sample_checkpoint(true)?;
        assert_eq!(
            cold_idle_disposition_for_checkpoint(ProcessState::StopUnproved, &released),
            ColdIdleDisposition::ReleasedOwnership
        );
        let unreleased = sample_checkpoint(false)?;
        assert!(matches!(
            cold_idle_disposition_for_checkpoint(ProcessState::StopUnproved, &unreleased),
            ColdIdleDisposition::CannotVerify(_)
        ));
        assert_eq!(
            cold_idle_disposition_for_checkpoint(ProcessState::Exited, &unreleased),
            ColdIdleDisposition::AlreadyStopped
        );
        Ok(())
    }
}
