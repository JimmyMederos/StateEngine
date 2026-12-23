//! Stop requests keep their exact admitted selection and continue after caller
//! disconnect. One target's failure cannot suppress independent target results.
use super::supervisor::Job;
use super::*;
use crate::client::lease::Deadline;
use se_core::ops::{
    AgentCommand, StopResult,
    agent_stop::{AgentStopResult, StopCapture, StopResume, StopWitness},
    stop_plan::{ControlAgent, StopPlan},
};
use se_store::{Admission, EventBody, Snapshot};
use se_types::{IdempotencyKey, Result, SeError};
use sha2::{Digest, Sha256};
use std::sync::atomic::Ordering;
impl LaunchCoordinator {
    pub async fn stop(
        self: &Arc<Self>,
        plan: StopPlan,
        admission: Admission,
        deadline: &Deadline,
    ) -> Result<StopResult> {
        self.stop_fenced(plan, admission, None, deadline).await
    }
    /// A remote stop carries its boundary permit into each remote-actor commit.
    /// A same-key retry replays its retained receipt before any new selection,
    /// and an attempt it restarts runs under the retry's own current permit.
    pub async fn stop_fenced(
        self: &Arc<Self>,
        plan: StopPlan,
        admission: Admission,
        fence: crate::runtime::store::StopFence,
        deadline: &Deadline,
    ) -> Result<StopResult> {
        let key = format!(
            "{:?}/{:?}/{}",
            admission.scope, admission.actor, plan.input.idempotency_key
        );
        let intent=Sha256::digest(serde_json::to_vec(&serde_json::json!({"operation":"agent.stop","input":plan.input,"selector":plan.input.owner_agent,"all":plan.input.all,"release":plan.input.release,"scope":format!("{:?}",admission.scope)})).map_err(|e|error("stop request intent",e))?).into();
        let coordinator = Arc::downgrade(self);
        match self
            .supervise_fenced(key, intent, fence, deadline, move |deadline, fence| {
                let coordinator = coordinator.clone();
                let plan = plan.clone();
                let admission = admission.clone();
                async move {
                    coordinator
                        .upgrade()
                        .ok_or_else(|| error("stop retry", "the original host has retired"))?
                        .stop_selected(plan, admission, fence, &deadline)
                        .await
                        .map(se_core::ops::AnyOutput::from)
                }
            })
            .await?
        {
            se_core::ops::AnyOutput::AgentStop(value) => Ok(value.value),
            _ => Err(se_core::scope::unreadable(
                "stop receipt",
                "the retained request belongs to another operation",
            )),
        }
    }
    pub(super) async fn stop_selected(
        self: &Arc<Self>,
        mut plan: StopPlan,
        admission: Admission,
        fence: crate::runtime::store::StopFence,
        deadline: &Deadline,
    ) -> Result<StopResult> {
        let selection_failures = if plan.input.all && plan.targets.is_empty() {
            let projects = std::mem::take(&mut plan.projects);
            self.select_all(projects, &mut plan.targets, &admission, deadline)
                .await
        } else {
            Vec::new()
        };
        self.refuse_foreign_work(&plan.targets, &admission, deadline)
            .await?;
        let mut stops = Vec::with_capacity(plan.targets.len());
        for target in plan.targets {
            let mut admitted = admission.clone();
            admitted.scope = se_store::Scope::Project(target.target.project.id.clone());
            stops.push(
                self.stop_target(
                    target,
                    &plan.input.idempotency_key,
                    plan.input.release,
                    admitted,
                    &fence,
                    deadline,
                )
                .await?,
            );
        }
        let complete = selection_failures.is_empty()
            && stops
                .iter()
                .all(|row| matches!(row.result.as_str(), "stopped" | "already-stopped"));
        if plan.input.all {
            return Ok(StopResult {
                idempotency_key: plan.input.idempotency_key,
                receipt: "seat-stop/v1".into(),
                scope: "all".into(),
                result: if complete { "stopped" } else { "partial" }.into(),
                complete,
                event_id: None,
                target: None,
                method: None,
                witness: None,
                population: if selection_failures.is_empty() {
                    None
                } else {
                    Some("unknown".into())
                },
                population_reason: if selection_failures.is_empty() {
                    None
                } else {
                    Some(selection_failures.join("; "))
                },
                ownership_release: None,
                remaining: None,
                enumeration: None,
                capture: None,
                resume: None,
                stops: Some(stops),
            });
        }
        let row = stops
            .pop()
            .ok_or_else(|| SeError::invalid("stop selection", "one resolved target"))?;
        Ok(StopResult {
            idempotency_key: plan.input.idempotency_key,
            receipt: "seat-stop/v1".into(),
            scope: "agent".into(),
            result: row.result,
            complete,
            event_id: row.event_id,
            target: Some(row.target),
            method: row.method,
            witness: Some(row.witness),
            population: Some(row.population),
            population_reason: row.population_reason,
            ownership_release: row.ownership_release,
            remaining: Some(row.remaining),
            enumeration: Some(row.enumeration),
            capture: Some(row.capture),
            resume: Some(row.resume),
            stops: None,
        })
    }
    /// Native effects run under this request's admission and fence; cleanup
    /// after the witnessed exit runs under the host's own cleanup custody.
    async fn stop_and_finish(
        &self,
        work: &mut super::launch::Work,
        key: &IdempotencyKey,
        admission: Admission,
        fence: &crate::runtime::store::StopFence,
        admitted_here: Option<se_types::EventId>,
        deadline: &Deadline,
    ) -> Result<()> {
        work.custody.key = Some(key.clone());
        work.admission = admission;
        work.custody.fence = fence.clone();
        work.custody.admitted_here = admitted_here;
        let witness = self.stop_native(work, deadline).await;
        // Restore host custody on every outcome: a failed attempt must not
        // leave its request admission or fence on the retained job.
        work.custody.admitted_here = None;
        work.admission = work.cleanup_admission.clone();
        work.custody.fence = None;
        let witness = witness?;
        work.custody.record_witness(witness.clone());
        self.finish(work, witness, deadline).await
    }
    async fn stop_target(
        self: &Arc<Self>,
        target: ControlAgent,
        key: &IdempotencyKey,
        release: bool,
        admission: Admission,
        fence: &crate::runtime::store::StopFence,
        deadline: &Deadline,
    ) -> Result<AgentStopResult> {
        let expected = target.expected.clone();
        let expected_session_id = target.expected_session_id.clone();
        let retained = self.stop_job(&target);
        let mut row = empty_row(target, &self.options.home);
        let mut external = Vec::new();
        let result=async{
            // A refused target becomes one result row; it cannot suppress the
            // independent targets selected by --all.
            let agent=row.target.agent.id.clone();
            let current=self.store.read(admission.clone(),deadline,move |cx| se_core::scope::require_present(cx.read.control_target(agent).map_err(|e|se_core::store_error::store_error(&e))?,"current stop control","Restore the current create grant or use the owner's terminal.")).await?;
            if let Some(expected_session) = &expected_session_id {
                se_core::ops::stop_plan::check_expected_session(expected_session, &current)?;
            }
            // A job for the recorded lifecycle whose own stop is not complete still
            // owns cleanup or capture: keep its witness and report it, never supersession.
            let unsettled = expected.is_some() && matches!(&retained, Ok(Some(job)) if own_stop_unfinished(job));
            if self.scoped_ended(expected.as_ref(), &current, unsettled, &admission, &mut row, deadline).await? { return Ok(()); }
            // Embedded retirement selects the latest session, which may be newer work.
            if !unsettled { external = self.retire_embedded_bindings(&current, &row.target.agent.id, key, &admission, fence, deadline).await?; }
            if !external.is_empty() && current.processes.is_empty() {
                let changed = external.iter().any(|binding| binding.changed);
                row.result = if changed { "stopped" } else { "already-stopped" }.into();
                row.target.session_id = external.last().map(|binding| binding.session.clone());
                row.event_id = external.iter().rev().find(|binding| binding.changed).map(|binding| binding.event.clone());
                row.method = Some("engine-binding-retirement".into());
                row.witness.state = "binding-retired".into();
                row.witness.method = row.method.clone();
                row.enumeration = "external-service-not-inventoried".into();
                return Ok(());
            }
            if current.processes.len()>1 {return Err(error("stop lifecycle inventory","more than one unreleased lifecycle belongs to this agent; retain the full inventory for owner reconciliation"));}
            let job=match retained? {Some(job)=>Some(job),None=>self.cold_stop_job(&current,&row.target.project.id,deadline).await?};
            let Some(job)=job else {
                if current.processes.is_empty() && current.sessions.is_empty() && matches!(current.latest_process,se_types::Read::Absent {..}) {
                    return already_stopped(&mut row, "The complete admitted control snapshot contains no recorded managed lifecycle or live session.");
                }
                return Err(se_core::scope::unreadable("cold stop custody","this host has no retained native reference; protected-record recovery is required before claiming an exit"));
            };
            if expected.as_ref().is_some_and(|expected| expected.lifecycle != job.lifecycle) {
                return Err(error("scoped stop lifecycle", "the retained job is not the recorded lifecycle"));
            }
            if expected_session_id.as_ref().is_some_and(|expected_session| &job.session != expected_session) {
                return Err(se_core::ops::stop_plan::expected_session_conflict("the agent is running a different session than expected_session_id"));
            }
            let admitted_here = if release { None } else { self.interrupt_startup(&job,key,admission.clone(),fence,deadline).await? };
            let mut work=if release {
                job.control_state(deadline).await?
            } else {
                tokio::time::timeout_at(tokio::time::Instant::from_std(deadline.at()),job.state.lock()).await.map_err(|_|lifecycle_busy(admitted_here.is_some()))?
            };
            if expected_session_id.as_ref().is_some_and(|expected_session| &work.meta.session != expected_session) {
                return Err(se_core::ops::stop_plan::expected_session_conflict("the agent is running a different session than expected_session_id"));
            }
            row.target.session_id=Some(work.meta.session.clone());row.target.launch_id=Some(se_proc::session_launch_id(&work.meta.session).map_err(|e|error("stop launch identity",e))?);
            row.target.process = work.process_view.clone();
            if work.custody.ownership_release.is_some(){self.fill_release(&mut row,&work,deadline).await?;return Ok(());}
            if release {
                work.custody.key=Some(key.clone());
                work.admission=admission;
                self.release_target(&mut work,&mut row,deadline).await?;
                self.settle(&job);
                return Ok(());
            }
            if work.custody.released {
                if let Err(error) = self.flush_capture(&mut work, deadline).await
                    && work.capture.failure().is_none()
                {
                    return Err(error);
                }
                self.retire_capture(&mut work, deadline).await?;
                fill_stopped(&mut row,&work,true,&self.options.home)?;
                return Ok(());
            }
            self.stop_and_finish(&mut work, key, admission, fence, admitted_here, deadline).await?;
            self.settle(&job);
            fill_stopped(&mut row,&work,false,&self.options.home)?;Ok(())
        }.await;
        finalize_stop_row(row, result, &external, expected_session_id.is_some())
    }
    /// A remote stop selects its recorded lifecycle; an expected-session stop selects that exact session.
    fn stop_job(&self, target: &ControlAgent) -> Result<Option<Arc<Job>>> {
        let (project, agent) = (&target.target.project.id, &target.target.agent.id);
        if let Some(expected) = &target.expected {
            return self.find_lifecycle_job(project, agent, &expected.lifecycle);
        }
        if let Some(expected_session) = &target.expected_session_id {
            return self.find_session_job(project, agent, expected_session);
        }
        self.find_job(project, agent)
    }
    fn find_session_job(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        session: &se_types::SessionId,
    ) -> Result<Option<Arc<Job>>> {
        let jobs = self
            .jobs
            .0
            .lock()
            .map_err(|_| error("process supervisors", "poisoned retained registry"))?;
        Ok(jobs
            .values()
            .find(|job| {
                &job.target.0 == project && &job.target.1 == agent && &job.session == session
            })
            .cloned())
    }
    pub(super) fn find_lifecycle_job(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        lifecycle: &se_types::LifecycleId,
    ) -> Result<Option<Arc<Job>>> {
        let jobs = self
            .jobs
            .0
            .lock()
            .map_err(|_| error("process supervisors", "poisoned retained registry"))?;
        Ok(jobs
            .values()
            .find(|job| {
                &job.target.0 == project && &job.target.1 == agent && &job.lifecycle == lifecycle
            })
            .cloned())
    }
    pub(super) fn find_job(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
    ) -> Result<Option<Arc<Job>>> {
        let jobs =
            self.jobs.0.lock().map_err(|_| {
                SeError::invalid("process supervisors", "unpoisoned retained registry")
            })?;
        Ok(jobs
            .values()
            .filter(|job| &job.target.0 == project && &job.target.1 == agent)
            .max_by(|a, b| {
                (!a.settled.load(Ordering::Acquire), a.lifecycle.as_str())
                    .cmp(&(!b.settled.load(Ordering::Acquire), b.lifecycle.as_str()))
            })
            .cloned())
    }
}
impl LaunchCoordinator {
    /// `--all` selects every agent of each project; one unreadable project is a
    /// named selection failure, never an empty scope.
    async fn select_all(
        &self,
        projects: Vec<se_types::Named<se_types::ProjectId>>,
        targets: &mut Vec<ControlAgent>,
        admission: &Admission,
        deadline: &Deadline,
    ) -> Vec<String> {
        let mut selection_failures = Vec::new();
        for project in projects {
            let mut admitted = admission.clone();
            admitted.scope = se_store::Scope::Project(project.id.clone());
            let project_id = project.id.clone();
            let result = self
                .store
                .read(admitted, deadline, move |cx| {
                    se_core::ops::stop_plan::agents(project, cx)
                })
                .await;
            match result {
                Ok(mut selected) => targets.append(&mut selected),
                Err(error) => {
                    let cx = se_types::RenderCx {
                        project: Some(&project_id),
                        ..Default::default()
                    };
                    selection_failures.push(format!(
                        "project {project_id}: {}",
                        refusal_detail(&error, &cx)
                    ));
                }
            }
        }
        selection_failures
    }
    /// A new scoped attempt refuses other live work as a refusal, not a row.
    /// Runs inside the supervised request, after a same-key retry could replay.
    async fn refuse_foreign_work(
        &self,
        targets: &[ControlAgent],
        admission: &Admission,
        deadline: &Deadline,
    ) -> Result<()> {
        for target in targets {
            if target.expected.is_some() || target.expected_session_id.is_some() {
                let expected = target.expected.clone();
                let expected_session = target.expected_session_id.clone();
                let mut admitted = admission.clone();
                admitted.scope = se_store::Scope::Project(target.target.project.id.clone());
                let agent = target.target.agent.id.clone();
                let next =
                    "Ask the Owner of that machine to run se stop AGENT in a terminal there.";
                self.store
                    .read(admitted, deadline, move |cx| {
                        let current = cx
                            .read
                            .control_target(agent)
                            .map_err(|e| se_core::store_error::store_error(&e))?;
                        let current =
                            se_core::scope::require_present(current, "scoped stop control", next)?;
                        if let Some(expected) = expected {
                            expected.check(&current)?;
                        }
                        if let Some(expected_session) = expected_session {
                            se_core::ops::stop_plan::check_expected_session(
                                &expected_session,
                                &current,
                            )?;
                        }
                        Ok(())
                    })
                    .await?;
            }
        }
        Ok(())
    }
    /// A scoped stop refuses other live work. When nothing live is its own,
    /// newer work exists and no unsettled job still owns its cleanup, its
    /// lifecycle counts as stopped only with its own exit record.
    async fn scoped_ended(
        &self,
        expected: Option<&se_core::ops::stop_plan::ExpectedLifecycle>,
        current: &se_store::ControlTarget,
        unsettled: bool,
        admission: &Admission,
        row: &mut AgentStopResult,
        deadline: &Deadline,
    ) -> Result<bool> {
        let Some(expected) = expected else {
            return Ok(false);
        };
        expected.check(current)?;
        if unsettled || !expected.superseded(current) {
            return Ok(false);
        }
        let lifecycle = expected.lifecycle.clone();
        let head = self
            .store
            .read(admission.clone(), deadline, move |cx| {
                cx.read
                    .process(lifecycle)
                    .map_err(|e| se_core::store_error::store_error(&e))
            })
            .await?;
        expected.exited(&head)?;
        already_stopped(
            row,
            "The recorded lifecycle's exit is recorded and it has no live session; newer work on this agent was left untouched.",
        )?;
        Ok(true)
    }
}
fn finalize_stop_row(
    mut row: AgentStopResult,
    result: Result<()>,
    external: &[super::embedded_stop::EmbeddedRetirement],
    has_expected_session: bool,
) -> Result<AgentStopResult> {
    if let Err(error) = result {
        if has_expected_session && matches!(error.body.detail(), se_types::Detail::StateConflict(_))
        {
            return Err(error);
        }
        let cx = se_types::RenderCx {
            project: Some(&row.target.project.id),
            agent: Some(&row.target.agent.id),
            commands: None,
        };
        row.witness.detail = Some(refusal_detail(&error, &cx));
        row.population_reason = Some(
            "Native closure or retained cleanup is incomplete; an empty diagnostic list proves nothing."
                .into(),
        );
    }
    if !external.is_empty() {
        let detail = external
            .iter()
            .map(|binding| {
                format!(
                    "Engine binding {} retired; jobs in {} were not stopped",
                    binding.session, binding.service
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        row.witness.detail = Some(match row.witness.detail.take() {
            Some(previous) => format!("{previous}; {detail}"),
            None => detail.clone(),
        });
        row.population = "unknown".into();
        row.population_reason = Some(detail);
    }
    Ok(row)
}
fn already_stopped(row: &mut AgentStopResult, detail: &str) -> Result<()> {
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
fn empty_row(target: ControlAgent, home: &std::path::Path) -> AgentStopResult {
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
        capture: StopCapture {
            flushed: false,
            last_event_id: None,
        },
    }
}
/// The recorded lifecycle's own stop is complete only once its job settled
/// and its capture actually flushed or was never owed; the latest capture
/// diagnostic is not that proof. A job busy in another attempt is unfinished.
fn own_stop_unfinished(job: &Job) -> bool {
    !job.settled.load(Ordering::Acquire)
        || job.state.try_lock().map_or(true, |work| {
            !(work.capture.flushed() || !work.meta.capture || !work.session.activated())
        })
}
pub(super) fn fill_stopped(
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
fn note(detail: &mut Option<String>, text: &str) {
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

/// The stop's deadline ended while another holder kept the agent's lifecycle.
/// A startup stop admitted here was recorded and signalled. Without one, an
/// earlier attempt may still have recorded a stop, so only the missing exit
/// proof is stated. Neither case is unreadable.
fn lifecycle_busy(startup_stop_admitted: bool) -> SeError {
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
