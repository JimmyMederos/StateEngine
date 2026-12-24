//! Stop requests keep their exact admitted selection and continue after caller
//! disconnect. One target's failure cannot suppress independent target results.
use super::cold_stop::{already_stopped, empty_row, fill_embedded_retired, lifecycle_busy};
pub(super) use super::cold_stop::{fill_stopped, refusal_detail};
use super::supervisor::Job;
use super::*;
use crate::client::lease::Deadline;
use se_core::ops::{
    StopResult,
    agent_stop::AgentStopResult,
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
                remaining_descendants: Vec::new(),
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
            remaining_descendants: row.remaining_descendants,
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
        let ctx = StopTargetCtx {
            expected: target.expected.clone(),
            expected_session_id: target.expected_session_id.clone(),
            key,
            release,
            admission,
            fence,
            deadline,
        };
        let retained = self.stop_job(&target);
        let mut row = empty_row(target, &self.options.home);
        let mut external = Vec::new();
        let result: std::result::Result<(), StopOutcomeError> = async {
            let Some(job) = self
                .resolve_stop_job(&ctx, retained, &mut row, &mut external)
                .await?
            else {
                return Ok(());
            };
            self.stop_resolved_job(&ctx, job, &mut row).await
        }
        .await;
        finalize_stop_row(row, result, &external)
    }
    async fn resolve_stop_job(
        self: &Arc<Self>,
        ctx: &StopTargetCtx<'_>,
        retained: Result<Option<Arc<Job>>>,
        row: &mut AgentStopResult,
        external: &mut Vec<super::embedded_stop::EmbeddedRetirement>,
    ) -> std::result::Result<Option<Arc<Job>>, StopOutcomeError> {
        let agent = row.target.agent.id.clone();
        let current = self
            .store
            .read(ctx.admission.clone(), ctx.deadline, move |cx| {
                se_core::scope::require_present(
                    cx.read
                        .control_target(agent)
                        .map_err(|e| se_core::store_error::store_error(&e))?,
                    "current stop control",
                    "Restore the current create grant or use the owner's terminal.",
                )
            })
            .await?;
        if let Some(expected_session) = &ctx.expected_session_id {
            se_core::ops::stop_plan::check_expected_session(expected_session, &current)
                .map_err(StopOutcomeError::Precondition)?;
        }
        let unsettled = ctx.expected.is_some()
            && matches!(&retained, Ok(Some(job)) if own_stop_unfinished(job));
        if self
            .scoped_ended(
                ctx.expected.as_ref(),
                &current,
                unsettled,
                &ctx.admission,
                row,
                ctx.deadline,
            )
            .await?
        {
            return Ok(None);
        }
        if !unsettled {
            *external = self
                .retire_embedded_bindings(
                    &current,
                    &row.target.agent.id,
                    ctx.key,
                    &ctx.admission,
                    ctx.fence,
                    ctx.deadline,
                )
                .await?;
        }
        if !external.is_empty() && current.processes.is_empty() {
            fill_embedded_retired(row, external);
            return Ok(None);
        }
        if current.processes.len() > 1 {
            return Err(StopOutcomeError::from(error(
                "stop lifecycle inventory",
                "more than one unreleased lifecycle belongs to this agent; retain the full inventory for owner reconciliation",
            )));
        }
        let job = match retained? {
            Some(job) => Some(job),
            None => match &ctx.expected_session_id {
                Some(expected_session)
                    if latest_process_is_other_or_absent(&current, expected_session) =>
                {
                    if current.processes.is_empty() && current.sessions.is_empty() {
                        already_stopped(
                            row,
                            "The expected session has already ended and no managed lifecycle or live session is active.",
                        )?;
                        return Ok(None);
                    }
                    None
                }
                _ => {
                    self.cold_stop_job(&current, &row.target.project.id, ctx.deadline)
                        .await?
                }
            },
        };
        let Some(job) = job else {
            if current.processes.is_empty()
                && current.sessions.is_empty()
                && matches!(current.latest_process, se_types::Read::Absent { .. })
            {
                already_stopped(
                    row,
                    "The complete admitted control snapshot contains no recorded managed lifecycle or live session.",
                )?;
                return Ok(None);
            }
            return Err(StopOutcomeError::from(se_core::scope::unreadable(
                "cold stop custody",
                "this host has no retained native reference; protected-record recovery is required before claiming an exit",
            )));
        };
        Ok(Some(job))
    }
    async fn stop_resolved_job(
        self: &Arc<Self>,
        ctx: &StopTargetCtx<'_>,
        job: Arc<Job>,
        row: &mut AgentStopResult,
    ) -> std::result::Result<(), StopOutcomeError> {
        if ctx
            .expected
            .as_ref()
            .is_some_and(|expected| expected.lifecycle != job.lifecycle)
        {
            return Err(StopOutcomeError::from(error(
                "scoped stop lifecycle",
                "the retained job is not the recorded lifecycle",
            )));
        }
        if ctx
            .expected_session_id
            .as_ref()
            .is_some_and(|expected_session| &job.session != expected_session)
        {
            return Err(StopOutcomeError::Precondition(
                se_core::ops::stop_plan::expected_session_conflict(
                    "the agent is running a different session than expected_session_id",
                ),
            ));
        }
        let admitted_here = if ctx.release {
            None
        } else {
            self.interrupt_startup(
                &job,
                ctx.key,
                ctx.admission.clone(),
                ctx.fence,
                ctx.deadline,
            )
            .await?
        };
        let mut work = if ctx.release {
            job.control_state(ctx.deadline).await?
        } else {
            tokio::time::timeout_at(
                tokio::time::Instant::from_std(ctx.deadline.at()),
                job.state.lock(),
            )
            .await
            .map_err(|_| StopOutcomeError::from(lifecycle_busy(admitted_here.is_some())))?
        };
        if ctx
            .expected_session_id
            .as_ref()
            .is_some_and(|expected_session| &work.meta.session != expected_session)
        {
            let conflict = se_core::ops::stop_plan::expected_session_conflict(
                "the agent is running a different session than expected_session_id",
            );
            return Err(if admitted_here.is_some() {
                StopOutcomeError::Execution(conflict)
            } else {
                StopOutcomeError::Precondition(conflict)
            });
        }
        row.target.session_id = Some(work.meta.session.clone());
        row.target.launch_id = Some(
            se_proc::session_launch_id(&work.meta.session)
                .map_err(|e| StopOutcomeError::from(error("stop launch identity", e)))?,
        );
        row.target.process = work.process_view.clone();
        if work.custody.ownership_release.is_some() {
            self.fill_release(row, &work, ctx.deadline).await?;
            return Ok(());
        }
        if ctx.release {
            work.custody.key = Some(ctx.key.clone());
            work.admission = ctx.admission.clone();
            self.release_target(&mut work, row, ctx.deadline).await?;
            self.settle(&job);
            return Ok(());
        }
        if work.custody.released {
            if let Err(error) = self.flush_capture(&mut work, ctx.deadline).await
                && work.capture.failure().is_none()
            {
                return Err(StopOutcomeError::from(error));
            }
            self.retire_capture(&mut work, ctx.deadline).await?;
            return Ok(self.fill_exited(row, &work, true, ctx.deadline).await?);
        }
        self.stop_and_finish(
            &mut work,
            ctx.key,
            ctx.admission.clone(),
            ctx.fence,
            admitted_here,
            ctx.deadline,
        )
        .await?;
        self.settle(&job);
        Ok(self.fill_exited(row, &work, false, ctx.deadline).await?)
    }
    /// A witnessed exit, and the temporary agents that outlived it.
    async fn fill_exited(
        &self,
        row: &mut AgentStopResult,
        work: &super::launch::Work,
        already: bool,
        deadline: &Deadline,
    ) -> Result<()> {
        fill_stopped(row, work, already, &self.options.home)?;
        let left = &work.retirement.helpers_left;
        self.report_helpers_left(&work.meta.project.id, left, row, deadline)
            .await;
        Ok(())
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

fn latest_process_is_other_or_absent(
    control: &se_store::ControlTarget,
    expected: &se_types::SessionId,
) -> bool {
    match &control.latest_process {
        se_types::Read::Absent { .. } => true,
        se_types::Read::Present { value } => matches!(
            &value.current.body,
            EventBody::ProcessRegistered { identity, .. }
                | EventBody::ProcessTransition { identity, .. }
                if identity.session.as_ref() != Some(expected)
        ),
        se_types::Read::Unknown { .. } | se_types::Read::Unreadable { .. } => false,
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

/// Distinguishes pre-mutation `expected_session_id` refusals (promoted to a
/// top-level error) from execution/settling failures (retained on the row).
struct StopTargetCtx<'a> {
    expected: Option<se_core::ops::stop_plan::ExpectedLifecycle>,
    expected_session_id: Option<se_types::SessionId>,
    key: &'a IdempotencyKey,
    release: bool,
    admission: Admission,
    fence: &'a crate::runtime::store::StopFence,
    deadline: &'a Deadline,
}

enum StopOutcomeError {
    Precondition(SeError),
    Execution(SeError),
}

impl From<SeError> for StopOutcomeError {
    fn from(error: SeError) -> Self {
        Self::Execution(error)
    }
}

fn finalize_stop_row(
    mut row: AgentStopResult,
    result: std::result::Result<(), StopOutcomeError>,
    external: &[super::embedded_stop::EmbeddedRetirement],
) -> Result<AgentStopResult> {
    if let Err(error) = result {
        let error = match error {
            StopOutcomeError::Precondition(error) => return Err(error),
            StopOutcomeError::Execution(error) => error,
        };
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
#[cfg(test)]
mod tests {
    use super::*;
    use se_core::ops::agent_stop::{StopCapture, StopResume, StopTarget, StopWitness};
    use se_types::{AgentId, Code, Named, ProjectId, Provider};

    fn sample_stop_row() -> Result<AgentStopResult> {
        Ok(AgentStopResult {
            target: StopTarget {
                project: Named {
                    id: ProjectId::from_parts(1_700_000_000_000, [0x11; 10])?,
                    name: "demo".into(),
                },
                agent: Named {
                    id: AgentId::from_parts(1_700_000_000_000, [0x22; 10])?,
                    name: "worker".into(),
                },
                session_id: None,
                launch_id: None,
                provider: Provider::Claude,
                process: None,
            },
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
            resume: StopResume {
                state: "unavailable".into(),
                reason: None,
                conversation_id: None,
                provider: Provider::Claude,
                model: None,
                command: String::new(),
                argv: Vec::new(),
            },
        })
    }

    #[test]
    fn finalize_stop_row_promotes_only_precondition_errors() -> Result<()> {
        let precond = se_core::ops::stop_plan::expected_session_conflict(
            "the agent is running a different session than expected_session_id",
        );
        let err = finalize_stop_row(
            sample_stop_row()?,
            Err(StopOutcomeError::Precondition(precond)),
            &[],
        )
        .err()
        .ok_or_else(|| SeError::invalid("test", "precondition error must promote to Err"))?;
        assert_eq!(err.code(), Code::StateConflict);

        let busy_after_interrupt = finalize_stop_row(
            sample_stop_row()?,
            Err(StopOutcomeError::from(lifecycle_busy(true))),
            &[],
        )?;
        assert_eq!(busy_after_interrupt.result, "unwitnessed");
        let detail = busy_after_interrupt
            .witness
            .detail
            .as_deref()
            .unwrap_or_default();
        assert!(
            detail.contains("the startup stop was recorded"),
            "unexpected detail: {detail}"
        );

        let busy_without_interrupt = finalize_stop_row(
            sample_stop_row()?,
            Err(StopOutcomeError::from(lifecycle_busy(false))),
            &[],
        )?;
        assert_eq!(busy_without_interrupt.result, "unwitnessed");
        assert!(busy_without_interrupt.witness.detail.is_some());
        Ok(())
    }
}
