//! Stop requests keep their exact admitted selection and continue after caller
//! disconnect. One target's failure cannot suppress independent target results.
use super::cold_stop::{already_stopped, empty_row, fill_embedded_retired};
pub(super) use super::cold_stop::{fill_stopped, refusal_detail};
use super::requests::ControlOutcome;
use super::stop::outcome::{StopOutcomeError, finalize_stop_row, lock_timeout_error};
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
            .supervise_fenced_classified(key, intent, fence, deadline, move |deadline, fence| {
                let coordinator = coordinator.clone();
                let plan = plan.clone();
                let admission = admission.clone();
                async move {
                    let (result, outcome) = coordinator
                        .upgrade()
                        .ok_or_else(|| error("stop retry", "the original host has retired"))?
                        .stop_selected_classified(plan, admission, fence, &deadline)
                        .await?;
                    Ok((se_core::ops::AnyOutput::from(result), outcome))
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
        plan: StopPlan,
        admission: Admission,
        fence: crate::runtime::store::StopFence,
        deadline: &Deadline,
    ) -> Result<StopResult> {
        Ok(self
            .stop_selected_classified(plan, admission, fence, deadline)
            .await?
            .0)
    }
    pub(super) async fn stop_selected_classified(
        self: &Arc<Self>,
        mut plan: StopPlan,
        admission: Admission,
        fence: crate::runtime::store::StopFence,
        deadline: &Deadline,
    ) -> Result<(StopResult, ControlOutcome)> {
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
        let mut any_mutated = false;
        for target in plan.targets {
            let mut admitted = admission.clone();
            admitted.scope = se_store::Scope::Project(target.target.project.id.clone());
            let (row, mutated) = self
                .stop_target(
                    target,
                    &plan.input.idempotency_key,
                    plan.input.release,
                    admitted,
                    &fence,
                    deadline,
                )
                .await?;
            any_mutated |= mutated;
            stops.push(row);
        }
        let complete = selection_failures.is_empty()
            && stops
                .iter()
                .all(|row| matches!(row.result.as_str(), "stopped" | "already-stopped"));
        let outcome = if complete {
            ControlOutcome::Committed
        } else if !any_mutated && !plan.input.all {
            ControlOutcome::UncommittedPoll
        } else {
            ControlOutcome::PartialRetryable
        };
        if plan.input.all {
            return Ok((
                StopResult {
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
                },
                outcome,
            ));
        }
        let row = stops
            .pop()
            .ok_or_else(|| SeError::invalid("stop selection", "one resolved target"))?;
        Ok((
            StopResult {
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
            },
            outcome,
        ))
    }
    /// Native effects run under this request's admission and fence; cleanup
    /// after the witnessed exit runs under the host's own cleanup custody.
    async fn stop_and_finish(
        &self,
        ctx: &StopTargetCtx<'_>,
        job: &Arc<Job>,
        work: &mut super::launch::Work,
        admitted_here: Option<se_types::EventId>,
    ) -> std::result::Result<(), StopOutcomeError> {
        let previous_key = work.custody.key.clone();
        if !ctx.if_idle {
            work.custody.key = Some(ctx.key.clone());
        }
        work.admission = ctx.admission.clone();
        work.custody.fence = ctx.fence.clone();
        work.custody.admitted_here = admitted_here;
        let witness = self
            .stop_native_guarded(
                work,
                ctx.if_idle.then_some(job),
                Some(ctx.key),
                ctx.deadline,
            )
            .await;
        // Restore host custody on every outcome: a failed attempt must not
        // leave its request admission, fence, or pre-commit stop key on the job.
        work.custody.admitted_here = None;
        work.admission = work.cleanup_admission.clone();
        work.custody.fence = None;
        let witness = match witness {
            Ok(witness) => witness,
            Err(StopOutcomeError::Precondition(err)) => {
                work.custody.key = previous_key;
                return Err(StopOutcomeError::Precondition(err));
            }
            Err(err) => return Err(err),
        };
        work.custody.key = Some(ctx.key.clone());
        work.custody.record_witness(witness.clone());
        self.finish(work, witness, ctx.deadline)
            .await
            .map_err(StopOutcomeError::from)
    }
    async fn stop_target(
        self: &Arc<Self>,
        target: ControlAgent,
        key: &IdempotencyKey,
        release: bool,
        admission: Admission,
        fence: &crate::runtime::store::StopFence,
        deadline: &Deadline,
    ) -> Result<(AgentStopResult, bool)> {
        let ctx = StopTargetCtx {
            expected: target.expected.clone(),
            expected_session_id: target.expected_session_id.clone(),
            if_idle: target.if_idle,
            key,
            release,
            admission,
            fence,
            deadline,
        };
        let _idle_guards = ctx
            .if_idle
            .then(|| {
                self.acquire_if_idle_guards(
                    &target.target.project.id,
                    &target.target.agent.id,
                    ctx.expected_session_id.as_ref(),
                )
            })
            .transpose()?;
        let retained = self.stop_job(&target);
        let mut row = empty_row(target, &self.options.home);
        let mut external = Vec::new();
        let mut mutated = false;
        let result: std::result::Result<(), StopOutcomeError> = async {
            let Some(job) = self
                .resolve_stop_job(&ctx, retained, &mut row, &mut external, &mut mutated)
                .await?
            else {
                return Ok(());
            };
            self.stop_resolved_job(&ctx, job, &mut row, &mut mutated)
                .await
        }
        .await;
        Ok((finalize_stop_row(row, result, &external)?, mutated))
    }
    async fn resolve_stop_job(
        self: &Arc<Self>,
        ctx: &StopTargetCtx<'_>,
        retained: Result<Option<Arc<Job>>>,
        row: &mut AgentStopResult,
        external: &mut Vec<super::embedded_stop::EmbeddedRetirement>,
        mutated: &mut bool,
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
        if ctx.if_idle {
            let has_matching_unsettled_job =
                matches!(&retained, Ok(Some(job)) if Self::job_matches_current(job, &current));
            self.check_if_idle_before_stop(
                &row.target.project.id,
                &row.target.agent.id,
                ctx.expected_session_id.as_ref(),
                &current,
                has_matching_unsettled_job,
            )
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
            if external.iter().any(|b| b.changed) {
                *mutated = true;
            }
        }
        if !external.is_empty() && current.processes.is_empty() {
            fill_embedded_retired(row, external);
            return Ok(None);
        }
        if !se_core::ops::stop_plan::single_lifecycle(&current) {
            return Err(StopOutcomeError::from(error(
                "stop lifecycle inventory",
                "more than one unreleased lifecycle belongs to this agent; retain the full inventory for owner reconciliation",
            )));
        }
        self.resolve_retained_or_cold_job(ctx, &current, retained, row, mutated)
            .await
    }
    async fn resolve_retained_or_cold_job(
        self: &Arc<Self>,
        ctx: &StopTargetCtx<'_>,
        current: &se_store::ControlTarget,
        retained: Result<Option<Arc<Job>>>,
        row: &mut AgentStopResult,
        mutated: &mut bool,
    ) -> std::result::Result<Option<Arc<Job>>, StopOutcomeError> {
        let retained = match retained? {
            // A settled prior managed job must not mask a newer live external seat.
            Some(job)
                if ctx.if_idle
                    && !Self::job_matches_current(&job, current)
                    && (!current.sessions.is_empty() || !current.processes.is_empty()) =>
            {
                None
            }
            other => other,
        };
        let job = match retained {
            Some(job) => Some(job),
            None if ctx.if_idle => {
                return self
                    .resolve_if_idle_cold_job(current, row, ctx.deadline)
                    .await;
            }
            None => match &ctx.expected_session_id {
                Some(expected_session)
                    if latest_process_is_other_or_absent(current, expected_session) =>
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
                    *mutated = true;
                    self.cold_stop_job(current, &row.target.project.id, ctx.deadline)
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
    fn verify_resolved_job_preconditions(
        &self,
        ctx: &StopTargetCtx<'_>,
        job: &Job,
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
                    Some(job.session.clone()),
                ),
            ));
        }
        if ctx.if_idle {
            self.check_if_idle_job_ready(job)
                .map_err(StopOutcomeError::Precondition)?;
        }
        Ok(())
    }
    async fn stop_resolved_job(
        self: &Arc<Self>,
        ctx: &StopTargetCtx<'_>,
        job: Arc<Job>,
        row: &mut AgentStopResult,
        mutated: &mut bool,
    ) -> std::result::Result<(), StopOutcomeError> {
        self.verify_resolved_job_preconditions(ctx, &job)?;
        let admitted_here = if ctx.release || ctx.if_idle {
            None
        } else {
            let admitted = self
                .interrupt_startup(
                    &job,
                    ctx.key,
                    ctx.admission.clone(),
                    ctx.fence,
                    ctx.deadline,
                )
                .await?;
            if admitted.is_some() {
                *mutated = true;
            }
            admitted
        };
        let mut locked = if ctx.release {
            job.control_state(ctx.deadline).await?
        } else {
            tokio::time::timeout_at(
                tokio::time::Instant::from_std(ctx.deadline.at()),
                job.lock(),
            )
            .await
            .map_err(|_| lock_timeout_error(ctx.if_idle, &job.session, admitted_here.is_some()))?
        };
        let work = locked.control()?;
        if ctx
            .expected_session_id
            .as_ref()
            .is_some_and(|expected_session| &work.meta.session != expected_session)
        {
            let conflict = se_core::ops::stop_plan::expected_session_conflict(
                "the agent is running a different session than expected_session_id",
                Some(work.meta.session.clone()),
            );
            return Err(if admitted_here.is_some() {
                StopOutcomeError::Execution(conflict)
            } else {
                StopOutcomeError::Precondition(conflict)
            });
        }
        self.stop_locked_work(ctx, &job, work, admitted_here, row, mutated)
            .await
    }
    async fn stop_locked_work(
        &self,
        ctx: &StopTargetCtx<'_>,
        job: &Arc<Job>,
        work: &mut super::launch::Work,
        admitted_here: Option<se_types::EventId>,
        row: &mut AgentStopResult,
        mutated: &mut bool,
    ) -> std::result::Result<(), StopOutcomeError> {
        row.target.session_id = Some(work.meta.session.clone());
        row.target.launch_id = Some(
            se_proc::session_launch_id(&work.meta.session)
                .map_err(|e| StopOutcomeError::from(error("stop launch identity", e)))?,
        );
        row.target.process = work.process_view.clone();
        if work.custody.marker().is_some() {
            self.fill_release(row, work, ctx.deadline).await?;
            return Ok(());
        }
        if ctx.release {
            *mutated = true;
            work.custody.key = Some(ctx.key.clone());
            work.admission = ctx.admission.clone();
            self.release_target(work, row, ctx.deadline).await?;
            self.settle(job);
            return Ok(());
        }
        if work.custody.released() {
            if let Err(error) = self.flush_capture(work, ctx.deadline).await
                && work.capture.failure().is_none()
            {
                return Err(StopOutcomeError::from(error));
            }
            self.retire_capture(work, ctx.deadline).await?;
            return Ok(self.fill_exited(row, work, true, ctx.deadline).await?);
        }
        if ctx.if_idle {
            self.check_if_idle_work(
                job,
                work,
                ctx.expected_session_id.as_ref(),
                &ctx.admission,
                ctx.deadline,
            )
            .await
            .map_err(StopOutcomeError::Precondition)?;
        }
        match self.stop_and_finish(ctx, job, work, admitted_here).await {
            Ok(()) => *mutated = true,
            Err(StopOutcomeError::Precondition(err)) => {
                return Err(StopOutcomeError::Precondition(err));
            }
            Err(err) => {
                *mutated = true;
                return Err(err);
            }
        }
        self.settle(job);
        Ok(self.fill_exited(row, work, false, ctx.deadline).await?)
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
            return self.find_matching_job(project, agent, |job| &job.session == expected_session);
        }
        self.find_job(project, agent)
    }
    pub(super) fn find_lifecycle_job(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        lifecycle: &se_types::LifecycleId,
    ) -> Result<Option<Arc<Job>>> {
        self.find_matching_job(project, agent, |job| &job.lifecycle == lifecycle)
    }

    fn find_matching_job(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        matches: impl Fn(&Job) -> bool,
    ) -> Result<Option<Arc<Job>>> {
        let jobs = self
            .jobs
            .0
            .lock()
            .map_err(|_| error("process supervisors", "poisoned retained registry"))?;
        Ok(jobs
            .values()
            .find(|job| &job.target.0 == project && &job.target.1 == agent && matches(job))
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
        || job
            .state
            .try_lock()
            .map_or(true, |state| state.capture_owed())
}

/// Distinguishes pre-mutation `expected_session_id` refusals (promoted to a
/// top-level error) from execution/settling failures (retained on the row).
struct StopTargetCtx<'a> {
    expected: Option<se_core::ops::stop_plan::ExpectedLifecycle>,
    expected_session_id: Option<se_types::SessionId>,
    if_idle: bool,
    key: &'a IdempotencyKey,
    release: bool,
    admission: Admission,
    fence: &'a crate::runtime::store::StopFence,
    deadline: &'a Deadline,
}
