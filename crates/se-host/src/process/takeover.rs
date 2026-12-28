//! A live launch never silently stops work. Inspection precedes even credential
//! revocation; explicit takeover reuses native stop, capture and outside witness.
use super::supervisor::LaunchHandoff;
use super::{live_work::Operation, *};
use crate::{client::lease::Deadline, harness::grapt_process::ImagePair};
use se_core::ops::{
    AnyOutput, LaunchReply,
    agent_launch::{LaunchPlan, TakeoverGate, TakeoverJob, TakeoverReport, takeover_gate},
    process_commit::phase_key,
};
use se_store::{Admission, EventBody};
use se_types::{LifecycleId, Result, SeError, SessionId};
use sha2::Digest;
use std::{sync::atomic::Ordering, time::Duration};
mod replacement;
mod selection;

/// Force-kill wait (500 ms) plus stop/capture/replan overhead during takeover.
const TAKEOVER_STOP_OVERHEAD: Duration = Duration::from_secs(1);
/// Minimum time strictly above `LAUNCH_CLEANUP_RESERVE` needed to start the
/// successor once the original selection has stopped.
const TAKEOVER_SUCCESSOR_HEADROOM: Duration = Duration::from_secs(4);
type Stopped =
    Arc<tokio::sync::Mutex<std::collections::BTreeMap<se_types::LifecycleId, TakeoverReport>>>;
use selection::{combine_reports, process_identity};

#[derive(Clone)]
struct ReplacementPreflight {
    images: Option<ImagePair>,
    qualified_command: Arc<std::sync::Mutex<Option<super::launch_util::QualifiedCommand>>>,
    configured_command: Option<String>,
    fallback: Option<se_types::Read<se_types::ProviderSessionId>>,
}

impl ReplacementPreflight {
    fn take_qualified_command(
        &self,
        live: &ConfigFile,
        plan: &LaunchPlan,
    ) -> Option<super::launch_util::QualifiedCommand> {
        if configured_provider_command(live, plan) != self.configured_command {
            return None;
        }
        self.qualified_command
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }
}

fn configured_provider_command(cfg: &ConfigFile, plan: &LaunchPlan) -> Option<String> {
    match plan.profile.harness.as_deref() {
        Some(name) => cfg.harness(name).ok().map(|h| h.command.clone()),
        None => Some(cfg.provider_command(plan.details().provider).to_owned()),
    }
}

/// Minimum remaining caller budget required before takeover may stop the
/// original agent: `LAUNCH_CLEANUP_RESERVE` + successor startup headroom +
/// graceful stop window (`stop_grace_ms` or `DEFAULT_STOP_GRACE_MS`) +
/// force-kill/cleanup overhead.
pub(super) fn takeover_replacement_min_budget(stop_grace_ms: Option<u32>) -> Duration {
    let stop_grace = Duration::from_millis(u64::from(
        stop_grace_ms.unwrap_or(ProcessOptions::DEFAULT_STOP_GRACE_MS),
    ));
    super::supervisor::LAUNCH_CLEANUP_RESERVE
        .saturating_add(TAKEOVER_SUCCESSOR_HEADROOM)
        .saturating_add(stop_grace)
        .saturating_add(TAKEOVER_STOP_OVERHEAD)
}

struct TakeoverStop<'a> {
    job: &'a Arc<supervisor::Job>,
    plan: &'a LaunchPlan,
    admission: &'a Admission,
    expected: &'a LifecycleId,
    deadline: &'a Deadline,
}

fn empty_report(previous_session: SessionId, scope: String, witness: String) -> TakeoverReport {
    TakeoverReport {
        previous_session,
        previous_sessions: Vec::new(),
        new_conversation: false,
        scope,
        inventory_failure: None,
        external_services: Vec::new(),
        jobs_stopped: Vec::new(),
        jobs_remaining: Vec::new(),
        jobs_unproved: Vec::new(),
        witness,
    }
}

impl LaunchCoordinator {
    async fn reconcile_external_before_launch(
        &self,
        plan: LaunchPlan,
        admission: &Admission,
        deadline: &Deadline,
    ) -> Result<LaunchPlan> {
        let has_external_session = plan.control.sessions.iter().any(|rec| {
            let orig = rec.original.as_deref().unwrap_or(&rec.current);
            matches!(
                orig.body,
                EventBody::SessionPrepared {
                    surface: Some(se_store::SessionSurface::External),
                    ..
                }
            )
        });
        let has_external_reconcile_work = self
            .capability_admission
            .external
            .has_reconcile_work_for_agent(
                &plan.project.id,
                &plan.agent.id,
                crate::runtime::start::now_unix_micros()?,
            )?;
        if has_external_session || has_external_reconcile_work {
            crate::external::lifecycle::reconcile_external_for_launch_on_store(
                &self.store,
                &self.capability_admission.external,
                &self.human,
                &plan.project.id,
                &plan.agent.id,
                deadline,
                Some(&self.preflight),
            )
            .await?;
            // Always replan after expiry/revocation reconciliation so launch evaluates a
            // fresh post-reconciliation snapshot even if a concurrent call settled it.
            return self.replan_launch(&plan, admission, deadline).await;
        }
        Ok(plan)
    }

    /// Settle what ended sessions of this agent left behind, then refuse a
    /// selection that this launch may not replace.
    async fn settle_before_launch(
        self: &Arc<Self>,
        plan: LaunchPlan,
        admission: &Admission,
        deadline: &Deadline,
    ) -> Result<(LaunchPlan, bool)> {
        if plan.replayed {
            return Ok((plan, false));
        }
        // A confirmed selection skips startup-recovered exit settlement, and reconciliation
        // retires only stale or expired external bindings. A live external
        // seat is refused before the selection fence, so a confirmation
        // answered after one bound never offers --force for it.
        let plan = crate::reboot::after_recovered_exit(self, plan, admission, deadline).await?;
        let plan = self
            .reconcile_external_before_launch(plan, admission, deadline)
            .await?;
        // Settlement can replan after a same-key launch committed. Its
        // successor is the result to replay, never a takeover target.
        if plan.replayed {
            return Ok((plan, false));
        }
        let takeover = match takeover_gate(&plan.control) {
            TakeoverGate::ExternalSeat => {
                return Err(selection::live_external_seat_error(
                    &plan,
                    &self.options.home,
                ));
            }
            TakeoverGate::NoWork => false,
            TakeoverGate::RetrySetup => true,
            TakeoverGate::Confirmation => {
                if !plan.input.override_live {
                    return Err(self.confirm_relaunch(&plan, admission, deadline).await);
                }
                true
            }
        };
        self.require_force_selection(&plan)?;
        Ok((plan, takeover))
    }

    pub async fn launch(
        self: &Arc<Self>,
        plan: LaunchPlan,
        admission: Admission,
        deadline: &Deadline,
    ) -> Result<LaunchReply> {
        let _live = self.admit_operation(Operation::launch(&plan))?;
        self.harness_for(plan.profile.provider)?;
        let (mut plan, takeover) = self
            .settle_before_launch(plan, &admission, deadline)
            .await?;
        if !takeover {
            let images = self
                .preflight_relaunch(&mut plan, &admission, deadline)
                .await?;
            return self
                .launch_prepared(
                    plan,
                    admission,
                    deadline,
                    LaunchHandoff {
                        images,
                        qualified_command: None,
                        takeover: None,
                    },
                    #[cfg(feature = "remote")]
                    None,
                )
                .await;
        }
        let original_conversation = plan.conversation.clone();
        let images = self
            .preflight_relaunch(&mut plan, &admission, deadline)
            .await?;
        // Anything the successor's launch would refuse is refused here, while
        // the original agent is still running. Cap qualification so a slow or
        // hanging probe leaves enough budget for stopping and launching the
        // successor (or sending the refusal reply inside the caller's clock).
        let qualify_deadline =
            takeover_qualify_deadline(&plan.agent.name, self.options.stop_grace_ms, deadline)?;
        let configured_command = configured_provider_command(&self.live_configuration(), &plan);
        let qualified = self
            .qualify(&plan, images.clone(), None, &qualify_deadline)
            .await?;
        let preflight = ReplacementPreflight {
            images,
            qualified_command: Arc::new(std::sync::Mutex::new(Some(
                super::launch_util::QualifiedCommand {
                    command: qualified.command,
                    #[cfg(unix)]
                    alias_parent: qualified.alias_parent,
                },
            ))),
            configured_command,
            fallback: (plan.conversation != original_conversation)
                .then(|| plan.conversation.clone()),
        };
        let key = format!(
            "takeover/{:?}/{:?}/{}",
            admission.scope, admission.actor, plan.input.idempotency_key
        );
        let intent = sha2::Sha256::digest(
            serde_json::to_vec(&serde_json::json!({
                "operation": "launch.takeover", "launch": plan.input.intent(&plan.agent.id)?
            }))
            .map_err(|e| error("takeover intent", e))?,
        )
        .into();
        let (coordinator, stopped) = (
            Arc::downgrade(self),
            // Each original lifecycle has its own retained stop result. A retry
            // cannot stop a successor or repeat already achieved cleanup.
            Arc::new(tokio::sync::Mutex::new(std::collections::BTreeMap::new())),
        );
        let output = self
            .supervise_control(key, intent, deadline, move |deadline| {
                let (coordinator, plan, admission, stopped, preflight) = (
                    coordinator.clone(),
                    plan.clone(),
                    admission.clone(),
                    stopped.clone(),
                    preflight.clone(),
                );
                async move {
                    let coordinator = coordinator
                        .upgrade()
                        .ok_or_else(|| error("takeover retry", "the original host retired"))?;
                    coordinator
                        .replace_selected(plan, admission, &deadline, stopped, preflight)
                        .await
                }
            })
            .await?;
        match output {
            AnyOutput::AgentLaunch(value) => Ok(value.value),
            _ => Err(error(
                "takeover receipt",
                "the retained request has another operation",
            )),
        }
    }

    /// Close or await one lifecycle of this launch target that startup recovery
    /// already witnessed as exited (reboot or prior runtime crash).
    pub(crate) async fn close_recovered_exit(
        &self,
        plan: &LaunchPlan,
        record: &se_store::ProjectionRecord,
        pending: bool,
        deadline: &Deadline,
    ) -> Result<bool> {
        let lifecycle = &process_identity(record)?.record;
        let Some(job) = self
            .find_lifecycle_job(&plan.project.id, &plan.agent.id, lifecycle)?
            .filter(|job| {
                job.recovered_exited && (pending || !job.settled.load(Ordering::Acquire))
            })
        else {
            return Ok(false);
        };
        let wait = deadline.stage(std::time::Duration::from_secs(10))?;
        let mut locked = match crate::runtime::pool::within(&wait, job.lock()).await {
            Ok(work) => work,
            Err(err) if matches!(err.body.detail(), se_types::Detail::DeadlineExceeded(_)) => {
                return Err(super::settling(
                    "launch preparation",
                    "this agent's exited previous session is still finishing crash cleanup",
                    "Wait a few seconds and retry this launch without --force.",
                ));
            }
            Err(err) => return Err(err),
        };
        let work = locked.control()?;
        let Some(witness) = work.custody.witness().cloned() else {
            return Ok(false);
        };
        if !work.custody.released() {
            if work.custody.reconciled() {
                self.capture.wait_until_open(deadline).await?;
            }
            work.admission = work.cleanup_admission.clone();
            self.finish(work, witness, deadline).await?;
            self.settle(&job);
            if let Ok(mut fault) = job.fault.lock() {
                *fault = None;
            }
        }
        Ok(true)
    }
    async fn resolve_takeover_job(
        self: &Arc<Self>,
        plan: &LaunchPlan,
        expected: &se_types::LifecycleId,
        deadline: &Deadline,
        stop: bool,
    ) -> Result<Arc<supervisor::Job>> {
        match self.find_lifecycle_job(&plan.project.id, &plan.agent.id, expected)? {
            Some(job) => Ok(job),
            None if stop => self
                .cold_stop_job(&plan.control, &plan.project.id, deadline)
                .await?
                .ok_or_else(|| {
                    error(
                        "takeover custody",
                        "the recorded native lifecycle is unavailable",
                    )
                }),
            None => Err(error(
                "takeover custody",
                "the recorded lifecycle is awaiting native recovery",
            )),
        }
    }
    async fn stop_takeover_work(
        &self,
        ctx: &TakeoverStop<'_>,
        work: &mut owned::Work,
        inspected: Vec<InspectedJob>,
        report: &mut TakeoverReport,
    ) -> Result<()> {
        if !ctx.plan.input.override_live && !inspected.is_empty() {
            return Err(SeError::new(se_types::Detail::LaunchFailed(se_types::details::LaunchFailed {
                subject: ctx.plan.agent.name.clone(),
                reason: "Setup expired, but this window has running jobs. No process was stopped.".into(),
                next_step: "Wait for those jobs to finish, or use --force to explicitly stop this managed scope and reconnect.".into(),
            })));
        }
        work.custody.key = Some(phase_key(
            &ctx.plan.input.idempotency_key,
            &format!("takeover-stop/{}", ctx.expected),
        )?);
        work.admission = ctx.admission.clone();
        let witness = self.stop_native(work, ctx.deadline).await.map_err(|failure| error("takeover stop incomplete", format!("selected jobs: {}; their stop outcome is unproved; inspect the original lifecycle before retrying: {failure}", job_names(&report.jobs_remaining))))?;
        work.custody.record_witness(witness.clone());
        report.witness =
            "native root exit and empty owned scope witnessed; capture and lifecycle cleanup pending"
                .into();
        work.admission = work.cleanup_admission.clone();
        self.finish(work, witness, ctx.deadline)
            .await
            .map_err(|failure| successor_failure(report, failure))?;
        self.settle(ctx.job);
        if let Some(failure) = work.capture.failure()
            && !ctx.plan.input.override_live
        {
            return Err(successor_failure(
                report,
                error(
                    "takeover capture",
                    format!(
                        "old process stopped but capture failed: {}; original transcript retained; inspect before relaunch",
                        failure.message()
                    ),
                ),
            ));
        }
        let (bound, force) = (ctx.deadline.at(), ctx.plan.input.override_live);
        let (stopped, remaining, unproved) = self
            .on_pool(ctx.deadline, move || {
                let (mut stopped, mut remaining, mut unproved) = (Vec::new(), Vec::new(), Vec::new());
                for job in inspected {
                    let read = match se_proc::read_process_until(job.identity.machine.clone(), job.identity.pid, bound) {
                        Ok(read) => read,
                        Err(cause) if force => {
                            let mut view = job.view;
                            view.command = format!("{} (exit observation unreadable: {cause:?})", view.command);
                            unproved.push(view);
                            continue;
                        }
                        Err(cause) => return Err(error("takeover job exit unreadable", format!("PID {}: {cause:?}; owned scope already stopped; individual job exit unproved; no successor launched", job.identity.pid.0))),
                    };
                    match read {
                        se_proc::ProcessRead::Present(live) if live.identity.boot == job.identity.boot && live.identity.start == job.identity.start && matches!(live.state, se_proc::NativeState::Running | se_proc::NativeState::Stopped) => remaining.push(job.view),
                        _ => stopped.push(job.view),
                    }
                }
                Ok((stopped, remaining, unproved))
            })
            .await?;
        report.jobs_stopped = stopped;
        report.jobs_remaining = remaining;
        report.jobs_unproved = unproved;
        report.new_conversation = work.capture.service_lost || work.capture.failure().is_some();
        report.witness = match work.capture.failure() {
            Some(failure) => format!("native root exit and empty owned scope witnessed; session cleanup completed; final capture unavailable: {}", failure.message()),
            None => "native root exit and empty owned scope witnessed; capture and lifecycle cleanup completed".into(),
        };
        Ok(())
    }
    async fn inspect_takeover(
        self: &Arc<Self>,
        plan: &LaunchPlan,
        admission: &Admission,
        deadline: &Deadline,
        stop: bool,
    ) -> Result<TakeoverReport> {
        let expected = process_identity(&plan.control.processes[0])?.record.clone();
        let job = self
            .resolve_takeover_job(plan, &expected, deadline, stop)
            .await?;
        if stop && plan.input.override_live {
            let key = phase_key(
                &plan.input.idempotency_key,
                &format!("takeover-startup/{expected}"),
            )?;
            self.interrupt_startup(&job, &key, admission.clone(), &None, deadline)
                .await?;
        }
        let mut locked = if stop {
            tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline.at()),
                job.lock(),
            )
            .await
            .map_err(|_| {
                super::settling(
                    "takeover startup",
                    "the original launch is still settling and holds its lifecycle; no replacement was performed yet",
                    "Wait a few seconds, then retry this --force request with its original request key.",
                )
            })?
        } else {
            job.control_state(deadline).await?
        };
        let work = locked.control()?;
        if work.meta.lifecycle != expected || work.custody.marker().is_some() {
            return Err(error(
                "takeover selection",
                "the selected lifecycle changed or its native ownership was released",
            ));
        }
        if stop
            && !work.custody.released()
            && let Some(witness) = work.custody.reconciled_witness().cloned()
        {
            self.finish(work, witness, deadline).await?;
        }
        if work.custody.released() && work.custody.witness().is_some() {
            let mut report = empty_report(
                work.meta.session.clone(),
                "the original retained native scope".into(),
                "original native scope already closed; retained session cleanup completed".into(),
            );
            report.new_conversation = work.capture.service_lost || work.capture.failure().is_some();
            return Ok(report);
        }
        let native = self.native.clone();
        let process = work.process.clone().ok_or_else(|| {
            error(
                "takeover inspection",
                "no retained native process; reconcile its preparation first",
            )
        })?;
        let (bound, force) = (deadline.at(), stop && plan.input.override_live);
        let (inspected, scope, inventory_failure) = self
            .on_pool(deadline, move || {
                match inventory(&native, &process, bound) {
                    Ok((jobs, scope)) => Ok((jobs, scope, None)),
                    Err(failure) if force => Ok((
                        Vec::new(),
                        "the exact retained native scope; diagnostic job inventory is unavailable"
                            .into(),
                        Some(failure.to_string()),
                    )),
                    Err(failure) => Err(failure),
                }
            })
            .await?;
        let mut report = empty_report(work.meta.session.clone(), scope, "not stopped".into());
        report.inventory_failure = inventory_failure;
        report.jobs_remaining = inspected.iter().map(|job| job.view.clone()).collect();
        if stop {
            let ctx = TakeoverStop {
                job: &job,
                plan,
                admission,
                expected: &expected,
                deadline,
            };
            self.stop_takeover_work(&ctx, work, inspected, &mut report)
                .await?;
        }
        Ok(report)
    }
}

fn job_names(jobs: &[TakeoverJob]) -> String {
    jobs.iter()
        .map(|job| {
            format!(
                "PID {}: {}",
                job.pid,
                se_types::terminal::line(&job.command)
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn successor_failure(report: &TakeoverReport, failure: SeError) -> SeError {
    // A retained successor waiting for its provider is a known pending launch,
    // not lost stop/capture evidence or an unreadable takeover outcome.
    if failure.code() == se_types::Code::LaunchReadinessTimeout {
        return failure;
    }
    se_core::scope::unreadable(
        "takeover incomplete",
        &format!(
            "previous session {} was retired; observed job exits: {}; witness: {}; jobs still running: {:?}; individual exits unproved: {:?}; external service jobs not stopped: {:?}; inventory unavailable: {:?}. Successor or cleanup failed: {failure}",
            report.previous_session,
            job_names(&report.jobs_stopped),
            report.witness,
            report.jobs_remaining,
            report.jobs_unproved,
            report.external_services,
            report.inventory_failure
        ),
    )
}

/// Scope membership, native identity and command readability are independent
/// observations. None of the diagnostic PIDs becomes a signalling selector.
fn inventory(
    native: &se_proc::NativeProcessRuntime,
    process: &se_proc::OwnedProcess,
    bound: std::time::Instant,
) -> Result<(Vec<InspectedJob>, String)> {
    let observed = native
        .observe(process)
        .map_err(|cause| error("takeover job inventory", cause))?;
    let remaining = &observed.scope.remaining;
    if remaining.population == se_proc::Population::Unknown
        || !matches!(remaining.extent, se_proc::EnumerationExtent::Complete)
    {
        return Err(error(
            "takeover job inventory",
            format!(
                "unreadable or incomplete: population={:?}, extent={:?}; no diagnostic job count is available",
                remaining.population, remaining.extent
            ),
        ));
    }
    let mut jobs = Vec::new();
    let mut command_bytes = 0_usize;
    let mut members = remaining.known_live.clone();
    #[cfg(any(target_os = "linux", windows))]
    let viewer = native
        .window_viewer(process)
        .map_err(|cause| error("takeover terminal inventory", cause))?;
    #[cfg(target_os = "linux")]
    members.extend(
        se_proc::read_process_descendants(&observed.record.root, bound)
            .map_err(|cause| error("takeover descendant inventory", cause))?,
    );
    members.sort_by_key(|member| member.pid.0);
    members.dedup();
    for member in &members {
        if member == &observed.record.root {
            continue;
        }
        #[cfg(any(target_os = "linux", windows))]
        if viewer.as_ref() == Some(member) {
            continue;
        }
        let command = se_proc::read_process_command(member, bound).map_err(|cause| {
            error(
                "takeover job command unreadable",
                format!(
                    "PID {}: {cause:?}; the job command is unreadable",
                    member.pid.0
                ),
            )
        })?;
        if let Some(command) = command {
            command_bytes += command.len();
            if command_bytes > 256 * 1024 {
                return Err(error(
                    "takeover job inventory",
                    "command inventory exceeds 256 KiB; no process was stopped; inspect the jobs outside this bounded launch report before stopping explicitly",
                ));
            }
            jobs.push(InspectedJob {
                identity: member.clone(),
                view: TakeoverJob {
                    pid: member.pid.0,
                    command,
                },
            });
        }
    }
    jobs.sort_by_key(|job| job.view.pid);
    let scope = if cfg!(windows) {
        "Windows job members; commands show executable paths only; explicit breakaway is outside the job"
    } else {
        "Linux tracked group plus currently attributable descendants; already reparented escaped jobs cannot be attributed or proven absent"
    };
    Ok((jobs, scope.to_owned()))
}

fn insufficient_takeover_budget(agent: &str, remaining: Duration, required: Duration) -> SeError {
    let required_label = if required.subsec_millis() == 0 {
        format!("{}s", required.as_secs())
    } else {
        format!("{}ms", required.as_millis())
    };
    SeError::new(se_types::Detail::LaunchFailed(
        se_types::details::LaunchFailed {
            subject: agent.into(),
            reason: format!(
                "not enough launch deadline remains ({}ms left; at least {required_label} required) to stop the running agent and start a successor safely; no process was stopped",
                remaining.as_millis(),
            ),
            next_step: "Retry `se launch --force` once the machine is less busy or with a full launch deadline.".into(),
        },
    ))
}

fn takeover_qualify_deadline(
    agent: &str,
    stop_grace_ms: Option<u32>,
    deadline: &Deadline,
) -> Result<Deadline> {
    let remaining = deadline.remaining()?;
    let required = takeover_replacement_min_budget(stop_grace_ms);
    let budget = remaining.saturating_sub(required);
    if budget.is_zero() {
        return Err(insufficient_takeover_budget(agent, remaining, required));
    }
    deadline.stage(budget)
}

pub(super) fn ensure_takeover_replacement_budget(
    agent: &str,
    stop_grace_ms: Option<u32>,
    deadline: &Deadline,
) -> Result<()> {
    let remaining = deadline.remaining()?;
    let required = takeover_replacement_min_budget(stop_grace_ms);
    if remaining < required {
        return Err(insufficient_takeover_budget(agent, remaining, required));
    }
    Ok(())
}

struct InspectedJob {
    identity: se_proc::ProcessIdentity,
    view: TakeoverJob,
}

#[cfg(test)]
mod tests {
    use super::{
        ensure_takeover_replacement_budget, takeover_qualify_deadline,
        takeover_replacement_min_budget,
    };
    use crate::client::lease::Deadline;
    use se_types::Detail;
    use std::{
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };

    type Check = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn takeover_qualify_deadline_reserves_replacement_budget_and_refuses_short_deadlines() -> Check
    {
        for (stop_grace_ms, expected_min, short_cases) in [
            (
                None,
                Duration::from_secs(18),
                [Duration::from_secs(12), Duration::from_secs(17)],
            ),
            (
                Some(500),
                Duration::from_millis(13_500),
                [Duration::from_secs(8), Duration::from_secs(13)],
            ),
        ] {
            assert_eq!(takeover_replacement_min_budget(stop_grace_ms), expected_min);
            let full = Deadline::new(Duration::from_secs(30), Arc::new(AtomicBool::new(false)))?;
            let capped = takeover_qualify_deadline("worker", stop_grace_ms, &full)?;
            let reserved = full.at().saturating_duration_since(capped.at());
            assert!(
                reserved >= expected_min - Duration::from_millis(50),
                "expected at least {expected_min:?} reserved, got {reserved:?}"
            );
            ensure_takeover_replacement_budget("worker", stop_grace_ms, &full)?;

            for short in short_cases {
                let deadline = Deadline::new(short, Arc::new(AtomicBool::new(false)))?;
                let qualify_err =
                    match takeover_qualify_deadline("worker", stop_grace_ms, &deadline) {
                        Ok(_) => {
                            return Err(
                                format!("short qualify {short:?} unexpectedly passed").into()
                            );
                        }
                        Err(error) => error,
                    };
                let replace_err =
                    match ensure_takeover_replacement_budget("worker", stop_grace_ms, &deadline) {
                        Ok(()) => {
                            return Err(
                                format!("short replacement {short:?} unexpectedly passed").into()
                            );
                        }
                        Err(error) => error,
                    };
                for error in [qualify_err, replace_err] {
                    let Detail::LaunchFailed(detail) = error.body.detail() else {
                        return Err(format!(
                            "expected LaunchFailed, got {:?}",
                            error.body.detail()
                        )
                        .into());
                    };
                    assert!(
                        detail.reason.contains("no process was stopped"),
                        "{}",
                        detail.reason
                    );
                }
            }
        }
        Ok(())
    }
}
