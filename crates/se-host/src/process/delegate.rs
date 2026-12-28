//! Host-owned composite `delegate.start`, `delegate.cancel`, one-shot turn-1
//! auto-stop, and atomic post-`SessionEnded` completion notice + retirement.
mod worktree;

use super::{live_work::Operation, supervisor::Job, *};
use crate::client::lease::Deadline;
use se_core::{
    ops::{
        AgentLaunch, LaunchReply,
        delegate::{
            CompletionNoticeInput, DelegateCancelOutput, DelegateCancelPlan, DelegateStartOutput,
            DelegateStartPlan, completion_notice_batch, create_ephemeral_batch,
        },
        process_commit, process_plan,
    },
    store_error::store_error,
};
use se_repository::managed_worktree::Cleanup;
use se_store::{Admission, EventBody, RetirementReason, Snapshot};
use se_types::{Named, Read, Result};
use std::{sync::atomic::Ordering, time::Duration};

pub(super) struct OneShotCompletion {
    pub project: se_types::ProjectId,
    pub agent: Named<se_types::AgentId>,
    pub owner: se_types::HumanId,
    pub child_session: se_types::SessionId,
    pub provider: Option<se_store::Provider>,
    pub model: Option<String>,
    pub outcome: String,
    pub capture: se_core::ops::delegate::CaptureOutcome,
    pub reason: RetirementReason,
}

/// How a worker's creation reaches the writer. A remote caller's creation
/// carries the boundary permit of its admitted request.
pub(super) enum CreateWrite {
    Local,
    #[cfg(feature = "remote")]
    Remote(crate::remote::auth::AdmissionPermit),
}

impl LaunchCoordinator {
    pub(super) async fn delegate_start(
        self: &Arc<Self>,
        plan: DelegateStartPlan,
        admission: Admission,
        deadline: &Deadline,
    ) -> Result<DelegateStartOutput> {
        let live = self.admit_operation(Operation::Delegation)?;
        let _owned = self
            .lock_delegation(&admission, &plan.idempotency_key, deadline)
            .await?;
        let (agent_id, name, newly_created) = self
            .create_delegate(&plan, &admission, CreateWrite::Local, &live, deadline)
            .await?;
        let mut worktree = None;
        let reply = match self
            .ready_worktree(&plan.project.id, &agent_id, newly_created, deadline)
            .await
        {
            Ok(ready) => {
                worktree = ready;
                match self
                    .plan_delegate_launch(&plan, &agent_id, &admission, deadline)
                    .await
                {
                    Ok((lp, _)) => self.launch(lp, admission.clone(), deadline).await,
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };
        let reply = self
            .settle_delegate(reply, newly_created, &plan, &agent_id, deadline)
            .await?;
        let (session_id, permission_profile) = match reply {
            LaunchReply::Running(launched) => {
                (launched.session_id, Some(launched.permission_profile))
            }
            LaunchReply::Pending(pending) => (pending.session_id, None),
        };
        let (worktree_path, worktree_branch, worktree_base_sha) = worktree
            .map(|made| (made.path, made.branch, made.base_sha))
            .map_or((None, None, None), |(path, branch, base)| {
                (Some(path), Some(branch), Some(base))
            });
        Ok(DelegateStartOutput {
            agent_id,
            name,
            session_id,
            provider: plan.provider,
            model: plan.model,
            profile: plan.named_profile,
            permission_profile,
            max_preset: self.live_configuration().delegation.max_preset,
            ttl_seconds: plan.ephemeral.ttl_seconds,
            handoff_included: plan.handoff_included,
            worktree_path,
            worktree_branch,
            worktree_base_sha,
        })
    }

    /// Qualify provider/harness BEFORE creating the ephemeral principal so a
    /// failed qualification never leaves an orphan agent behind (`I12`).
    /// Returns the worker, its name, and whether this call created it.
    pub(super) async fn create_delegate(
        self: &Arc<Self>,
        plan: &DelegateStartPlan,
        admission: &Admission,
        write: CreateWrite,
        live: &Arc<Operation>,
        deadline: &Deadline,
    ) -> Result<(se_types::AgentId, String, bool)> {
        if let Some((agent, name)) = &plan.existing_agent {
            // An earlier attempt may have committed it and failed before arming.
            self.arm_worker_ttl(plan.ephemeral.ttl_seconds);
            return Ok((agent.clone(), name.clone(), false));
        }
        self.qualify_delegate(plan, deadline).await?;
        let mut commit_plan = plan.clone();
        commit_plan.ephemeral.worktree = self.plan_worktree(plan, deadline).await?;
        let work = move |kernel: &se_core::dispatch::Kernel,
                         cx: &mut se_core::commit::Cx<'_, _>| {
            create_ephemeral_batch(kernel, &commit_plan, cx)
        };
        // The write runs on its own task, so it settles and arms expiry even
        // if this request is dropped while it waits or commits.
        let this = Arc::clone(self);
        let (owned_admission, owned_deadline) = (admission.clone(), deadline.clone());
        let ttl_seconds = plan.ephemeral.ttl_seconds;
        let plan_for_fence = plan.clone();
        let actor_for_fence = admission.actor.clone();
        let live = Arc::clone(live);
        let receipt = tokio::spawn(async move {
            let _live = live;
            let _create_guard = this
                .preflight
                .readiness(crate::runtime::pool::within(
                    &owned_deadline,
                    this.delegate_create_lock.lock(),
                ))
                .await?;
            let fence = this.capability_admission.policy_fence(
                this.options.configuration.clone(),
                Box::new(move |live| {
                    super::launch_util::verify_delegate_create_config(
                        &plan_for_fence,
                        &actor_for_fence,
                        live,
                    )
                }),
            );
            let written = match write {
                CreateWrite::Local => {
                    this.store
                        .commit_with_policy_fence(
                            owned_admission,
                            &owned_deadline,
                            None,
                            fence,
                            work,
                        )
                        .await
                }
                #[cfg(feature = "remote")]
                CreateWrite::Remote(permit) => {
                    this.store
                        .commit_remote_with_policy_fence(
                            owned_admission,
                            &owned_deadline,
                            None,
                            permit,
                            fence,
                            work,
                        )
                        .await
                }
            };
            // Armed whatever the reply: an unavailable or unknown outcome may
            // still be a committed worker, and a spare sweep finds nothing.
            this.arm_worker_ttl(ttl_seconds);
            written
        })
        .await
        .map_err(|join| error("delegate creation", join))??;
        // A concurrent request with the same key may have won the write; the
        // worker is the one the receipt committed, never this plan's guess.
        let created = matches!(receipt.state, se_store::CommitState::Committed);
        let (agent, name) = self
            .store
            .read(admission.clone(), deadline, move |cx| {
                se_core::ops::delegate::committed_worker(&receipt, cx)
            })
            .await
            .map_err(|err| err.with_committed(se_types::ErrorCommitted::Yes))?;
        Ok((agent, name, created))
    }

    /// Schedule the expiry sweep that retires this worker at its lifetime.
    fn arm_worker_ttl(self: &Arc<Self>, ttl_seconds: u32) {
        let wait =
            Duration::from_secs(u64::from(ttl_seconds)).saturating_add(Duration::from_millis(100));
        self.arm_ephemeral_ttl(wait);
    }

    /// The worker's first launch, keyed under the delegation's own key,
    /// returning the exact configuration snapshot used to plan it.
    pub(super) async fn plan_delegate_launch(
        &self,
        plan: &DelegateStartPlan,
        agent: &se_types::AgentId,
        admission: &Admission,
        deadline: &Deadline,
    ) -> Result<(
        se_core::ops::agent_launch::LaunchPlan,
        se_config::config_policy::ConfigFile,
    )> {
        // The worker starts from its committed saved profile, not from what
        // the current configuration would choose now.
        let launch_input = AgentLaunch {
            target_agent_id: Some(agent.clone()),
            resume: None,
            model: None,
            task: Some(plan.composed_task.clone()),
            detach: true,
            override_live: false,
            force_selection: None,
            expected_harness: None,
            expected_model: None,
            expected_profile: None,
            idempotency_key: process_commit::phase_key(&plan.idempotency_key, "delegate-launch")?,
            owner_agent: None,
            owner_provider: None,
        };
        let configuration = self.live_configuration();
        let planned_cfg = configuration.clone();
        let launch = self
            .store
            .plan(admission.clone(), deadline, None, move |kernel, cx| {
                process_plan::launch(kernel, launch_input, &configuration, cx)
            })
            .await?;
        Ok((launch, planned_cfg))
    }

    /// A launch that failed before activation retires the worker this call
    /// created, so it never counts until TTL. The host does that as the Owner,
    /// whoever called: the launch may have failed because the caller ended,
    /// was retired or lost its grant, and then it controls no worker.
    pub(super) async fn settle_delegate(
        &self,
        reply: Result<LaunchReply>,
        newly_created: bool,
        plan: &DelegateStartPlan,
        agent: &se_types::AgentId,
        deadline: &Deadline,
    ) -> Result<LaunchReply> {
        let launch_err = match reply {
            Ok(reply) => return Ok(reply),
            Err(error) => error.with_committed(se_types::ErrorCommitted::Yes),
        };
        if !newly_created {
            return Err(launch_err);
        }
        match self
            .retire_failed_delegate(&plan.project.id, agent, deadline)
            .await
        {
            Ok(None) => Err(launch_err),
            Ok(Some(left)) => Err(error(
                "delegate.start",
                format!(
                    "launch failed ({}); the worktree of temporary agent {agent} was not cleaned up. {left}",
                    launch_err.body
                ),
            )
            .with_committed(se_types::ErrorCommitted::Yes)),
            Err(cleanup_err) => Err(error(
                "delegate.start",
                format!(
                    "launch was not confirmed ({}). Cleanup of temporary agent {agent} could not be verified ({}). Check `se agent list --include-temp` and retry only with the original key",
                    launch_err.body, cleanup_err.body
                ),
            )
            .with_committed(se_types::ErrorCommitted::Yes)),
        }
    }

    async fn qualify_delegate(&self, plan: &DelegateStartPlan, deadline: &Deadline) -> Result<()> {
        let qualify_deadline = delegate_qualify_deadline(deadline)?;
        let harness = self.harness_for(plan.stored_provider)?;
        let provider = plan.provider;
        let configuration = self.live_configuration();
        let configuration_file = self.configuration_file.clone();
        let harness_name = plan.harness.clone();
        let (command, qualification) = self
            .store
            .pool
            .run_owned(&qualify_deadline, move || {
                let command = super::launch_util::resolve_provider_launch(
                    &configuration,
                    provider,
                    configuration_file.as_deref(),
                    harness_name.as_deref(),
                )?;
                let qualification = if provider == se_types::Provider::Codex {
                    se_proc::native_ipc::ExecutableStamp::observe(&command.executable)
                        .map_err(|e| error("Codex qualification image", e))?
                } else {
                    None
                };
                Ok((command, qualification))
            })
            .await?;
        self.preflight
            .readiness(harness.probe_direct(
                crate::ProbeRequest {
                    kind: harness.kind(),
                    command: command.executable,
                },
                qualification,
                super::launch_util::call(self.store.generation, &qualify_deadline)?,
            ))
            .await?;
        Ok(())
    }

    /// Clean up a freshly created ephemeral agent if `self.launch` fails before
    /// activation, so failed launches never leave counted orphans until TTL.
    /// Surfaces any cleanup failure instead of discarding it silently. Its
    /// worktree goes too when untouched; otherwise the text says what is left.
    async fn retire_failed_delegate(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        deadline: &Deadline,
    ) -> Result<Option<String>> {
        let bound = deadline.stage(Duration::from_secs(5))?;
        self.stop_ephemeral_jobs(project, agent, None, owned::OneShotExit::Cancelled, &bound)
            .await?;
        if self
            .has_unresolved_live_work(project, agent, &bound)
            .await?
        {
            return Err(error(
                "delegate.start cleanup",
                format!("temporary agent {agent} still has unresolved live work"),
            ));
        }
        let left = match self
            .settle_worktree(project, agent, Cleanup::IfUntouched, &bound)
            .await
        {
            Ok(None) => None,
            Ok(Some(report)) => (!report.is_removed()).then(|| report.text().replace('\n', "; ")),
            Err(failure) => Some(failure.body.to_string()),
        };
        let (host, target) = (self.owner_project_admission(project), agent.clone());
        self.store
            .commit(host, &bound, None, move |kernel, cx| {
                process_commit::retire_agent(kernel, target, RetirementReason::Cancelled, None, cx)
            })
            .await?;
        Ok(left)
    }

    /// Stop any active lifecycle for a temporary agent and terminally retire it
    /// with `RetirementReason::Cancelled`.
    pub(super) async fn delegate_cancel(
        &self,
        plan: DelegateCancelPlan,
        admission: Admission,
        deadline: &Deadline,
    ) -> Result<DelegateCancelOutput> {
        let _live = self.admit_operation(Operation::Delegation)?;
        // Held until the agent is retired, so no new seat attaches meanwhile.
        let (_seat, revoked) = match plan.external {
            true => Some(
                self.close_external_agent(&plan.project, &plan.agent.id, deadline)
                    .await?,
            ),
            false => None,
        }
        .unzip();
        let revoked = revoked.flatten();
        let stopped = self
            .stop_ephemeral_jobs(
                &plan.project,
                &plan.agent.id,
                None,
                owned::OneShotExit::Cancelled,
                deadline,
            )
            .await?;
        // A retry after the agent retired only reports its worktree: by then
        // someone may be using it.
        let mut cleanup = Cleanup::Never;
        if !plan.already_retired {
            if self
                .has_unresolved_live_work(&plan.project, &plan.agent.id, deadline)
                .await?
            {
                return Err(error(
                    "delegate.cancel",
                    format!(
                        "temporary agent {} still has live or unresolved sessions/processes; leaving unretired",
                        plan.agent.id
                    ),
                ));
            }
            let agent = plan.agent.id.clone();
            let retired = self
                .store
                .read(admission.clone(), deadline, move |cx| {
                    cx.read
                        .principal_retired(agent)
                        .map_err(|e| store_error(&e))
                })
                .await?;
            if !retired {
                cleanup = Cleanup::IfUntouched;
            }
        }
        let worktree = match stopped.worktree {
            Some(witnessed) => Some(witnessed),
            None => {
                self.settle_worktree(&plan.project, &plan.agent.id, cleanup, deadline)
                    .await?
            }
        };
        let stopped_lifecycle = stopped.any || revoked.is_some();
        if cleanup == Cleanup::IfUntouched {
            // A seat that attached after the plan was read is the newer one.
            let last = revoked.or_else(|| plan.final_session.clone());
            self.retire_cancelled(&plan, last, admission, deadline)
                .await?;
        }
        Ok(DelegateCancelOutput {
            agent_id: plan.agent.id,
            name: plan.agent.name,
            retired: true,
            stopped_lifecycle,
            worktree,
        })
    }

    async fn retire_cancelled(
        &self,
        plan: &DelegateCancelPlan,
        final_session: Option<se_types::SessionId>,
        admission: Admission,
        deadline: &Deadline,
    ) -> Result<()> {
        let agent = plan.agent.id.clone();
        if let Err(commit_err) = self
            .store
            .commit(admission.clone(), deadline, None, move |kernel, cx| {
                process_commit::retire_agent(
                    kernel,
                    agent,
                    RetirementReason::Cancelled,
                    final_session,
                    cx,
                )
            })
            .await
        {
            let recheck = plan.agent.id.clone();
            let now_retired = self
                .store
                .read(admission, deadline, move |cx| {
                    cx.read
                        .principal_retired(recheck)
                        .map_err(|e| store_error(&e))
                })
                .await
                .unwrap_or(false);
            if !now_retired {
                return Err(commit_err);
            }
        }
        Ok(())
    }

    /// Only a settled first turn can report idle. An exit takes the same
    /// path after final capture, with the same session key and no retirement.
    pub(super) async fn notify_initial_task(
        &self,
        work: &mut owned::Work,
        deadline: &Deadline,
    ) -> Result<()> {
        use se_core::ops::delegate::{InitialTaskOutcome, initial_task_notice};
        if self.stopping.load(Ordering::Acquire) || work.custody.key.is_some() {
            return Ok(());
        }
        let Some(requester) = work.initial_task_requester.clone() else {
            return Ok(());
        };
        let outcome = if work.retirement.session_retired {
            InitialTaskOutcome::Exited
        } else if work.mail.turn.is_failed() {
            InitialTaskOutcome::Failed
        } else {
            InitialTaskOutcome::Idle
        };
        // This courtesy cannot consume the cleanup or mail delivery window.
        let bound = deadline.stage((deadline.remaining()? / 2).min(Duration::from_secs(5)))?;
        let project = work.meta.project.id.clone();
        let agent = work.meta.agent.clone();
        let session = work.meta.session.clone();
        let capture = work.notice_capture();
        let recipient = requester.clone();
        let commit = self.store.commit_if_needed(
            self.owner_project_admission(&project),
            &bound,
            move |kernel, cx| {
                if cx
                    .read
                    .principal_retired(recipient.clone())
                    .map_err(|e| store_error(&e))?
                    || cx
                        .read
                        .session_sent_to(&session, &agent.id, &recipient)
                        .map_err(|e| store_error(&e))?
                {
                    return Ok(None);
                }
                initial_task_notice(kernel, agent, session, recipient, outcome, capture, cx)
                    .map(Some)
            },
        );
        if crate::runtime::pool::within(&bound, commit)
            .await??
            .is_some()
        {
            self.notify_mail_recipient(project, requester)?;
        }
        work.initial_task_requester = None;
        Ok(())
    }

    /// At the first settled turn, stop a one-shot helper or report a
    /// staying helper's result before offering it any follow-up mail.
    pub(super) async fn settle_initial_turn(
        &self,
        work: &mut owned::Work,
        job: &Job,
        deadline: &Deadline,
    ) -> Result<super::monitor::StopOutcome> {
        use super::monitor::StopOutcome;
        if !work.session.active()
            || work.retirement.session_retired
            || work.custody.key.is_some()
            || !work.mail.turn.settled()
            || work.mail.flight.is_some()
        {
            return Ok(StopOutcome::NotNeeded);
        }
        if work.meta.ephemeral_one_shot {
            return Ok(self.stop_and_settle(work, job, deadline).await);
        }
        self.notify_initial_task(work, deadline).await?;
        Ok(StopOutcome::NotNeeded)
    }

    /// Commit the single atomic `Door::Host` / owner batch containing both the
    /// automated completion notice (`MessageSent`) and `AgentRetired { Completed }`,
    /// then wake the parent agent if it is currently running. Never starves the
    /// parent stop's remaining cleanup budget; on failure or crash, startup/sweep
    /// re-derives the exact same idempotent batch.
    pub(super) async fn finalize_one_shot_completion(
        &self,
        work: &mut owned::Work,
        outcome: String,
        capture: se_core::ops::delegate::CaptureOutcome,
        reason: RetirementReason,
        deadline: &Deadline,
    ) {
        let Ok(remaining) = deadline.remaining() else {
            return;
        };
        let cap = (remaining / 2).min(Duration::from_secs(10));
        if cap.is_zero() {
            return;
        }
        let Ok(bound) = deadline.stage(cap) else {
            return;
        };
        match self
            .commit_one_shot_completion(
                OneShotCompletion {
                    project: work.meta.project.id.clone(),
                    agent: work.meta.agent.clone(),
                    owner: work.meta.owner.clone(),
                    child_session: work.meta.session.clone(),
                    provider: Some(work.meta.provider),
                    model: work.meta.model.clone(),
                    outcome,
                    capture,
                    reason,
                },
                &bound,
            )
            .await
        {
            Ok(worktree) => work.worktree = worktree,
            Err(failure) => diagnostic!(
                "One-shot completion notice/retire deferred for {}: {}",
                work.meta.agent.id,
                failure.body
            ),
        }
    }

    /// Returns the worktree report its notice carries, when there was one.
    pub(super) async fn commit_one_shot_completion(
        &self,
        info: OneShotCompletion,
        deadline: &Deadline,
    ) -> Result<Option<se_core::ops::delegate::DelegateWorktreeReport>> {
        let OneShotCompletion {
            project,
            agent,
            owner,
            child_session,
            provider,
            model,
            outcome,
            capture,
            reason,
        } = info;
        let admission = self.owner_project_admission(&project);
        let lookup_agent = agent.id.clone();
        let (retired, created_by) = self
            .store
            .read(admission.clone(), deadline, move |cx| {
                let retired = cx
                    .read
                    .principal_retired(lookup_agent.clone())
                    .map_err(|e| store_error(&e))?;
                let created_by = match cx
                    .read
                    .principal(se_store::Actor::Agent(lookup_agent))
                    .map_err(|e| store_error(&e))?
                {
                    Read::Present { value } => {
                        let original = value.original.as_deref().unwrap_or(&value.current);
                        match &original.body {
                            // A remote caller's worker reports to the destination
                            // Owner, not to the anchor that never asked for it.
                            _ if matches!(original.header.actor, se_store::Actor::Remote(_)) => {
                                None
                            }
                            EventBody::PrincipalRegistered { created_by, .. } => created_by.clone(),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                Ok((retired, created_by))
            })
            .await?;
        if retired {
            return Ok(None);
        }
        // Settled before the notice, which then reports what was witnessed. A
        // host that stops in between settles again, and says so if it was gone.
        let worktree = self
            .settle_worktree(&project, &agent.id, Cleanup::IfUntouched, deadline)
            .await?;
        let reported = worktree.clone();
        let notify_target = std::sync::Arc::new(std::sync::Mutex::new(None));
        let capture_notify = notify_target.clone();
        self.store
            .commit(admission, deadline, None, move |kernel, cx| {
                let (batch, notify_agent) = completion_notice_batch(
                    kernel,
                    CompletionNoticeInput {
                        agent,
                        owner,
                        created_by,
                        child_session,
                        provider,
                        model,
                        outcome,
                        capture,
                        reason,
                        worktree,
                    },
                    cx,
                )?;
                if let Ok(mut slot) = capture_notify.lock() {
                    *slot = notify_agent;
                }
                Ok(batch)
            })
            .await?;
        let recipient = notify_target.lock().ok().and_then(|slot| slot.clone());
        if let Some(parent_agent) = recipient {
            self.notify_mail_recipient(project, parent_agent)?;
        }
        Ok(reported)
    }

    fn notify_mail_recipient(
        &self,
        project: se_types::ProjectId,
        agent: se_types::AgentId,
    ) -> Result<()> {
        let jobs = self
            .jobs
            .0
            .lock()
            .map_err(|_| error("mail wake registry", "launch registry is poisoned"))?;
        for job in jobs.values() {
            if !job.settled.load(Ordering::Acquire)
                && job.target == (project.clone(), agent.clone())
            {
                job.mail_pending.store(true, Ordering::Release);
                job.wake.event.notify_one();
            }
        }
        Ok(())
    }
}

/// Reserve `LAUNCH_CLEANUP_RESERVE` plus startup headroom so a slow-but-successful
/// qualification still leaves room to create and start the worker, and a hanging
/// probe refuses well inside the caller's clock with margin to send the reply.
const DELEGATE_POST_QUALIFY_RESERVE: Duration =
    super::supervisor::LAUNCH_CLEANUP_RESERVE.saturating_add(Duration::from_secs(4));
const DELEGATE_REPLY_HEADROOM: Duration = Duration::from_secs(2);

fn delegate_qualify_deadline(deadline: &Deadline) -> Result<Deadline> {
    let remaining = deadline.remaining()?;
    let reserve = if remaining > DELEGATE_POST_QUALIFY_RESERVE {
        DELEGATE_POST_QUALIFY_RESERVE
    } else if remaining > DELEGATE_REPLY_HEADROOM {
        DELEGATE_REPLY_HEADROOM
    } else {
        Duration::ZERO
    };
    deadline.stage(remaining.saturating_sub(reserve))
}

#[cfg(test)]
mod tests {
    use super::{
        DELEGATE_POST_QUALIFY_RESERVE, DELEGATE_REPLY_HEADROOM, delegate_qualify_deadline,
    };
    use crate::client::lease::Deadline;
    use std::{
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };

    type Check = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn delegate_qualify_deadline_keeps_startup_and_reply_headroom() -> Check {
        let full = Deadline::new(Duration::from_secs(30), Arc::new(AtomicBool::new(false)))?;
        let capped = delegate_qualify_deadline(&full)?;
        let reserved = full.at().saturating_duration_since(capped.at());
        assert!(
            reserved >= DELEGATE_POST_QUALIFY_RESERVE - Duration::from_millis(50),
            "expected at least {:?} reserved on full deadline, got {:?}",
            DELEGATE_POST_QUALIFY_RESERVE,
            reserved
        );

        let shorter = Deadline::new(Duration::from_secs(8), Arc::new(AtomicBool::new(false)))?;
        let capped_short = delegate_qualify_deadline(&shorter)?;
        let reserved_short = shorter.at().saturating_duration_since(capped_short.at());
        assert!(
            reserved_short >= DELEGATE_REPLY_HEADROOM - Duration::from_millis(50),
            "expected at least {:?} reply headroom on shorter deadline, got {:?}",
            DELEGATE_REPLY_HEADROOM,
            reserved_short
        );
        Ok(())
    }
}
