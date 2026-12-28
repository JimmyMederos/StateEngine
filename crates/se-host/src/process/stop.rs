//! Graceful stop, exact native scope stop, durable terminal publication, then
//! credential/file retirement and native release. An incomplete witness keeps
//! the supervisor and its obligations live.
mod completion;
pub(super) mod if_idle;
pub(super) mod outcome;
use super::*;
use super::{
    launch::Work,
    launch_util::{call, wait},
};
use crate::client::lease::Deadline;
use se_core::ops::{AgentCommand, process_commit};
use se_proc::{CheckpointKind, CheckpointSource, ProcessRuntime, StopObservation};
use se_store::{EventBody, ProcessState, Snapshot, StoredText};
use se_types::{AgentId, ProjectId, Result};
use std::time::Duration;

impl LaunchCoordinator {
    pub(super) fn stop_in_home(
        &self,
        agent: &AgentId,
        project: &ProjectId,
    ) -> Option<AgentCommand> {
        AgentCommand::stop_in_home(agent, &self.options.home, project)
    }
    pub(super) async fn cleanup_failed(&self, work: &mut Work, deadline: &Deadline) -> Result<()> {
        use owned::{Commit, Launch};
        if let Launch::Fresh(start) = &work.launch
            && let Commit::Uncertain(reservation) = &start.commit
        {
            self.verify_uncertain_reservation(work, deadline).await?;
            work.launch.startup()?.commit = Commit::Committed(reservation.clone());
        }
        work.admission = work.cleanup_admission.clone();
        if let Launch::Fresh(start) = &work.launch
            && matches!(start.commit, Commit::Pending)
        {
            return Ok(());
        }
        if work.custody.reconciled() {
            let witness = self.stop_native(work, deadline).await?;
            return self.finish(work, witness, deadline).await;
        }
        let actual = self.committed_body(work, deadline).await?;
        match actual.session_lifecycle() {
            Some(se_store::SessionLifecycle::Prepared) => {}
            Some(se_store::SessionLifecycle::Active) => {
                work.session = owned::SessionPhase::Active;
            }
            Some(se_store::SessionLifecycle::Ended | se_store::SessionLifecycle::Revoked) => {
                work.retirement.session_retired = true;
            }
            None => {
                return Err(error(
                    "failed launch cleanup",
                    "committed session head is not a session lifecycle event",
                ));
            }
        }
        // Failed preparation loses both capabilities immediately, even when
        // native termination or file cleanup subsequently remains unproved.
        if !work.session.active() && !work.retirement.session_retired {
            self.retire_failed_preparation(work, deadline).await?;
        }
        if let Some(witness) = self.recover_failed_preparation(work, deadline).await? {
            return self.finish(work, witness, deadline).await;
        }
        self.record_exec_observed(work, deadline).await?;
        let witness = self.stop_native(work, deadline).await?;
        self.finish(work, witness, deadline).await
    }
    pub(super) async fn exit_observation(
        &self,
        work: &Work,
        deadline: &Deadline,
    ) -> Result<StopObservation> {
        if let Some(witness) = work.custody.reconciled_witness() {
            return Ok(StopObservation::Complete(Box::new(witness.clone())));
        }
        let owner = work.process.clone().ok_or_else(|| {
            se_core::scope::unreadable("native exit observation", "owned reference is unavailable")
        })?;
        let native = self.native.clone();
        self.on_pool(deadline, move || {
            native
                .witness_exit(&owner)
                .map_err(|e| error("native scope exit witness", e))
        })
        .await
    }
    pub(super) async fn stop_native(
        &self,
        work: &mut Work,
        deadline: &Deadline,
    ) -> Result<se_proc::StopWitness> {
        self.stop_native_guarded(work, None, deadline)
            .await
            .map_err(outcome::StopOutcomeError::into_error)
    }
    pub(super) async fn stop_native_guarded(
        &self,
        work: &mut Work,
        if_idle_job: Option<&supervisor::Job>,
        deadline: &Deadline,
    ) -> std::result::Result<se_proc::StopWitness, outcome::StopOutcomeError> {
        // Recovery can prove exit without adopting a live native handle. Both
        // explicit stop and host shutdown must retain that fresh proof while
        // retrying later capture, session or file cleanup.
        if let Some(witness) = work.custody.reconciled_witness() {
            return Ok(witness.clone());
        }
        if let StopObservation::Complete(witness) = self.exit_observation(work, deadline).await? {
            return Ok(*witness);
        }
        let previous = self.head(work, deadline).await?;
        let (identity, from) = match &previous.current.body {
            EventBody::ProcessRegistered { identity, initial } => {
                (identity.as_ref().clone(), *initial)
            }
            EventBody::ProcessTransition { identity, to, .. } => (identity.as_ref().clone(), *to),
            _ => {
                return Err(outcome::StopOutcomeError::from(se_core::scope::unreadable(
                    "stop CAS",
                    "wrong process projection",
                )));
            }
        };
        // A remote stop starts effects only under the fenced admission this
        // attempt commits itself: the startup interrupt counts only while it is
        // still the exact head. Any other StopRequested, and every StopUnproved,
        // is only observed: an exit observed above still gets host cleanup;
        // otherwise the destination Owner recovers it.
        let fresh = from == ProcessState::StopRequested
            && work.custody.admitted_here.as_ref() == Some(&previous.current.header.event);
        if work.custody.fence.is_some()
            && !fresh
            && matches!(
                from,
                ProcessState::StopRequested | ProcessState::StopUnproved
            )
        {
            return Err(outcome::StopOutcomeError::from(se_types::SeError::new(se_types::Detail::StateConflict(
                se_types::details::StateConflict {
                    subject: "remote stop".into(),
                    reason: "this session's stop was already admitted and its exit is not yet observed".into(),
                    next_step: "Repeat this stop later to observe the exit, or ask the Owner of that machine to run se stop AGENT in a terminal there.".into(),
                    stop_conflict: None,
                },
            ))));
        }
        if let Some(job) = if_idle_job {
            self.recheck_work_live_idle_sync(job, work)
                .map_err(outcome::StopOutcomeError::Precondition)?;
        }
        if from != ProcessState::StopRequested {
            self.change(
                work,
                "stop-requested",
                identity,
                (from, ProcessState::StopRequested),
                deadline,
            )
            .await?;
        }
        // Standalone takeover uses stop followed by launch. Close the old
        // binding durably before any interruption, even with an empty inbox;
        // failed native closure must never reopen external admission.
        self.revoke_credentials(work, deadline).await?;
        if let Some(witness) = self.graceful_stop(work, deadline).await? {
            return Ok(witness);
        }
        self.forced_stop_native(work, deadline)
            .await
            .map_err(outcome::StopOutcomeError::from)
    }
    async fn forced_stop_native(
        &self,
        work: &mut Work,
        deadline: &Deadline,
    ) -> Result<se_proc::StopWitness> {
        // Queue admission and identity-checked dispatch use the caller's clock.
        // The force interval measures exit after dispatch, not time waiting for
        // a worker on a slow or busy machine.
        let owner = work.process.clone().ok_or_else(|| {
            se_core::scope::unreadable("forced stop", "owned native reference is absent")
        })?;
        let native = self.native.clone();
        let generation = self.options.epoch.generation;
        let at = deadline.at();
        let prepared = self
            .on_pool(deadline, move || {
                native
                    .prepare_stop(&owner, generation, at)
                    .map_err(|e| error("native stop preparation", e))
            })
            .await?;
        let native = self.native.clone();
        let attempt = self
            .on_pool(deadline, move || {
                native
                    .request_stop(prepared)
                    .map_err(|e| error("exact native stop", e))
            })
            .await?;
        // A dispatch failure does not prevent observing a concurrent natural
        // exit; preserve it if the final bounded witness is still incomplete.
        let dispatch = attempt.dispatch;
        if matches!(dispatch, Ok(se_proc::StopDispatch::NotNeeded)) {
            if work.custody.method.as_deref() != Some("graceful") {
                work.custody.method = Some("already-exited".into());
            }
        } else if dispatch.is_ok() {
            work.custody.method = Some("forced".into());
        }
        let force = deadline.stage(Duration::from_millis(500))?;
        let (ticket, result) = self.stop_observation(attempt.ticket, deadline).await?;
        self.finish_stop_wait(work, ticket, result, dispatch.map(|_| ()), force, deadline)
            .await
    }
    async fn verify_uncertain_reservation(&self, work: &Work, deadline: &Deadline) -> Result<()> {
        let actor = work.admission.actor.clone();
        let key = work.meta.request.clone();
        let session = work.meta.session.clone();
        self.store.read(work.cleanup_admission.clone(), deadline, move |cx| {
            let receipt = se_core::scope::require_present(cx.read.operation_receipt(actor,key).map_err(|e|se_core::store_error::store_error(&e))?, "uncertain launch reservation", "Retry the original launch key; no native effect can proceed until its FULL outcome is established.")?;
            let event = se_core::scope::require_present(cx.read.event(receipt.primary_event).map_err(|e|se_core::store_error::store_error(&e))?, "original launch event", "Keep the original request identity for reconciliation.")?;
            if !matches!(event.body, EventBody::SessionPrepared {session:found,..} if found==session) {
                return Err(se_core::scope::unreadable("uncertain launch reservation", "the retained receipt differs from this exact preparation"));
            }
            Ok(())
        }).await
    }
    async fn committed_body(
        &self,
        work: &Work,
        deadline: &Deadline,
    ) -> Result<EventBody<StoredText>> {
        let agent = work.meta.agent.id.clone();
        let session = work.meta.session.clone();
        self.store.read(work.cleanup_admission.clone(), deadline, move |cx| {
            let target=se_core::scope::require_present(cx.read.control_target(agent).map_err(|e|se_core::store_error::store_error(&e))?, "failed launch session", "Keep its exact lifecycle for reconciliation.")?;
            let head = target.sessions.into_iter().chain(match target.latest_session {se_types::Read::Present {value}=>Some(value),_=>None}).find(|s|matches!(&s.current.body, EventBody::SessionPrepared {session:found,..}|EventBody::SessionActivated {session:found,..}|EventBody::SessionEnded {session:found,..}|EventBody::SessionRevoked {session:found,..} if found==&session));
            head.map(|head|head.current.body).ok_or_else(||se_core::scope::unreadable("failed launch session", "the exact committed preparation is absent"))
        }).await
    }
    async fn retire_failed_preparation(&self, work: &mut Work, deadline: &Deadline) -> Result<()> {
        let reconnecting = if let owned::Launch::Fresh(start) = &work.launch {
            let plan = &start.request.plan;
            !plan.input.fresh()
                && !plan.input.detach
                && matches!(&plan.control.latest_session, se_types::Read::Present { value }
                    if se_core::ops::agent_launch::retryable_attended_setup(value))
        } else {
            false
        };
        let reason = if reconnecting {
            se_core::ops::agent_launch::ATTENDED_RECONNECT_FAILED
        } else {
            "launch preparation failed"
        };
        work.one_shot_exit = owned::OneShotExit::FailedPreparation;
        self.retire_session(work, reason, deadline).await
    }
    async fn recover_failed_preparation(
        &self,
        work: &mut Work,
        deadline: &Deadline,
    ) -> Result<Option<se_proc::StopWitness>> {
        if work.process.is_some() {
            return Ok(None);
        }
        let reservation = match &work.launch {
            owned::Launch::Fresh(start) => match &start.commit {
                owned::Commit::Committed(r) => Some(r.clone()),
                owned::Commit::Pending | owned::Commit::Uncertain(_) => None,
            },
            owned::Launch::Recovered | owned::Launch::RecoverProvider => None,
        }
        .ok_or_else(|| {
            se_core::scope::unreadable("launch cleanup", "the durable reservation is unavailable")
        })?;
        let native = self.native.clone();
        let generation = self.options.epoch.generation;
        let result = self
            .on_pool(deadline, move || {
                let plan = native
                    .plan_recovery(se_proc::RecoverySource::Reservation(Box::new(reservation)))
                    .map_err(|e| error("failed preparation recovery", e))?;
                native
                    .recover(plan, generation)
                    .map_err(|e| error("failed preparation recovery", e))
            })
            .await?;
        match result {
            se_proc::RecoveryOutcome::Recovered { process, .. }
            | se_proc::RecoveryOutcome::PendingScope { process, .. } => {
                work.process = Some(Arc::new(process))
            }
            se_proc::RecoveryOutcome::Exited(witness) => {
                work.custody.mark_reconciled((*witness).clone());
                return Ok(Some(*witness));
            }
            _ => {
                return Err(se_core::scope::unreadable(
                    "failed preparation custody",
                    "native recovery did not return an owned reference; reservation remains retained",
                ));
            }
        }
        Ok(None)
    }
    async fn record_exec_observed(&self, work: &mut Work, deadline: &Deadline) -> Result<()> {
        // If exec was genuinely witnessed before provider readiness failed,
        // record that historical native fact without activating the session.
        if let owned::Execution::Observed(record) = &work.execution {
            let head = self.head(work, deadline).await?;
            if matches!(
                head.current.body,
                EventBody::ProcessTransition {
                    to: ProcessState::Starting,
                    ..
                }
            ) {
                let identity = native_record::identity_meta(
                    &work.meta,
                    CheckpointKind::Process(record.clone()),
                    Some((&record.root, record.argv_sha256)),
                    Some(record.guarantee),
                    &self.options.epoch.owner.fields().boot,
                )?;
                self.change(
                    work,
                    "exec-observed-before-readiness-failure",
                    identity,
                    (ProcessState::Starting, ProcessState::Running),
                    deadline,
                )
                .await?;
            }
        }
        Ok(())
    }
    /// The FULL transition rechecks the current control grant before even
    /// closing provider stdin. Graceful closure is already a stop effect.
    async fn graceful_stop(
        &self,
        work: &mut Work,
        deadline: &Deadline,
    ) -> Result<Option<se_proc::StopWitness>> {
        let Some(binding) = &work.binding else {
            return Ok(None);
        };
        let policy = binding.stop_policy();
        let window = grace_window(&self.options, deadline)?;
        let graceful = deadline.stage(window)?;
        match self
            .harness_for(work.meta.provider)?
            .graceful_stop(binding, call(self.store.generation, &graceful)?)
            .await
        {
            Ok(interrupt) if interrupt.requested => {
                work.custody.unconfirmed_cleanup = interrupt.unconfirmed_cleanup;
                if let Some(signal) = policy.signal {
                    let owner = work.process.clone().ok_or_else(|| {
                        error("graceful stop", "owned native reference is absent")
                    })?;
                    let native = self.native.clone();
                    let generation = self.options.epoch.generation;
                    let at = graceful.at();
                    let attempt = self
                        .on_pool(&graceful, move || {
                            let prepared = native
                                .prepare_stop(&owner, generation, at)
                                .map_err(|e| error("graceful stop preparation", e))?;
                            let dispatched = match signal {
                                crate::harness::binding::Signal::Interrupt => {
                                    native.request_interrupt(prepared)
                                }
                                #[cfg(target_os = "linux")]
                                crate::harness::binding::Signal::Terminate => {
                                    native.request_termination(prepared)
                                }
                            };
                            dispatched
                                .map_err(|e| error("graceful native signal", e))?
                                .dispatch
                                .map_err(|e| error("graceful native signal dispatch", e))
                        })
                        .await;
                    if let Err(error) = attempt {
                        work.custody.failure = Some(error.body);
                    }
                }
                work.custody.method = Some("graceful".into());
                loop {
                    // Register before observing: a monitor can otherwise
                    // consume the single retained nudge between read/wait.
                    let changed = work.wake.event.notified();
                    tokio::pin!(changed);
                    changed.as_mut().enable();
                    if let StopObservation::Complete(witness) =
                        self.exit_observation(work, deadline).await?
                    {
                        return Ok(Some(*witness));
                    }
                    // This read also runs once at the graceful deadline,
                    // before preparing any force against the provider.
                    if graceful.remaining().is_err() {
                        break;
                    }
                    let _ = tokio::time::timeout_at(
                        tokio::time::Instant::from_std(graceful.at()),
                        changed,
                    )
                    .await;
                }
                Ok(None)
            }
            Ok(_) => {
                if policy.native_window {
                    work.custody.method = Some("native-window-scope".into());
                } else {
                    work.custody.failure = Some(
                        se_core::scope::unreadable(
                            "graceful stop",
                            "provider did not accept stdin closure",
                        )
                        .body,
                    )
                }
                Ok(None)
            }
            Err(failure) => {
                work.custody.failure = Some(failure.body);
                Ok(None)
            }
        }
    }
    async fn stop_observation(
        &self,
        ticket: se_proc::StopTicket,
        deadline: &Deadline,
    ) -> Result<(se_proc::StopTicket, StopObservation)> {
        let native = self.native.clone();
        self.on_pool(deadline, move || {
            let observed = native
                .witness_stop(&ticket)
                .map_err(|e| error("native stop witness", e))?;
            Ok((ticket, observed))
        })
        .await
    }

    async fn finish_stop_wait(
        &self,
        work: &mut Work,
        mut ticket: se_proc::StopTicket,
        mut observed: StopObservation,
        dispatch: se_proc::ProcResult<()>,
        force: Deadline,
        deadline: &Deadline,
    ) -> Result<se_proc::StopWitness> {
        loop {
            if let StopObservation::Complete(witness) = observed {
                return Ok(*witness);
            }
            if wait(&work.wake, &force).await.is_err() {
                // One final native read at the original force deadline.
                let (_, observed) = self.stop_observation(ticket, deadline).await?;
                if let StopObservation::Complete(witness) = observed {
                    return Ok(*witness);
                }
                let head = self.head(work, deadline).await?;
                let identity = match head.current.body {
                    EventBody::ProcessTransition { identity, .. } => *identity,
                    _ => {
                        return Err(se_core::scope::unreadable(
                            "stop outcome",
                            "missing StopRequested projection",
                        ));
                    }
                };
                self.change(
                    work,
                    "stop-unproved",
                    identity,
                    (ProcessState::StopRequested, ProcessState::StopUnproved),
                    deadline,
                )
                .await?;
                let mut failure = se_core::scope::unreadable(
                    "exact scope stop",
                    &format!(
                        "closure remains unproved at the achieved native bound; dispatch={dispatch:?}; observation={observed:?}"
                    ),
                );
                if matches!(&observed, StopObservation::Bounded(witness)
                    if matches!(witness.guarantee, se_proc::ContainmentGuarantee::Uncontained { .. }))
                {
                    let release = self
                        .stop_in_home(&work.meta.agent.id, &work.meta.project.id)
                        .map(|command| format!("{} --release", command.command));
                    let cause = match UnprovedCause::of(&work.execution) {
                        UnprovedCause::LegacyRecord => {
                            "The root exited, but this agent's saved custody record predates process-group history tracking, so its descendants cannot be proved from it. Retrying this stop cannot change that."
                        }
                        UnprovedCause::Observed => {
                            "The root exited, but the uncontained scope retains unproved descendants. Inspect them before retrying this stop."
                        }
                    };
                    failure.body = failure.body.with_remedy(se_types::Remedy {
                        text: format!(
                            "{cause} Only an owner who accepts that scope closure remains unproved may explicitly release custody{}; release does not stop unobserved descendants or prove their exit.",
                            release.as_ref().map_or_else(
                                || "; use the same home and project with stop AGENT --release".into(),
                                |command| format!(" with {command}"),
                            )
                        ),
                        command: None,
                    });
                }
                return Err(failure);
            }
            (ticket, observed) = self.stop_observation(ticket, deadline).await?;
        }
    }
    async fn revoke_credentials(&self, work: &mut Work, deadline: &Deadline) -> Result<()> {
        if !work.retirement.credentials_revoked {
            let (session, active) = (work.meta.session.clone(), work.session.active());
            self.store
                .commit_if_needed(
                    work.cleanup_admission.clone(),
                    deadline,
                    move |kernel, cx| process_commit::revoke_binding(kernel, session, active, cx),
                )
                .await?;
            work.retirement.credentials_revoked = true;
        }
        Ok(())
    }
    pub(super) async fn retire_session(
        &self,
        work: &mut Work,
        reason: &'static str,
        deadline: &Deadline,
    ) -> Result<()> {
        self.revoke_credentials(work, deadline).await?;
        if let Err(error) = self.flush_capture(work, deadline).await {
            // A durable capture failure cannot keep a proved-empty native scope,
            // or one its owner relinquishes, and its revoked agent session
            // active forever. Publication of that failure must have succeeded
            // before this retirement is legal.
            let exited = work.retirement.process_retired && work.custody.witness().is_some();
            if !(exited || work.custody.releasing()) || work.capture.failure().is_none() {
                return Err(error);
            }
        }
        // A stopped resident client cannot emit another wake. Settle only
        // notices proved by the final canonical capture before ending its
        // recipient session; uncertain admissions remain retained and unread.
        self.reconcile_stopped_grapt_mail(work, deadline).await?;
        let reason = match work.capture.failure() {
            Some(_) if work.capture.service_lost => format!(
                "{reason}; original Grapt service lost; final capture and uncertain input remain unproved; preserve the original history and start a fresh conversation by omitting --resume"
            ),
            Some(error) if work.meta.provider == se_store::Provider::Grapt => format!(
                "{reason}; capture incomplete ({}); restore the original authenticated service and retry stop to reconcile its retained cursor",
                error.code().as_str()
            ),
            Some(error) if work.meta.provider == se_store::Provider::Acp => format!(
                "{reason}; protocol capture incomplete ({}); preserve the partial history and use se launch <agent> to start a separate conversation without replaying interrupted input",
                error.code().as_str()
            ),
            Some(error) => format!(
                "{reason}; capture incomplete ({}); restore the original transcript and retry stop to reconcile its retained cursor before resuming",
                error.code().as_str()
            ),
            None => reason.to_owned(),
        };
        let reason = match work.one_shot_exit {
            owned::OneShotExit::ParentEnded => format!("parent session ended; {reason}"),
            owned::OneShotExit::Cancelled => format!("delegation cancelled; {reason}"),
            owned::OneShotExit::Expired => format!("ephemeral TTL expired; {reason}"),
            owned::OneShotExit::Natural | owned::OneShotExit::FailedPreparation => reason,
        };
        let session = work.meta.session.clone();
        let active = work.session.active();
        let outcome = one_shot_outcome_detail(work, &reason);
        self.store
            .commit(
                work.cleanup_admission.clone(),
                deadline,
                None,
                move |kernel, cx| process_commit::end_binding(kernel, session, active, reason, cx),
            )
            .await?;
        work.retirement.session_retired = true;
        self.proofs.remove(&work.meta.session)?;
        // Helpers stop first, so their notices reach this agent before it retires.
        work.retirement.helpers_left = Box::pin(self.cascade_parent_ended(
            &work.meta.project.id,
            &work.meta.agent.id,
            &work.meta.lifecycle,
            deadline,
        ))
        .await;
        if work.meta.ephemeral_one_shot {
            let live_reason = match work.one_shot_exit {
                owned::OneShotExit::Natural => Some(se_store::RetirementReason::Completed),
                owned::OneShotExit::ParentEnded => Some(se_store::RetirementReason::ParentEnded),
                owned::OneShotExit::Cancelled
                | owned::OneShotExit::Expired
                | owned::OneShotExit::FailedPreparation => None,
            };
            if let Some(retirement_reason) = live_reason
                && !self.stopping.load(std::sync::atomic::Ordering::Acquire)
            {
                let capture = work.notice_capture();
                self.finalize_one_shot_completion(
                    work,
                    outcome,
                    capture,
                    retirement_reason,
                    deadline,
                )
                .await;
            }
        }
        Ok(())
    }
}
/// Why an uncontained scope stayed unproved after its root exited.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UnprovedCause {
    /// A Linux tracked-group record saved before process-group history
    /// tracking: it holds no member history, so nothing can prove closure.
    LegacyRecord,
    /// The native observation itself left descendants unproved.
    Observed,
}

impl UnprovedCause {
    fn of(execution: &owned::Execution) -> Self {
        use se_proc::ScopeIdentity as S;
        let (owned::Execution::Observed(record) | owned::Execution::Recorded(record)) = execution
        else {
            return Self::Observed;
        };
        match (&record.scope, &record.tracked_obligations) {
            (S::LinuxTracked { .. }, None) => Self::LegacyRecord,
            (S::LinuxTracked { .. }, Some(_))
            | (
                S::WindowsJob { .. }
                | S::LinuxCgroup { .. }
                | S::LinuxPrepared { .. }
                | S::MacOsTracked { .. }
                | S::MacOsPrepared { .. },
                _,
            ) => Self::Observed,
        }
    }
}

fn grace_window(options: &ProcessConfiguration, deadline: &Deadline) -> Result<Duration> {
    match options.stop_grace_ms {
        Some(explicit) => {
            let half = (deadline.remaining()?.as_millis() / 2) as u64;
            Ok(Duration::from_millis(u64::from(explicit)).min(Duration::from_millis(half)))
        }
        None => Ok(Duration::from_millis(u64::from(
            ProcessOptions::DEFAULT_STOP_GRACE_MS,
        ))),
    }
}

/// Fold any observed ACP protocol failure, permission refusal, binding failure,
/// or cleanup/custody failure into the one-shot completion notice outcome so
/// failed delegated workers never retire silently.
fn one_shot_outcome_detail(work: &Work, base: &str) -> String {
    const MAX_DETAIL_BYTES: usize = 768;
    let mut details: Vec<String> = Vec::new();
    let mut push_unique = |label: &str, raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() || base.contains(trimmed) {
            return;
        }
        let item = format!("{label}: {trimmed}");
        if !details
            .iter()
            .any(|existing| existing == &item || existing.contains(trimmed))
        {
            details.push(item);
        }
    };
    if let Some(binding) = work
        .binding
        .as_ref()
        .and_then(|binding| binding.get::<crate::harness::acp::Binding>())
        && let Ok(observed) = binding.session.observe()
    {
        if let Some(failure) = &observed.failure {
            push_unique("protocol failure", &failure.message());
        }
        if let Some(refusal) = observed.permission_refusal {
            push_unique("permission refused", &refusal.reason);
        }
    }
    if let Some(binding) = &work.binding
        && let Some(failure) = binding.observe(work.meta.capture).failure
    {
        push_unique("binding failure", &failure.message());
    }
    if let Some(failure) = &work.cleanup.failure {
        push_unique("failure", &failure.message());
    }
    if let Some(failure) = &work.custody.failure {
        push_unique("custody failure", &failure.message());
    }
    if details.is_empty() {
        return base.to_owned();
    }
    let joined = format!("{base}; {}", details.join("; "));
    if joined.len() <= MAX_DETAIL_BYTES {
        return joined;
    }
    let mut end = MAX_DETAIL_BYTES.saturating_sub(3);
    while end > 0 && !joined.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &joined[..end])
}

#[cfg(test)]
mod tests {
    use super::{UnprovedCause, owned::Execution};
    use se_proc::*;

    fn record(
        scope_tracked: bool,
        history: bool,
    ) -> Result<ProcessRecord, Box<dyn std::error::Error>> {
        let machine = MachineId::new("unproved-cause-test")?;
        let me = current_process_identity(machine).map_err(|e| format!("{e:?}"))?;
        let scope = if scope_tracked {
            ScopeIdentity::LinuxTracked {
                process_group: me.pid,
                root: me.clone(),
            }
        } else {
            ScopeIdentity::LinuxPrepared { nonce: [7; 16] }
        };
        Ok(ProcessRecord {
            format_version: 1,
            lifecycle: LifecycleId::from_parts(1_700_000_000_000, [3; 10])?,
            host: HostInstanceId([5; 16]),
            owner: me.clone(),
            generation: GenerationId::new(1)?,
            root: me.clone(),
            macos_boot_session: None,
            scope,
            tracked_obligations: history.then(|| TrackedObligations {
                members: vec![me.clone()],
                escaped: false,
            }),
            guarantee: ContainmentGuarantee::Uncontained {
                reason: UncontainedReason::NoDelegation,
            },
            entry: EntryMethod::LinuxProcessGroup,
            state: LifecycleState::StopUnproved,
            ownership_release: None,
            exit_status: None,
            observed_at_unix_ns: 1,
            argv_sha256: [0; 32],
        })
    }

    /// Only a Linux tracked record without retained history is blamed on its
    /// age; a record with history, or no record, reports the observation.
    #[test]
    fn only_a_history_less_linux_tracked_record_is_a_legacy_cause()
    -> Result<(), Box<dyn std::error::Error>> {
        let legacy = record(true, false)?;
        assert_eq!(
            UnprovedCause::of(&Execution::Observed(legacy)),
            UnprovedCause::LegacyRecord
        );
        assert_eq!(
            UnprovedCause::of(&Execution::Observed(record(true, true)?)),
            UnprovedCause::Observed
        );
        assert_eq!(
            UnprovedCause::of(&Execution::Recorded(record(false, false)?)),
            UnprovedCause::Observed
        );
        assert_eq!(
            UnprovedCause::of(&Execution::Unrecorded),
            UnprovedCause::Observed
        );
        Ok(())
    }
}
