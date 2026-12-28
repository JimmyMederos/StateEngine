//! Lifecycle observation, capture/mail maintenance, and bounded retry wakeups.
use super::supervisor::Job;
use super::*;
use crate::client::lease::Deadline;
use se_proc::StopObservation;
use std::{sync::atomic::Ordering, time::Duration};

/// What one monitor pass leaves for the loop, acted on after the agent's lock
/// is released.
enum Pass {
    Done,
    /// Retain the lifecycle and retry after the failure backoff. Never replay input.
    RetrySoon,
    Wait {
        observation_failed: bool,
        approval_retry_at: Option<tokio::time::Instant>,
        capability_retry_at: Option<tokio::time::Instant>,
        pace_at: Option<tokio::time::Instant>,
        nudge_at: Option<tokio::time::Instant>,
    },
}
/// Outcome of a monitor-initiated owned-scope stop check.
pub(super) enum StopOutcome {
    NotNeeded,
    Settled,
    RetrySoon,
}

/// A failed pass retries after one second, doubling while the same lifecycle
/// keeps failing, so a stuck agent never wakes its host every second.
const FAILURE_FIRST: Duration = Duration::from_secs(1);
const FAILURE_CEILING: Duration = Duration::from_secs(30);

/// Backoff for mail delivery that failed before any input was in flight.
struct MailRetry {
    at: Option<tokio::time::Instant>,
    backoff: se_types::Backoff,
}
fn observation_fault(job: &Job, error: Option<&se_types::SeError>) {
    if let Ok(mut fault) = job.fault.lock() {
        *fault = error.map(|error| format!(
            "Native scope observation failed: {error}. Supervision and custody remain retained; retrying after a delay that doubles to at most 30 seconds. No scope exit has been proved."
        ));
    }
}

impl LaunchCoordinator {
    pub(in crate::process) async fn monitor(self: &Arc<Self>, job: Arc<Job>) {
        let mut mail_retry = MailRetry {
            at: None,
            backoff: se_types::Backoff::new(Duration::from_millis(100), Duration::from_secs(2)),
        };
        let mut observation_failed = false;
        let mut failure = se_types::Backoff::new(FAILURE_FIRST, FAILURE_CEILING);
        let wake = job.wake.clone();
        loop {
            // Register and arm the notification before reading shared state so
            // any wake fired during this pass triggers immediately instead of
            // sleeping until the next backoff retry.
            let changed = wake.event.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            match self
                .monitor_pass(&job, &mut mail_retry, &mut observation_failed)
                .await
            {
                Pass::Done => return,
                Pass::RetrySoon => {
                    let at = tokio::time::Instant::now() + failure.failed();
                    monitor_wake_pinned(changed, Some(at)).await;
                }
                Pass::Wait {
                    observation_failed: pass_failed,
                    approval_retry_at,
                    capability_retry_at,
                    pace_at,
                    nudge_at,
                } => {
                    // Bump the failure backoff at most once per pass; a clean pass resets it.
                    let observation_retry_at = if pass_failed {
                        Some(tokio::time::Instant::now() + failure.failed())
                    } else {
                        failure.succeeded();
                        None
                    };
                    // An expired mail retry cannot progress while native observation
                    // fails. A courtesy notice failure still permits mail delivery.
                    let mail_at = mail_retry
                        .at
                        .filter(|at| !observation_failed || *at > tokio::time::Instant::now());
                    let paced = pace_at.filter(|_| job.mail_pending.load(Ordering::Acquire));
                    let next = [
                        observation_retry_at,
                        mail_at,
                        approval_retry_at,
                        capability_retry_at,
                        paced,
                        nudge_at,
                    ]
                    .into_iter()
                    .flatten()
                    .min();
                    monitor_wake_pinned(changed, next).await;
                }
            }
        }
    }
    /// One supervision pass: cleanup or recovery first, then capture, native
    /// exit observation, and mail, each under its own bounded window.
    async fn monitor_pass(
        self: &Arc<Self>,
        job: &Arc<Job>,
        mail_retry: &mut MailRetry,
        observation_failed: &mut bool,
    ) -> Pass {
        let mut locked = job.lock().await;
        let Some(state) = locked.active().filter(|w| !w.custody.released()) else {
            return Pass::Done;
        };
        let mut deadline = match Deadline::idle() {
            Ok(value) => value,
            Err(error) => {
                state.cleanup.failure = Some(error.body);
                return Pass::Done;
            }
        };
        if state.custody.reconciled()
            && let Err(error) = self.capture.wait_until_open(&deadline).await
        {
            state.cleanup.failure = Some(error.body);
            return Pass::Done;
        }
        if let Some(pass) = self.cleanup_unstarted(job, state, &deadline).await {
            return pass;
        }
        if matches!(state.launch, owned::Launch::RecoverProvider)
            && !self.recover_control(state, job, &deadline).await
        {
            return Pass::Done;
        }
        if matches!(state.launch, owned::Launch::RecoverProvider) {
            return Pass::RetrySoon;
        }
        let capability_retry_at = self.maintain_grapt_capability(state, &deadline).await;
        let (capture_failed, approval_retry_at) =
            self.maintain_capture(job, state, &mut deadline).await;
        // Capture and mail each have a bounded maintenance window.
        // Release between them so an already queued stop acquires the
        // agent before another window starts; accepted work is joined.
        drop(locked);
        let mut locked = job.lock().await;
        let Some(state) = locked.active().filter(|w| !w.custody.released()) else {
            return Pass::Done;
        };
        let result = self.exit_observation(state, &deadline).await;
        if result.is_ok() && std::mem::take(observation_failed) {
            observation_fault(job, None);
        }
        match result {
            Ok(StopObservation::Complete(witness)) => {
                if self.finish_observed(job, state, *witness, &deadline).await {
                    Pass::Done
                } else {
                    Pass::RetrySoon
                }
            }
            Ok(_) => {
                let notice_failed = match self.settle_initial_turn(state, job, &deadline).await {
                    Ok(StopOutcome::Settled) => return Pass::Done,
                    Ok(StopOutcome::RetrySoon) => return Pass::RetrySoon,
                    Ok(StopOutcome::NotNeeded) => false,
                    Err(error) => {
                        diagnostic!(
                            "Initial task notice deferred for {}: {}",
                            state.meta.session,
                            error.code().as_str()
                        );
                        true
                    }
                };
                #[cfg(unix)]
                match self
                    .maybe_stop_pty_disconnected(state, job, &deadline)
                    .await
                {
                    StopOutcome::Settled => return Pass::Done,
                    StopOutcome::RetrySoon => return Pass::RetrySoon,
                    StopOutcome::NotNeeded => {}
                }
                let pace_at = self.mail_pass(job, state, mail_retry, &deadline).await;
                let nudge_at = self.nudge(state, job, &deadline).await;
                Pass::Wait {
                    observation_failed: capture_failed || notice_failed,
                    approval_retry_at,
                    capability_retry_at,
                    pace_at,
                    nudge_at,
                }
            }
            Err(error) => {
                observation_fault(job, Some(&error));
                *observation_failed = true;
                state.cleanup.failure = Some(error.body);
                Pass::Wait {
                    observation_failed: true,
                    approval_retry_at,
                    capability_retry_at,
                    pace_at: None,
                    nudge_at: None,
                }
            }
        }
    }
    /// A failed start, or an Grapt launch that never activated, is cleaned
    /// up before any other maintenance; a failed cleanup retries.
    async fn cleanup_unstarted(
        &self,
        job: &Job,
        state: &mut owned::Work,
        deadline: &Deadline,
    ) -> Option<Pass> {
        let failed_start =
            !state.session.setup_expired() && matches!(&*job.ready.borrow(), Some(Err(_)));
        if !(failed_start
            || (state.meta.provider == se_store::Provider::Grapt && !state.session.activated()))
        {
            return None;
        }
        let result = match deadline.stage(Duration::from_secs(20)) {
            Ok(bound) => self.cleanup_failed(state, &bound).await,
            Err(error) => Err(error),
        };
        Some(match result {
            Ok(()) => {
                self.settle(job);
                Pass::Done
            }
            Err(error) => {
                state.cleanup.failure = Some(error.body);
                // Retain the original lifecycle and release its lock
                // between bounded cleanup attempts. Never replay input.
                Pass::RetrySoon
            }
        })
    }
    /// Folds the binding's latest observation into this pass, then runs one
    /// capture window when a hook retry or native completion is pending.
    async fn maintain_capture(
        &self,
        job: &Job,
        state: &mut owned::Work,
        deadline: &mut Deadline,
    ) -> (bool, Option<tokio::time::Instant>) {
        if let Err(error) = self.report_codex_capture_overflow(state).await {
            state.cleanup.failure = Some(error.body);
            return (true, None);
        }
        let mut capture_pending = job.capture_pending.swap(false, Ordering::AcqRel);
        if let Some(binding) = &state.binding {
            let observed = binding.observe(state.meta.capture);
            if let Some(at) = observed.observed_at {
                *deadline = deadline.clone().observed_since(at);
            }
            if observed.failure.is_some() {
                state.mail.turn = mail::TurnState::Failed;
            } else if let Some(idle) = observed.idle {
                state.mail.turn = if idle {
                    mail::TurnState::Idle
                } else {
                    mail::TurnState::Busy
                };
            }
            if observed.mail_pending {
                job.mail_pending.store(true, Ordering::Release);
            }
            capture_pending |= observed.capture_pending;
            if let Some(error) = observed.capture_failure {
                let reported = self.report_capture_failure(state, &error).await;
                state.cleanup.failure = Some(reported.err().unwrap_or(error).body);
            }
            if let Some(failure) = observed.failure {
                state.cleanup.failure = Some(failure);
            }
        }
        let approval_retry = match self.sync_approvals(state, deadline).await {
            Ok(()) => {
                state.cleanup.approval_sync_failures = 0;
                None
            }
            Err(error) => {
                state.cleanup.failure = Some(error.body);
                state.cleanup.approval_sync_failures =
                    state.cleanup.approval_sync_failures.saturating_add(1);
                if state.cleanup.approval_sync_failures <= 6 {
                    let shift = (state.cleanup.approval_sync_failures - 1).min(5);
                    Some(tokio::time::Instant::now() + Duration::from_secs(1u64 << shift))
                } else {
                    None
                }
            }
        };
        // Hook retries and native completions share one capture window.
        if capture_pending {
            let result = match deadline.stage(Duration::from_secs(10)) {
                Ok(bound) => self.capture_progress(state, &bound).await,
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                state.cleanup.failure = Some(error.body);
            }
        }
        (false, approval_retry)
    }
    /// Single shared owned-scope stop + finish teardown helper used by both
    /// one-shot completion and attended PTY viewer disconnect.
    pub(super) async fn stop_and_settle(
        &self,
        work: &mut owned::Work,
        job: &Job,
        deadline: &Deadline,
    ) -> StopOutcome {
        let Ok(bound) = deadline.stage(Duration::from_secs(30)) else {
            return StopOutcome::RetrySoon;
        };
        work.admission = work.cleanup_admission.clone();
        match self.stop_native(work, &bound).await {
            Ok(witness) => {
                work.custody.record_witness(witness.clone());
                match self.finish(work, witness, &bound).await {
                    Ok(()) => {
                        self.settle(job);
                        work.wake.event.notify_waiters();
                        work.wake.event.notify_one();
                        StopOutcome::Settled
                    }
                    Err(failure) => {
                        work.cleanup.failure = Some(failure.body);
                        StopOutcome::RetrySoon
                    }
                }
            }
            Err(failure) => {
                work.cleanup.failure = Some(failure.body);
                StopOutcome::RetrySoon
            }
        }
    }

    async fn finish_observed(
        &self,
        job: &Job,
        state: &mut owned::Work,
        witness: se_proc::StopWitness,
        deadline: &Deadline,
    ) -> bool {
        state.admission = state.cleanup_admission.clone();
        match self.finish(state, witness, deadline).await {
            Ok(()) => {
                self.settle(job);
                true
            }
            Err(error) => {
                if state.custody.reconciled()
                    && let Ok(mut fault) = job.fault.lock()
                {
                    *fault = Some(error.to_string());
                }
                state.cleanup.failure = Some(error.body);
                false
            }
        }
    }
    /// Delivers pending mail once its retry and pacing gaps allow, backing off
    /// only when the failure left no input in flight.
    /// Deliver due mail, then return when paced mail next needs this loop.
    /// The pass may drop a Chief of Staff re-offer and leave mail behind the
    /// pacing gap, so the wait follows the state it left, and that gap's end
    /// even if it has just passed.
    async fn mail_pass(
        &self,
        job: &Job,
        state: &mut owned::Work,
        retry: &mut MailRetry,
        deadline: &Deadline,
    ) -> Option<tokio::time::Instant> {
        let gate = self.mail_pace(state, job);
        let held = self
            .deliver_due_mail(job, state, retry, gate, deadline)
            .await;
        self.mail_pace(state, job).or(held)
    }
    /// Returns when the pacing gap ends that holds mail a dropped Chief of
    /// Staff re-offer left behind, with delivery re-armed for it.
    async fn deliver_due_mail(
        &self,
        job: &Job,
        state: &mut owned::Work,
        retry: &mut MailRetry,
        pace_at: Option<tokio::time::Instant>,
        deadline: &Deadline,
    ) -> Option<tokio::time::Instant> {
        if !(!state.session.setup_expired()
            && retry.at.is_none_or(|at| tokio::time::Instant::now() >= at)
            && pace_at.is_none()
            && job.mail_pending.swap(false, Ordering::AcqRel))
        {
            return None;
        }
        let mut held = None;
        let result = match deadline.stage(Duration::from_secs(10)) {
            Ok(bound) => {
                // Kept with the work so a failed pass retries it; mail.rs
                // re-checks it against the store when the offer is reserved.
                if let Ok(mut slot) = job.chief_reoffer.lock()
                    && let Some(chief) = slot.take()
                {
                    state.mail.directed = Some(chief);
                }
                let reoffer = if (state.mail.turn.is_idle() || state.grapt.is_some())
                    && state.mail.flight.is_none()
                {
                    job.mail_reoffer.swap(false, Ordering::AcqRel)
                } else {
                    false
                };
                let result = self.deliver_mail(state, reoffer, &bound).await;
                held = state.mail.held_until.take();
                if held.is_some() {
                    job.mail_pending.store(true, Ordering::Release);
                }
                if result.is_err() && reoffer {
                    job.mail_reoffer.store(true, Ordering::Release);
                }
                result
            }
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            if state.mail.flight.is_none() {
                job.mail_pending.store(true, Ordering::Release);
                retry.at = Some(tokio::time::Instant::now() + retry.backoff.failed());
            } else {
                retry.at = None;
            }
            if !self
                .capability_admission
                .confirm_home_loss(&self.store.pool, deadline)
                .await
            {
                mail::diagnostic::report(state, &error);
            }
        } else {
            retry.at = None;
            retry.backoff.succeeded();
        }
        job.progress.send_replace(());
        held
    }
}

/// The configured gap between wakes for mail: 0 (off, the default) through an
/// hour. Host start calls this so an out-of-range value refuses loudly.
pub fn mail_wake_interval(runtime: &se_config::config_policy::RuntimeConfig) -> Result<Duration> {
    match runtime.mail_wake_interval_seconds.unwrap_or(0) {
        seconds @ 0..=3_600 => Ok(Duration::from_secs(u64::from(seconds))),
        _ => Err(se_types::SeError::new(
            se_types::Detail::ConfigurationInvalid(se_types::details::ConfigurationInvalid {
                subject: "runtime.mail_wake_interval_seconds".into(),
                reason: "expected 0 (off) through 3600 seconds".into(),
                next_step: "Correct the selected user config.toml and retry.".into(),
            }),
        )),
    }
}
impl LaunchCoordinator {
    /// When pending mail may next wake this agent, if the configured gap since
    /// its last wake has not passed. A redelivery the runtime itself arms (an
    /// owner's explicit wake or recovery) is never held, and no sender's label
    /// is consulted.
    pub(super) fn mail_pace(&self, state: &owned::Work, job: &Job) -> Option<tokio::time::Instant> {
        if job.mail_reoffer.load(Ordering::Acquire)
            || state.mail.directed.is_some()
            || job.chief_reoffer.lock().is_ok_and(|slot| slot.is_some())
        {
            return None;
        }
        self.offer_gap(state)
    }
    /// When the configured gap since the last offer ends, if it has not.
    pub(super) fn offer_gap(&self, state: &owned::Work) -> Option<tokio::time::Instant> {
        let interval = mail_wake_interval(&self.live_configuration().runtime).ok()?;
        if interval.is_zero() {
            return None;
        }
        let at = state.mail.last_offer? + interval;
        (at > tokio::time::Instant::now()).then_some(at)
    }
}

async fn monitor_wake_pinned(
    mut changed: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
    retry_at: Option<tokio::time::Instant>,
) {
    let Some(at) = retry_at else {
        return changed.await;
    };
    use std::{future::Future, task::Poll};
    let delayed = tokio::time::sleep_until(at);
    tokio::pin!(delayed);
    std::future::poll_fn(|cx| {
        if changed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        delayed.as_mut().poll(cx)
    })
    .await;
}

#[cfg(test)]
async fn monitor_wake(wake: &tokio::sync::Notify, retry_at: Option<tokio::time::Instant>) {
    let changed = wake.notified();
    tokio::pin!(changed);
    changed.as_mut().enable();
    monitor_wake_pinned(changed, retry_at).await;
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    #[test]
    fn retry_timer_wakes_without_an_unrelated_event_and_keeps_native_events_prompt() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|error| {
                se_core::scope::unreadable("retry test executor", &error.to_string())
            })?;
        runtime.block_on(async {
            let wake = tokio::sync::Notify::new();
            let at = tokio::time::Instant::now() + Duration::from_millis(20);
            assert!(
                tokio::time::timeout(Duration::from_secs(1), monitor_wake(&wake, Some(at)))
                    .await
                    .is_ok()
            );
            wake.notify_one();
            let later = tokio::time::Instant::now() + Duration::from_secs(60);
            assert!(
                tokio::time::timeout(Duration::from_secs(1), monitor_wake(&wake, Some(later)))
                    .await
                    .is_ok()
            );
        });
        Ok(())
    }
}
