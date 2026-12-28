//! A bounded retained request/result registry for stop and removal. A client
//! disconnect never detaches a native effect or accepted transaction.
use super::*;
use crate::client::lease::Deadline;
use crate::runtime::store::StopFence;
use se_core::ops::AnyOutput;
use se_types::{ErrorBody, ErrorCommitted, Result, SeError};
use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::watch;

const MAX_CONTROLS_PER_CLASS: usize = 128;

/// Explicit algebraic retention class for a finished supervised control request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ControlOutcome {
    /// Finished and committed (non-retryable receipt). Pruned FIFO only when
    /// committed receipts exceed `MAX_CONTROLS_PER_CLASS`; never displaced by polls.
    Committed,
    /// Finished with a real partial/unproved mutation, unknown commit status, or
    /// pending successor launch. Retryable and never evicted until settled.
    PartialRetryable,
    /// Finished with zero durable mutation (`ErrorCommitted::No` refusal or a
    /// read-only unwitnessed external-seat stop). Retryable and pruned FIFO in
    /// its own bounded uncommitted class without displacing committed receipts.
    UncommittedPoll,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ControlPhase {
    InFlight,
    Finished(ControlOutcome),
}

struct ControlMeta {
    phase: ControlPhase,
    seq: u64,
    ever_partial: bool,
}

#[derive(Default)]
struct ControlsInner {
    entries: Mutex<BTreeMap<String, Arc<Control>>>,
    next_seq: AtomicU64,
}

#[derive(Clone, Default)]
pub(super) struct Controls(Arc<ControlsInner>);
impl Controls {
    /// Run `with` on the number of unfinished requests while none is admitted.
    pub(super) fn while_held(&self, with: impl FnOnce(usize)) -> Result<()> {
        let controls = self
            .0
            .entries
            .lock()
            .map_err(|_| error("process request registry", "poisoned registry"))?;
        with(
            controls
                .values()
                .filter(|control| control.ready.borrow().is_none())
                .count(),
        );
        Ok(())
    }

    fn next_seq(&self) -> u64 {
        self.0.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    fn prune_finished(&self) {
        let Ok(mut controls) = self.0.entries.lock() else {
            return;
        };
        prune_class(&mut controls, ControlOutcome::UncommittedPoll);
        prune_class(&mut controls, ControlOutcome::Committed);
    }
}

/// Bound finished entries in each class separately by transition sequence so
/// uncommitted polls can never displace committed stop receipts or exhaust
/// admission capacity, and a retried key that commits refreshes its FIFO position.
fn count_active_or_partial(
    controls: &BTreeMap<String, Arc<Control>>,
    skip: Option<&Arc<Control>>,
) -> usize {
    controls
        .values()
        .filter(|c| {
            skip.is_none_or(|ignored| !Arc::ptr_eq(c, ignored))
                && c.meta.lock().map_or(true, |m| {
                    matches!(
                        m.phase,
                        ControlPhase::InFlight
                            | ControlPhase::Finished(ControlOutcome::PartialRetryable)
                    )
                })
        })
        .count()
}

fn prune_class(controls: &mut BTreeMap<String, Arc<Control>>, target: ControlOutcome) {
    loop {
        let mut count = 0usize;
        let mut oldest: Option<(u64, String)> = None;
        for (key, control) in controls.iter() {
            let Ok(meta) = control.meta.lock() else {
                continue;
            };
            if meta.phase == ControlPhase::Finished(target) {
                count += 1;
                if oldest.as_ref().is_none_or(|(seq, _)| meta.seq < *seq) {
                    oldest = Some((meta.seq, key.clone()));
                }
            }
        }
        if count <= MAX_CONTROLS_PER_CLASS {
            break;
        }
        let Some((_, key)) = oldest else {
            break;
        };
        controls.remove(&key);
    }
}

/// Each attempt receives the boundary permit of the request that starts it, so
/// a retry needing a new admission never reuses an earlier, revoked permit.
type Retry = dyn Fn(
        Deadline,
        StopFence,
    ) -> Pin<Box<dyn Future<Output = Result<(AnyOutput, ControlOutcome)>> + Send>>
    + Send
    + Sync;
struct Control {
    intent: [u8; 32],
    execute: Arc<Retry>,
    meta: Mutex<ControlMeta>,
    ready: watch::Sender<Option<std::result::Result<AnyOutput, ErrorBody>>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}
impl LaunchCoordinator {
    pub(super) async fn join_controls(
        &self,
        deadline: &Deadline,
        pending: &mut Vec<String>,
    ) -> Result<()> {
        let controls = self
            .controls
            .0
            .entries
            .lock()
            .map_err(|_| error("process request shutdown", "poisoned registry"))?
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<Vec<_>>();
        for (key, control) in controls {
            let task = control
                .task
                .lock()
                .map_err(|_| error("process request shutdown", "poisoned task slot"))?
                .take();
            if let Some(mut task) = task {
                match tokio::time::timeout_at(
                    tokio::time::Instant::from_std(deadline.at()),
                    &mut task,
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => pending.push(format!("{key}: request join failed: {error}")),
                    Err(_) => {
                        *control.task.lock().map_err(|_| {
                            error("process request shutdown", "poisoned task slot")
                        })? = Some(task);
                        pending.push(format!("{key}: request join remains retained"));
                    }
                }
            }
        }
        Ok(())
    }
    /// Join the retained request for `key`, restart its retryable attempt, or
    /// register a new one within the bounded registry.
    fn admit_control(
        &self,
        key: String,
        intent: [u8; 32],
        execute: Arc<Retry>,
    ) -> Result<(Arc<Control>, bool)> {
        let mut controls =
            self.controls.0.entries.lock().map_err(|_| {
                SeError::invalid("process request registry", "an unpoisoned registry")
            })?;
        if self.stopping.load(Ordering::Acquire) {
            return Err(error(
                "process request admission",
                "shutdown is joining retained cleanup; reconnect after it completes",
            ));
        }
        if let Some(control) = controls.get(&key) {
            if control.intent != intent {
                return Err(SeError::invalid(
                    "process request key",
                    "the original operation, target and options",
                ));
            }
            let mut meta = control.meta.lock().map_err(|_| {
                SeError::invalid("process request metadata", "an unpoisoned control slot")
            })?;
            let retry = match meta.phase {
                ControlPhase::Finished(ControlOutcome::PartialRetryable) => true,
                ControlPhase::Finished(ControlOutcome::UncommittedPoll) => {
                    if count_active_or_partial(&controls, Some(control)) >= MAX_CONTROLS_PER_CLASS {
                        return Err(SeError::invalid(
                            "process request capacity",
                            "finish retained requests before submitting more",
                        ));
                    }
                    true
                }
                ControlPhase::InFlight | ControlPhase::Finished(ControlOutcome::Committed) => false,
            };
            if retry {
                // Clear under the registry lock: another caller joins this
                // attempt instead of starting a second cleanup concurrently.
                control.ready.send_replace(None);
                meta.phase = ControlPhase::InFlight;
                meta.seq = self.controls.next_seq();
            }
            drop(meta);
            Ok((control.clone(), retry))
        } else {
            // Only in-flight requests and post-mutation retryable cleanups count
            // toward live admission capacity; finished committed receipts are
            // never evicted to admit new polls.
            if count_active_or_partial(&controls, None) >= MAX_CONTROLS_PER_CLASS {
                return Err(SeError::invalid(
                    "process request capacity",
                    "finish retained requests before submitting more",
                ));
            }
            let seq = self.controls.next_seq();
            let control = Arc::new(Control {
                intent,
                execute,
                meta: Mutex::new(ControlMeta {
                    phase: ControlPhase::InFlight,
                    seq,
                    ever_partial: false,
                }),
                ready: watch::channel(None).0,
                task: Mutex::new(None),
            });
            controls.insert(key, control.clone());
            Ok((control, true))
        }
    }
    pub(super) async fn supervise_control<
        F: Future<Output = Result<AnyOutput>> + Send + 'static,
    >(
        &self,
        key: String,
        intent: [u8; 32],
        deadline: &Deadline,
        execute: impl Fn(Deadline) -> F + Send + Sync + 'static,
    ) -> Result<AnyOutput> {
        let execute = Arc::new(execute);
        self.supervise_fenced_classified(key, intent, None, deadline, move |deadline, _| {
            let execute = Arc::clone(&execute);
            async move {
                let output = execute(deadline).await?;
                let outcome = default_output_outcome(&output);
                Ok((output, outcome))
            }
        })
        .await
    }
    pub(super) async fn supervise_fenced_classified<
        F: Future<Output = Result<(AnyOutput, ControlOutcome)>> + Send + 'static,
    >(
        &self,
        key: String,
        intent: [u8; 32],
        fence: StopFence,
        deadline: &Deadline,
        execute: impl Fn(Deadline, StopFence) -> F + Send + Sync + 'static,
    ) -> Result<AnyOutput> {
        let execute: Arc<Retry> =
            Arc::new(move |deadline, fence| Box::pin(execute(deadline, fence)));
        let (control, new) = self.admit_control(key, intent, execute)?;
        if new {
            let owned = control.clone();
            let previous = control
                .task
                .lock()
                .map_err(|_| error("process request retry", "poisoned task slot"))?
                .take();
            // The job runs on its own task: carry the launching terminal's sign-in.
            let sign_in = crate::launch_sign_in::current();
            let job = crate::launch_sign_in::scope(
                sign_in,
                (control.execute)(deadline.retained(), fence),
            );
            // Built before spawning: an abort before the first poll still drops it.
            let controls = self.controls.clone();
            let attempt = Attempt(Some((owned, controls)));
            let task = self.store.pool.handle().spawn(async move {
                if let Some(previous) = previous
                    && let Err(failure) = previous.await
                {
                    attempt.finish(
                        Err(error("retained request join", failure).body),
                        ControlOutcome::PartialRetryable,
                    );
                    return;
                }
                match job.await {
                    Ok((output, outcome)) => attempt.finish(Ok(output), outcome),
                    Err(err) => {
                        let outcome = if err.committed() == ErrorCommitted::No {
                            ControlOutcome::UncommittedPoll
                        } else {
                            ControlOutcome::PartialRetryable
                        };
                        attempt.finish(Err(err.body), outcome);
                    }
                }
            });
            *control
                .task
                .lock()
                .map_err(|_| SeError::invalid("process request task", "a retained task slot"))? =
                Some(task);
        }
        self.wait_retained(&control.ready, deadline).await?.ok_or_else(|| {
            super::settling(
                "process request wait",
                "the request is still running under its original deadline",
                "Wait a few seconds, then retry the same command with its original request key to read its result.",
            )
        })
    }

    /// The connection owns only the reply wait. Shutdown joins the retained
    /// job or control separately, under the drain deadline. Prefer a published
    /// result even when publication races shutdown or the caller's timeout.
    pub(super) async fn wait_retained<T: Clone>(
        &self,
        sender: &watch::Sender<Option<std::result::Result<T, ErrorBody>>>,
        deadline: &Deadline,
    ) -> Result<Option<T>> {
        let mut ready = sender.subscribe();
        let wait = self.preflight.readiness(async {
            ready
                .wait_for(Option::is_some)
                .await
                .map(|result| result.clone())
                .map_err(|e| error("retained request result", e))
        });
        let reply = match tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline.at()),
            wait,
        )
        .await
        {
            Ok(Ok(reply)) => reply,
            Err(_) => sender.borrow().clone(),
            Ok(Err(failure)) => {
                match sender.borrow().clone() {
                    Some(reply) => Some(reply),
                    None => return Err(super::settling(
                        "retained request",
                        "the host stopped waiting before the request reported its outcome",
                        "Check status after shutdown and retry only with the original request key.",
                    )
                    .with_committed(ErrorCommitted::Unknown)
                    .with_cause(failure)),
                }
            }
        };
        reply.transpose().map_err(SeError::from)
    }
}

pub(super) fn classify_stop_outcome(
    complete: bool,
    any_mutated: bool,
    all: bool,
) -> ControlOutcome {
    if complete {
        ControlOutcome::Committed
    } else if !any_mutated && !all {
        ControlOutcome::UncommittedPoll
    } else {
        ControlOutcome::PartialRetryable
    }
}

fn default_output_outcome(output: &AnyOutput) -> ControlOutcome {
    match output {
        AnyOutput::AgentStop(stop) if !stop.value.complete => ControlOutcome::PartialRetryable,
        // Rejoin the original successor job, retaining any achieved stop report.
        AnyOutput::AgentLaunch(launch)
            if matches!(&launch.value, se_core::ops::LaunchReply::Pending(_)) =>
        {
            ControlOutcome::PartialRetryable
        }
        _ => ControlOutcome::Committed,
    }
}

/// One attempt's right to publish its result. An attempt that ends without
/// finishing, by panic or abort, publishes a failed join on drop, so the same
/// key can retry instead of waiting as if it were still running. A finished
/// attempt has already given up this right, so it never writes into a later
/// attempt for the same key.
struct Attempt(Option<(Arc<Control>, Controls)>);
impl Attempt {
    fn finish(
        mut self,
        result: std::result::Result<AnyOutput, ErrorBody>,
        outcome: ControlOutcome,
    ) {
        if let Some((control, controls)) = self.0.take() {
            if let Ok(mut meta) = control.meta.lock() {
                // Publish result BEFORE transitioning phase to Finished so no concurrent
                // retry can enter InFlight and have its cleared slot overwritten.
                control.ready.send_replace(Some(result));
                let effective = match outcome {
                    ControlOutcome::PartialRetryable => {
                        meta.ever_partial = true;
                        ControlOutcome::PartialRetryable
                    }
                    ControlOutcome::UncommittedPoll if meta.ever_partial => {
                        ControlOutcome::PartialRetryable
                    }
                    other => other,
                };
                meta.phase = ControlPhase::Finished(effective);
                meta.seq = controls.next_seq();
            } else {
                control.ready.send_replace(Some(result));
            }
            controls.prune_finished();
        }
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if let Some((control, controls)) = self.0.take() {
            let failure = Err(error(
                "retained request join",
                "the request task ended without publishing a result",
            )
            .body);
            if let Ok(mut meta) = control.meta.lock() {
                control.ready.send_replace(Some(failure));
                meta.ever_partial = true;
                meta.phase = ControlPhase::Finished(ControlOutcome::PartialRetryable);
                meta.seq = controls.next_seq();
            } else {
                control.ready.send_replace(Some(failure));
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::runtime::test_support::{
        Check, bound, coordinator_options, prepared_host, release_host,
    };
    use se_core::ops::{StopResult, stop_plan::stop_at_work_conflict};
    use se_types::{Code, IdempotencyKey};
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    fn with_coordinator<F, Fut>(body: F) -> Check
    where
        F: FnOnce(Arc<LaunchCoordinator>, Deadline) -> Fut,
        Fut: Future<Output = Check>,
    {
        let f = crate::process::live_work::tests::rooted_agent()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let coordinator =
                LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
            let deadline = bound()?;
            let result = body(Arc::clone(&coordinator), deadline.clone()).await;
            let drained = coordinator.shutdown(&deadline).await?.complete;
            drop(coordinator);
            release_host(&f, host).await?;
            result?;
            assert!(drained);
            Ok(())
        })
    }

    fn sample_stop_output(key: &str, result: &str, complete: bool) -> Result<AnyOutput> {
        Ok(AnyOutput::from(StopResult {
            idempotency_key: IdempotencyKey::new(key)?,
            receipt: "seat-stop/v1".into(),
            scope: "agent".into(),
            result: result.into(),
            complete,
            event_id: None,
            target: None,
            method: None,
            witness: None,
            population: None,
            population_reason: None,
            ownership_release: None,
            remaining: None,
            enumeration: None,
            remaining_descendants: Vec::new(),
            capture: None,
            resume: None,
            stops: None,
        }))
    }

    async fn retry_retained(
        coordinator: &LaunchCoordinator,
        key: &str,
        intent: [u8; 32],
        deadline: &Deadline,
    ) -> Result<AnyOutput> {
        coordinator
            .supervise_fenced_classified(key.into(), intent, None, deadline, |_, _| async {
                Err(error("unused", "runs retained closure or replays receipt"))
            })
            .await
    }

    async fn flood_busy_polls(coordinator: &LaunchCoordinator, count: u32, deadline: &Deadline) {
        for idx in 0..count {
            let _ = coordinator
                .supervise_control(format!("poll-{idx}"), [8; 32], deadline, |_| async {
                    Err(stop_at_work_conflict(None, "busy"))
                })
                .await;
        }
    }

    #[test]
    fn shutdown_releases_the_caller_but_joins_the_retained_control() -> Check {
        let f = crate::process::live_work::tests::rooted_agent()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let coordinator =
                LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
            let deadline = bound()?;
            let release = Arc::new(tokio::sync::Barrier::new(2));
            let hold = release.clone();
            let finished = Arc::new(AtomicBool::new(false));
            let done = finished.clone();
            {
                let request = coordinator.supervise_control(
                    "retained".into(),
                    [0; 32],
                    &deadline,
                    move |_| {
                        let (hold, done) = (hold.clone(), done.clone());
                        async move {
                            hold.wait().await;
                            done.store(true, Ordering::Release);
                            Err(error("test control", "finished"))
                        }
                    },
                );
                tokio::pin!(request);
                tokio::select! { biased;
                    _ = &mut request => return Err("control was not retained".into()),
                    () = std::future::ready(()) => {}
                }
                coordinator.stop_startups(&deadline).await?;
                let refusal = tokio::time::timeout(Duration::from_secs(1), request)
                    .await?
                    .err()
                    .ok_or("unfinished control reported success")?;
                assert_eq!(refusal.committed(), ErrorCommitted::Unknown);
                assert!(!finished.load(Ordering::Acquire));
            }
            tokio::time::timeout(Duration::from_secs(1), release.wait()).await?;
            assert!(coordinator.shutdown(&deadline).await?.complete);
            assert!(finished.load(Ordering::Acquire));
            drop(coordinator);
            release_host(&f, host).await
        })
    }

    #[test]
    fn uncommitted_polls_never_evict_committed_receipts_or_wedge_capacity() -> Check {
        with_coordinator(|coordinator, deadline| async move {
            for idx in 0..128u32 {
                let key = format!("completed-{idx}");
                let out = sample_stop_output(&key, "stopped", true)?;
                let _ = coordinator
                    .supervise_control(key, [1; 32], &deadline, move |_| {
                        let out = out.clone();
                        async move { Ok(out) }
                    })
                    .await?;
            }
            for idx in 0..140u32 {
                let err = coordinator
                    .supervise_control(format!("refused-{idx}"), [2; 32], &deadline, |_| async {
                        Err(stop_at_work_conflict(None, "active turn"))
                    })
                    .await
                    .err()
                    .ok_or("busy conditional stop must refuse")?;
                assert_eq!(err.code(), Code::StateConflict);
                assert_eq!(err.committed(), ErrorCommitted::No);
            }
            for idx in 0..140u32 {
                let key = format!("ext-unwitnessed-{idx}");
                let out = sample_stop_output(&key, "unwitnessed", false)?;
                let reply = coordinator
                    .supervise_fenced_classified(key, [3; 32], None, &deadline, move |_, _| {
                        let out = out.clone();
                        async move { Ok((out, ControlOutcome::UncommittedPoll)) }
                    })
                    .await?;
                assert!(matches!(reply, AnyOutput::AgentStop(_)));
            }
            // All 128 committed receipts must remain retained after 280 fresh-key uncommitted polls.
            for idx in 0..128u32 {
                let key = format!("completed-{idx}");
                let replayed = coordinator
                    .supervise_control(key, [1; 32], &deadline, |_| async {
                        Err(error("unexpected rerun", "committed receipt was evicted"))
                    })
                    .await?;
                assert!(matches!(replayed, AnyOutput::AgentStop(_)));
            }
            Ok(())
        })
    }

    #[test]
    fn post_mutation_unwitnessed_stays_partial_retryable() -> Check {
        assert_eq!(
            classify_stop_outcome(false, true, false),
            ControlOutcome::PartialRetryable
        );
        assert_eq!(
            classify_stop_outcome(false, false, false),
            ControlOutcome::UncommittedPoll
        );
        assert_eq!(
            classify_stop_outcome(true, true, false),
            ControlOutcome::Committed
        );
        with_coordinator(|coordinator, deadline| async move {
            let post_mut_out = sample_stop_output("post-mut", "unwitnessed", false)?;
            let retry_uncommitted = Arc::new(AtomicBool::new(false));
            let flag = retry_uncommitted.clone();
            let _ = coordinator
                .supervise_fenced_classified(
                    "post-mut".into(),
                    [9; 32],
                    None,
                    &deadline,
                    move |_, _| {
                        let (out, flag) = (post_mut_out.clone(), flag.clone());
                        async move {
                            if flag.load(Ordering::Acquire) {
                                Err(stop_at_work_conflict(None, "transient retry conflict"))
                            } else {
                                Ok((out, classify_stop_outcome(false, true, false)))
                            }
                        }
                    },
                )
                .await?;
            // A later uncommitted retry must NOT downgrade PartialRetryable back to UncommittedPoll.
            retry_uncommitted.store(true, Ordering::Release);
            assert!(
                retry_retained(&coordinator, "post-mut", [9; 32], &deadline)
                    .await
                    .is_err()
            );
            flood_busy_polls(&coordinator, 140, &deadline).await;
            assert!(
                coordinator
                    .controls
                    .0
                    .entries
                    .lock()
                    .map_err(|_| "poisoned")?
                    .contains_key("post-mut"),
                "PartialRetryable entry must remain monotonic and never be evicted by polls"
            );
            Ok(())
        })
    }

    #[test]
    fn retried_commit_refreshes_fifo_eviction_order() -> Check {
        with_coordinator(|coordinator, deadline| async move {
            let busy = Arc::new(AtomicBool::new(true));
            let busy_flag = busy.clone();
            let k_out = sample_stop_output("retry-k", "stopped", true)?;
            assert!(
                coordinator
                    .supervise_fenced_classified(
                        "retry-k".into(),
                        [7; 32],
                        None,
                        &deadline,
                        move |_, _| {
                            let (busy_flag, k_out) = (busy_flag.clone(), k_out.clone());
                            async move {
                                if busy_flag.load(Ordering::Acquire) {
                                    Err(stop_at_work_conflict(None, "busy"))
                                } else {
                                    Ok((k_out, ControlOutcome::Committed))
                                }
                            }
                        },
                    )
                    .await
                    .is_err()
            );
            for idx in 0..128u32 {
                let key = format!("c-{idx}");
                let out = sample_stop_output(&key, "stopped", true)?;
                let _ = coordinator
                    .supervise_control(key, [6; 32], &deadline, move |_| {
                        let out = out.clone();
                        async move { Ok(out) }
                    })
                    .await?;
            }
            busy.store(false, Ordering::Release);
            let settled = retry_retained(&coordinator, "retry-k", [7; 32], &deadline).await?;
            assert!(matches!(settled, AnyOutput::AgentStop(_)));
            // K's transition refreshed its FIFO sequence, so K stays retained and replays.
            busy.store(true, Ordering::Release);
            let replayed = retry_retained(&coordinator, "retry-k", [7; 32], &deadline).await?;
            assert!(matches!(replayed, AnyOutput::AgentStop(_)));
            Ok(())
        })
    }

    #[test]
    fn uncommitted_poll_retry_respects_active_capacity_limit() -> Check {
        with_coordinator(|coordinator, deadline| async move {
            let poll_ready = Arc::new(AtomicBool::new(false));
            let poll_flag = poll_ready.clone();
            let poll_out = sample_stop_output("poll-retry", "stopped", true)?;
            assert!(
                coordinator
                    .supervise_fenced_classified(
                        "poll-retry".into(),
                        [4; 32],
                        None,
                        &deadline,
                        move |_, _| {
                            let (poll_flag, poll_out) = (poll_flag.clone(), poll_out.clone());
                            async move {
                                if poll_flag.load(Ordering::Acquire) {
                                    Ok((poll_out, ControlOutcome::Committed))
                                } else {
                                    Err(stop_at_work_conflict(None, "busy"))
                                }
                            }
                        },
                    )
                    .await
                    .is_err()
            );
            let settle_zero = Arc::new(AtomicBool::new(false));
            for idx in 0..MAX_CONTROLS_PER_CLASS {
                let key = format!("partial-{idx}");
                let out_partial = sample_stop_output(&key, "unwitnessed", false)?;
                let out_done = sample_stop_output(&key, "stopped", true)?;
                let flag = (idx == 0).then(|| settle_zero.clone());
                let _ = coordinator
                    .supervise_fenced_classified(key, [5; 32], None, &deadline, move |_, _| {
                        let (p, d, f) = (out_partial.clone(), out_done.clone(), flag.clone());
                        async move {
                            if f.as_ref().is_some_and(|b| b.load(Ordering::Acquire)) {
                                Ok((d, ControlOutcome::Committed))
                            } else {
                                Ok((p, ControlOutcome::PartialRetryable))
                            }
                        }
                    })
                    .await?;
            }
            poll_ready.store(true, Ordering::Release);
            let cap_err = retry_retained(&coordinator, "poll-retry", [4; 32], &deadline)
                .await
                .err()
                .ok_or("poll retry must refuse when already at active capacity")?;
            assert!(cap_err.to_string().contains("process request capacity"));

            settle_zero.store(true, Ordering::Release);
            let settled = retry_retained(&coordinator, "partial-0", [5; 32], &deadline).await?;
            assert!(matches!(settled, AnyOutput::AgentStop(_)));

            let retried = retry_retained(&coordinator, "poll-retry", [4; 32], &deadline).await?;
            assert!(matches!(retried, AnyOutput::AgentStop(_)));
            Ok(())
        })
    }
}
