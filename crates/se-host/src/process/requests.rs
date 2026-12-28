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
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use tokio::sync::watch;

const MAX_CONTROLS_PER_CLASS: usize = 128;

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

    fn prune_finished(&self) {
        let Ok(mut controls) = self.0.entries.lock() else {
            return;
        };
        prune_class(&mut controls, true);
        prune_class(&mut controls, false);
    }
}

/// Bound finished entries in each class separately so uncommitted polls
/// (`ErrorCommitted::No` refusals and zero-mutation `unwitnessed` external stops)
/// can never displace committed stop receipts or exhaust admission capacity.
fn prune_class(controls: &mut BTreeMap<String, Arc<Control>>, uncommitted: bool) {
    loop {
        let mut count = 0usize;
        let mut oldest: Option<(u64, String)> = None;
        for (key, control) in controls.iter() {
            if control.ready.borrow().is_none() {
                continue;
            }
            let is_uncommitted = control.evictable.load(Ordering::Acquire);
            let matches_class = if uncommitted {
                is_uncommitted
            } else {
                !is_uncommitted && !control.retryable.load(Ordering::Acquire)
            };
            if matches_class {
                count += 1;
                if oldest.as_ref().is_none_or(|(seq, _)| control.seq < *seq) {
                    oldest = Some((control.seq, key.clone()));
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
type Retry = dyn Fn(Deadline, StopFence) -> Pin<Box<dyn Future<Output = Result<AnyOutput>> + Send>>
    + Send
    + Sync;
struct Control {
    seq: u64,
    intent: [u8; 32],
    execute: Arc<Retry>,
    retryable: AtomicBool,
    evictable: AtomicBool,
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
            let retry =
                control.ready.borrow().is_some() && control.retryable.load(Ordering::Acquire);
            if retry {
                // Clear under the registry lock: another caller joins this
                // attempt instead of starting a second cleanup concurrently.
                control.ready.send_replace(None);
                control.retryable.store(false, Ordering::Release);
                control.evictable.store(false, Ordering::Release);
            }
            Ok((control.clone(), retry))
        } else {
            // Only in-flight requests and non-evictable retryable cleanups count
            // toward live admission capacity; finished committed receipts are
            // never evicted to admit new polls.
            let active_or_partial = controls
                .values()
                .filter(|c| {
                    c.ready.borrow().is_none()
                        || (c.retryable.load(Ordering::Acquire)
                            && !c.evictable.load(Ordering::Acquire))
                })
                .count();
            if active_or_partial >= MAX_CONTROLS_PER_CLASS {
                return Err(SeError::invalid(
                    "process request capacity",
                    "finish retained requests before submitting more",
                ));
            }
            let seq = self.controls.0.next_seq.fetch_add(1, Ordering::Relaxed);
            let control = Arc::new(Control {
                seq,
                intent,
                execute,
                retryable: AtomicBool::new(false),
                evictable: AtomicBool::new(false),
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
        self.supervise_fenced(key, intent, None, deadline, move |deadline, _| {
            execute(deadline)
        })
        .await
    }
    pub(super) async fn supervise_fenced<F: Future<Output = Result<AnyOutput>> + Send + 'static>(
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
            let attempt = Attempt(Some(owned));
            let controls = self.controls.clone();
            let task = self.store.pool.handle().spawn(async move {
                if let Some(previous) = previous
                    && let Err(failure) = previous.await
                {
                    attempt.finish(
                        Err(error("retained request join", failure).body),
                        true,
                        false,
                    );
                    return;
                }
                let result = job.await;
                let (retry, evictable) = classify_control_outcome(&result);
                attempt.finish(result.map_err(|e| e.body), retry, evictable);
                controls.prune_finished();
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

/// Classify whether a finished control outcome is retryable and whether it left
/// zero durable mutation so it belongs to the bounded uncommitted eviction class.
fn classify_control_outcome(result: &Result<AnyOutput>) -> (bool, bool) {
    match result {
        Ok(AnyOutput::AgentStop(output)) => {
            let retry = !output.value.complete;
            let evictable = retry
                && output.value.result == "unwitnessed"
                && output.value.event_id.is_none()
                && output.value.method.is_none()
                && output.value.stops.is_none();
            (retry, evictable)
        }
        // Rejoin the original successor job, retaining any achieved stop report.
        Ok(AnyOutput::AgentLaunch(output)) => (
            matches!(&output.value, se_core::ops::LaunchReply::Pending(_)),
            false,
        ),
        Err(err) => (true, err.committed() == ErrorCommitted::No),
        _ => (false, false),
    }
}

/// One attempt's right to publish its result. An attempt that ends without
/// finishing, by panic or abort, publishes a failed join on drop, so the same
/// key can retry instead of waiting as if it were still running. A finished
/// attempt has already given up this right, so it never writes into a later
/// attempt for the same key.
struct Attempt(Option<Arc<Control>>);
impl Attempt {
    fn finish(
        mut self,
        result: std::result::Result<AnyOutput, ErrorBody>,
        retry: bool,
        evictable: bool,
    ) {
        if let Some(control) = self.0.take() {
            control.evictable.store(evictable, Ordering::Release);
            control.retryable.store(retry, Ordering::Release);
            control.ready.send_replace(Some(result));
        }
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if let Some(control) = self.0.take() {
            control.evictable.store(false, Ordering::Release);
            control.retryable.store(true, Ordering::Release);
            control.ready.send_replace(Some(Err(error(
                "retained request join",
                "the request task ended without publishing a result",
            )
            .body)));
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn shutdown_releases_the_caller_but_joins_the_retained_control()
-> crate::runtime::test_support::Check {
    use crate::runtime::test_support::{bound, coordinator_options, prepared_host, release_host};
    use std::time::Duration;
    let f = super::live_work::tests::rooted_agent()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let host = prepared_host(&f, &rt).await?;
        let coordinator = LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
        let deadline = bound()?;
        let release = Arc::new(tokio::sync::Barrier::new(2));
        let hold = release.clone();
        let finished = Arc::new(AtomicBool::new(false));
        let done = finished.clone();
        {
            let request =
                coordinator.supervise_control("retained".into(), [0; 32], &deadline, move |_| {
                    let (hold, done) = (hold.clone(), done.clone());
                    async move {
                        hold.wait().await;
                        done.store(true, Ordering::Release);
                        Err(error("test control", "finished"))
                    }
                });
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

#[cfg(all(test, target_os = "linux"))]
fn sample_stop_output(key: &str, result: &str, complete: bool) -> Result<AnyOutput> {
    use se_core::ops::StopResult;
    use se_types::IdempotencyKey;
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

#[cfg(all(test, target_os = "linux"))]
#[test]
fn uncommitted_polls_never_evict_committed_receipts_or_wedge_capacity()
-> crate::runtime::test_support::Check {
    use crate::runtime::test_support::{bound, coordinator_options, prepared_host, release_host};
    use se_core::ops::stop_plan::stop_at_work_conflict;
    use se_types::Code;
    let f = super::live_work::tests::rooted_agent()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let host = prepared_host(&f, &rt).await?;
        let coordinator = LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
        let deadline = bound()?;

        // Fill all 128 committed receipt slots.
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

        // Submit 140 fresh-key StateConflict (ErrorCommitted::No) polls.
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

        // Submit 140 fresh-key idle external unwitnessed polls (complete=false, zero mutation).
        for idx in 0..140u32 {
            let key = format!("ext-unwitnessed-{idx}");
            let out = sample_stop_output(&key, "unwitnessed", false)?;
            let reply = coordinator
                .supervise_control(key, [3; 32], &deadline, move |_| {
                    let out = out.clone();
                    async move { Ok(out) }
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

        // A retained pre-mutation refusal can still settle cleanly on identical-option retry.
        let retry_busy = Arc::new(AtomicBool::new(true));
        let retry_flag = retry_busy.clone();
        let retry_out = sample_stop_output("retry-same-key", "stopped", true)?;
        let err = coordinator
            .supervise_control("retry-same-key".into(), [4; 32], &deadline, move |_| {
                let retry_flag = retry_flag.clone();
                let retry_out = retry_out.clone();
                async move {
                    if retry_flag.load(Ordering::Acquire) {
                        Err(stop_at_work_conflict(None, "active turn"))
                    } else {
                        Ok(retry_out)
                    }
                }
            })
            .await
            .err()
            .ok_or("retry-same-key must refuse while busy")?;
        assert_eq!(err.code(), Code::StateConflict);
        retry_busy.store(false, Ordering::Release);
        let settled = coordinator
            .supervise_control("retry-same-key".into(), [4; 32], &deadline, |_| async {
                Err(error(
                    "unused closure",
                    "retry should reuse original attempt",
                ))
            })
            .await?;
        assert!(matches!(settled, AnyOutput::AgentStop(_)));

        assert!(coordinator.shutdown(&deadline).await?.complete);
        drop(coordinator);
        release_host(&f, host).await
    })
}
