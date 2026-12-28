//! A bounded retained request/result registry for stop and removal. A client
//! disconnect never detaches a native effect or accepted transaction.
use super::*;
use crate::client::lease::Deadline;
use se_core::ops::AnyOutput;
use se_types::{ErrorBody, Result, SeError};
use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::watch;
#[derive(Default)]
pub(super) struct Controls(Mutex<BTreeMap<String, Arc<Control>>>);
impl Controls {
    /// Run `with` on the number of unfinished requests while none is admitted.
    pub(super) fn while_held(&self, with: impl FnOnce(usize)) -> Result<()> {
        let controls = self
            .0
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
}
/// Each attempt receives the boundary permit of the request that starts it, so
/// a retry needing a new admission never reuses an earlier, revoked permit.
type Retry = dyn Fn(Deadline, StopFence) -> Pin<Box<dyn Future<Output = Result<AnyOutput>> + Send>>
    + Send
    + Sync;
use crate::runtime::store::StopFence;
struct Control {
    intent: [u8; 32],
    execute: Arc<Retry>,
    retryable: AtomicBool,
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
            self.controls.0.lock().map_err(|_| {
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
            }
            Ok((control.clone(), retry))
        } else {
            if controls.len() >= 128
                && let Some(old) = evictable_control_key(&controls)
            {
                controls.remove(&old);
            }
            if controls.len() >= 128 {
                return Err(SeError::invalid(
                    "process request capacity",
                    "finish retained requests before submitting more",
                ));
            }
            let control = Arc::new(Control {
                intent,
                execute,
                retryable: AtomicBool::new(false),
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
            let task = self.store.pool.handle().spawn(async move {
                if let Some(previous) = previous
                    && let Err(failure) = previous.await
                {
                    attempt.finish(Err(error("retained request join", failure).body), true);
                    return;
                }
                let result = job.await;
                let retry = match &result {
                    Ok(AnyOutput::AgentStop(output)) => !output.value.complete,
                    // Rejoin the original successor job, retaining any achieved stop report.
                    Ok(AnyOutput::AgentLaunch(output)) => {
                        matches!(&output.value, se_core::ops::LaunchReply::Pending(_))
                    }
                    Err(_) => true,
                    _ => false,
                };
                attempt.finish(result.map_err(|e| e.body), retry);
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
                    .with_committed(se_types::ErrorCommitted::Unknown)
                    .with_cause(failure)),
                }
            }
        };
        reply.transpose().map_err(SeError::from)
    }
}
/// One attempt's right to publish its result. An attempt that ends without
/// finishing, by panic or abort, publishes a failed join on drop, so the same
/// key can retry instead of waiting as if it were still running. A finished
/// attempt has already given up this right, so it never writes into a later
/// attempt for the same key.
struct Attempt(Option<Arc<Control>>);
impl Attempt {
    fn finish(mut self, result: std::result::Result<AnyOutput, ErrorBody>, retry: bool) {
        if let Some(control) = self.0.take() {
            control.retryable.store(retry, Ordering::Release);
            control.ready.send_replace(Some(result));
        }
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if let Some(control) = self.0.take() {
            control.retryable.store(true, Ordering::Release);
            control.ready.send_replace(Some(Err(error(
                "retained request join",
                "the request task ended without publishing a result",
            )
            .body)));
        }
    }
}

/// Select a finished entry to evict when the control registry reaches its cap.
/// Prefer pre-mutation refusals (`ErrorCommitted::No`) before completed receipts
/// so repeated conditional-stop polls cannot exhaust registry capacity or evict
/// committed receipts; never evict in-flight or partially committed entries.
fn evictable_control_key(controls: &BTreeMap<String, Arc<Control>>) -> Option<String> {
    controls
        .iter()
        .find(|(_, c)| {
            matches!(
                c.ready.borrow().as_ref(),
                Some(Err(body)) if body.committed() == se_types::ErrorCommitted::No
            )
        })
        .or_else(|| {
            controls
                .iter()
                .find(|(_, c)| c.ready.borrow().is_some() && !c.retryable.load(Ordering::Acquire))
        })
        .map(|(k, _)| k.clone())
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
            assert_eq!(refusal.committed(), se_types::ErrorCommitted::Unknown);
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
fn sample_completed_stop(key: &str) -> Result<AnyOutput> {
    use se_core::ops::StopResult;
    use se_types::IdempotencyKey;
    Ok(AnyOutput::from(StopResult {
        idempotency_key: IdempotencyKey::new(key)?,
        receipt: "seat-stop/v1".into(),
        scope: "agent".into(),
        result: "stopped".into(),
        complete: true,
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
fn pre_mutation_refusals_do_not_exhaust_registry_or_evict_completed_receipts()
-> crate::runtime::test_support::Check {
    use crate::runtime::test_support::{bound, coordinator_options, prepared_host, release_host};
    use se_core::ops::stop_plan::stop_at_work_conflict;
    use se_types::{Code, ErrorCommitted};
    let f = super::live_work::tests::rooted_agent()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let host = prepared_host(&f, &rt).await?;
        let coordinator = LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
        let deadline = bound()?;
        let completed_out = sample_completed_stop("completed-stop")?;
        let _ = coordinator
            .supervise_control("completed-stop".into(), [1; 32], &deadline, move |_| {
                let out = completed_out.clone();
                async move { Ok(out) }
            })
            .await?;

        let busy = Arc::new(AtomicBool::new(true));
        for idx in 0..140u32 {
            let busy_flag = busy.clone();
            let key = format!("refused-{idx}");
            let ok_out = sample_completed_stop(&key)?;
            let err = coordinator
                .supervise_control(key, [2; 32], &deadline, move |_| {
                    let busy_flag = busy_flag.clone();
                    let ok_out = ok_out.clone();
                    async move {
                        if busy_flag.load(Ordering::Acquire) {
                            Err(stop_at_work_conflict(None, "active turn"))
                        } else {
                            Ok(ok_out)
                        }
                    }
                })
                .await
                .err()
                .ok_or("busy conditional stop must refuse")?;
            assert_eq!(err.code(), Code::StateConflict);
            assert_eq!(err.committed(), ErrorCommitted::No);
        }

        // Completed receipt was not displaced by the 140 pre-mutation refusals.
        let replayed = coordinator
            .supervise_control("completed-stop".into(), [1; 32], &deadline, |_| async {
                Err(error("unexpected rerun", "completed receipt was evicted"))
            })
            .await?;
        assert!(matches!(replayed, AnyOutput::AgentStop(_)));

        // Retrying a retained pre-mutation refusal with identical options succeeds once idle.
        busy.store(false, Ordering::Release);
        let settled = coordinator
            .supervise_control("refused-139".into(), [2; 32], &deadline, |_| async {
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
