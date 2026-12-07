//! Standalone glibc maintenance after a burst, never a periodic idle wakeup:
//! the allocator trim follows a 1 s quiescence after the completed work
//! burst, so the idle heap floor lands a couple of seconds after startup.
//! The quiescence is additionally capped by an absolute deadline per pass:
//! periodic low-cost connection activity on a shared box (probes of the
//! loopback listen port, dials of the runtime socket) resets the quiescence
//! window without doing work, and an uncapped window lets that activity
//! defer the first trim past the 60 s idle measurement.
//!
//! The trim is the only release: no address range read from
//! `/proc/self/smaps` is ever advised (see `se_native_proc`'s allocator for
//! why a stale snapshot makes that unsafe in a multi-threaded host).
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::sync::Notify;

/// Quiescence required before the allocator trim runs, after a completed
/// work burst.
const IDLE_QUIESCENCE: Duration = Duration::from_secs(1);

/// Cap on how long a trim pass may be deferred after it starts. See the
/// module docs for the shared-box activity that motivates the cap.
const PASS_MAX_DEFER: Duration = Duration::from_secs(30);

#[derive(Clone, Default)]
pub(super) struct MemoryReclaim(Arc<Notify>);

pub(super) struct CompletedWork<'a>(&'a MemoryReclaim);

impl MemoryReclaim {
    pub(super) fn after_work(&self) -> CompletedWork<'_> {
        CompletedWork(self)
    }

    pub(super) fn completed(&self) {
        self.0.notify_one();
    }

    async fn run(self, trim: impl FnMut()) {
        self.run_with(IDLE_QUIESCENCE, PASS_MAX_DEFER, trim).await
    }

    async fn run_with(self, quiescence: Duration, max_defer: Duration, mut trim: impl FnMut()) {
        // Reclaim bootstrap scratch once too. A new completion restarts the
        // one-shot delay; sustained traffic does not pay a trim per request.
        self.completed();
        loop {
            self.0.notified().await;
            // One trim per burst, after quiescence. The deadline caps the
            // deferral, so shared-box connection activity that keeps
            // resetting the quiescence window cannot defer the idle floor
            // indefinitely.
            let deadline = tokio::time::Instant::now() + max_defer;
            self.quiesce_before(deadline, quiescence).await;
            trim();
            // No timer remains armed until the next completed work burst.
        }
    }

    /// Wait for `quiescence` without a completion, or until `deadline`.
    async fn quiesce_before(&self, deadline: tokio::time::Instant, quiescence: Duration) {
        loop {
            let window_end = (tokio::time::Instant::now() + quiescence).min(deadline);
            if tokio::time::timeout_at(window_end, self.0.notified())
                .await
                .is_err()
            {
                return;
            }
        }
    }
}

impl Drop for CompletedWork<'_> {
    fn drop(&mut self) {
        self.0.completed();
    }
}

pub(super) async fn while_serving(
    mut stop: Pin<Box<dyn Future<Output = ()> + Send>>,
    memory: Option<MemoryReclaim>,
) {
    let reclaim = async move {
        match memory {
            Some(memory) => {
                memory
                    .run(|| {
                        // Best effort: false is a normal no-pages-released
                        // result.
                        se_proc::reclaim_unused_allocator_pages();
                    })
                    .await;
            }
            None => std::future::pending().await,
        }
    };
    let mut reclaim = std::pin::pin!(reclaim);
    std::future::poll_fn(|cx| {
        // This future is owned by serve, so shutdown drops it rather than
        // leaving a maintenance task or timer in the embedder's runtime.
        let _ = reclaim.as_mut().poll(cx);
        stop.as_mut().poll(cx)
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }

    #[test]
    fn quiet_box_runs_one_pass_after_quiescence() -> std::io::Result<()> {
        let rt = runtime()?;
        rt.block_on(async {
            let reclaim = MemoryReclaim::default();
            let trims = Arc::new(AtomicUsize::new(0));
            let trims_task = Arc::clone(&trims);
            tokio::spawn(reclaim.run_with(
                Duration::from_millis(20),
                Duration::from_millis(500),
                move || {
                    trims_task.fetch_add(1, Ordering::SeqCst);
                },
            ));
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert_eq!(trims.load(Ordering::SeqCst), 1);
        });
        Ok(())
    }

    #[test]
    fn sustained_activity_cannot_defer_the_pass_past_the_cap() -> std::io::Result<()> {
        let rt = runtime()?;
        rt.block_on(async {
            let reclaim = MemoryReclaim::default();
            let trims = Arc::new(AtomicUsize::new(0));
            let trims_task = Arc::clone(&trims);
            let churn = reclaim.clone();
            tokio::spawn(reclaim.run_with(
                Duration::from_millis(50),
                Duration::from_millis(120),
                move || {
                    trims_task.fetch_add(1, Ordering::SeqCst);
                },
            ));
            // Connection-churn stand-in: a completion every 5 ms, far
            // denser than the 50 ms quiescence, for the whole test.
            tokio::spawn(async move {
                loop {
                    churn.completed();
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            let started = tokio::time::Instant::now();
            while trims.load(Ordering::SeqCst) == 0 {
                assert!(
                    started.elapsed() < Duration::from_millis(500),
                    "trim deferred past 500 ms by sustained activity (cap is 120 ms)"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        Ok(())
    }
}
