//! Native home events stay armed while idle. Only live work arms the catch-up timer.
//! One live-work timer per host. Zero activity disarms it; missed ticks coalesce.
mod home;
use std::{future::Future, pin::Pin, time::Duration};
use std::{
    sync::Arc,
    task::{Context, Poll},
};
use tokio::sync::watch;
pub(super) type Timer = Pin<Box<dyn Future<Output = ()> + Send>>;
pub(super) enum Tick {
    Idle,
    CatchUp,
    OwnershipFault,
}
pub(super) struct Timers {
    pub idle: Timer,
    pub catch_up: Timer,
    pub fault: Timer,
}
impl Timers {
    pub(super) fn new(
        idle: Timer,
        activity: Option<watch::Receiver<u32>>,
        fault: Arc<super::tasks::OwnershipFault>,
    ) -> Self {
        Self {
            idle,
            catch_up: timer(activity),
            fault: Box::pin(async move { fault.wait().await }),
        }
    }
    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Tick> {
        if self.fault.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Tick::OwnershipFault);
        }
        if self.idle.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Tick::Idle);
        }
        if self.catch_up.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Tick::CatchUp);
        }
        Poll::Pending
    }
}
pub(super) fn timer(activity: Option<watch::Receiver<u32>>) -> Timer {
    with_window(activity, Duration::from_secs(15 * 60))
}
fn with_window(activity: Option<watch::Receiver<u32>>, window: Duration) -> Timer {
    Box::pin(async move {
        let Some(mut activity) = activity else {
            return std::future::pending().await;
        };
        loop {
            if activity.wait_for(|count| *count > 0).await.is_err() {
                return std::future::pending().await;
            }
            let ended = tokio::time::timeout(window, async {
                activity.wait_for(|count| *count == 0).await.map(|_| ())
            })
            .await;
            match ended {
                Err(_) => return,
                Ok(Ok(())) => (),
                Ok(Err(_)) => return std::future::pending().await,
            }
        }
    })
}
/// A failed admission only asks for a probe. It never authorizes shutdown.
/// notify_one retains one request even between probes and coalesces bursts.
#[derive(Default)]
pub(super) struct HomeWatch {
    requested: tokio::sync::Notify,
    lost: std::sync::atomic::AtomicBool,
}

impl super::HostLease {
    /// A background worker can notice displacement before the timer fires.
    /// Wake the supervisor to confirm it and own the shutdown transition.
    pub(crate) fn check_home(&self) -> std::io::Result<bool> {
        let lost = self.home_lost() || self.files.0.root_displaced()?;
        if lost {
            self.home.requested.notify_one();
        }
        Ok(lost)
    }

    pub(crate) fn home_lost(&self) -> bool {
        self.home.lost.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl super::AdmissionContext {
    pub(crate) fn home_lost(&self) -> bool {
        self.lease.upgrade().is_some_and(|lease| lease.home_lost())
    }

    pub(crate) async fn confirm_home_loss(
        &self,
        pool: &super::BlockingPool,
        deadline: &crate::client::lease::Deadline,
    ) -> bool {
        let Some(lease) = self.lease.upgrade() else {
            return false;
        };
        matches!(
            pool.run_owned(deadline, move || Ok(lease.check_home()))
                .await,
            Ok(Ok(true))
        )
    }

    pub(super) fn probe_home(&self) {
        if let Some(lease) = self.lease.upgrade() {
            lease.home.requested.notify_one();
        }
    }

    pub(super) fn open_phase(&self) -> se_types::Result<se_store::ReadPhase> {
        self.reads.read_phase().map_err(|error| {
            self.probe_home();
            se_core::store_error::store_error(&error)
        })
    }
}

/// A joined supervisor task owns every subscription through cancellation.
/// An existing watch never enters the pool admission queue. Failed admission
/// therefore cannot drop the native worker on a Tokio thread.
pub(super) async fn watch_home(
    lease: Arc<super::HostLease>,
    pool: super::BlockingPool,
    mut stopped: watch::Receiver<Option<crate::client::lease::Deadline>>,
) -> se_types::Result<()> {
    let mut watch = None;
    let mut failure = None;
    let mut retry = se_types::Backoff::new(Duration::from_secs(1), Duration::from_secs(8));
    loop {
        let pin = lease.clone();
        let arm = watch.is_none() && failure.is_none();
        let observed = async {
            let bound = super::serve::options(Duration::from_secs(5))?;
            pool.run_owned(&bound, move || {
                // Subscribe before observing so no rename can slip between
                // the initial check and the first wait.
                let armed = if arm {
                    home::Watch::arm(pin.files.0.watch_root())
                } else {
                    Ok(None)
                };
                Ok((armed, pin.files.0.root_displaced()))
            })
            .await
        }
        .await;
        let mut confirmed = false;
        if let Ok((armed, probe)) = observed {
            match armed {
                Ok(Some(source)) => watch = Some(source),
                Ok(None) => (),
                Err(error) => failure = Some(error),
            }
            match probe {
                Ok(true) => {
                    lease
                        .home
                        .lost
                        .store(true, std::sync::atomic::Ordering::Release);
                    break;
                }
                Ok(false) => confirmed = true,
                Err(_) => (),
            }
        }
        let request = lease.home.requested.notified();
        tokio::pin!(request);
        request.as_mut().enable();
        if confirmed && let Some(armed) = &mut watch {
            retry.succeeded();
            let changed = tokio::select! {
                _ = stopped.changed() => break,
                () = &mut request => continue,
                result = armed.changed() => result,
            };
            // Native stream retirement may join a worker or callback.
            // Rebuild the watched edges even when a retarget still resolves
            // to the same home, since a later move may use different names.
            if let Some(old) = watch.take()
                && let Err(error) = old.close(&pool.handle()).await
            {
                failure = Some(error);
            }
            if changed.is_ok() {
                continue;
            }
        }
        tokio::select! {
            _ = stopped.changed() => break,
            () = &mut request => (),
            () = tokio::time::sleep(retry.failed()) => (),
        }
    }
    if let Some(armed) = watch {
        armed.close(&pool.handle()).await?;
    }
    failure.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn admission_requests_a_probe_even_before_the_next_tick()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::runtime::{HostedRuntime, initialize_host_process, test_support as fixture};
        let init = initialize_host_process()?;
        let f = fixture::Fixture::new()?;
        fixture::seed(&f)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let mut host = rt.block_on(HostedRuntime::prepare(
            init,
            fixture::start(&f)?,
            rt.handle().clone(),
            &fixture::bound()?,
        ))?;
        let context = host.admission_context();
        let root = &f.options.state_directory;
        let key = root.join("credential");
        let saved = root.join("saved");
        std::fs::rename(&key, &saved)?;
        assert!(context.machine_key().is_err());
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(1), host.lease.home.requested.notified()).await
        })?;
        assert!(!host.lease.files.0.root_displaced()?);
        std::fs::rename(saved, key)?;
        context.machine_key()?;
        let moved = root.with_extension("moved");
        std::fs::rename(root, &moved)?;
        let refused = context.open_phase().is_err();
        let (_stop, stopped) = watch::channel(None);
        let result = rt.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(1),
                watch_home(host.lease.clone(), host.blocking_pool(), stopped),
            )
            .await
        });
        std::fs::rename(moved, root)?;
        assert!(refused);
        result??;
        assert!(context.home_lost());
        let report = rt.block_on(host.drain_storage(&fixture::bound()?))?;
        assert!(report.writer_joined && report.pending.is_empty());
        assert!(matches!(report.backup, se_types::Read::Unknown { .. }));
        Ok(())
    }

    #[test]
    fn live_timer_disarms_at_zero_and_never_treats_a_closed_source_as_a_tick()
    -> Result<(), Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let (activity, read) = watch::channel(0);
            let mut tick = with_window(Some(read.clone()), Duration::ZERO);
            assert!(
                tokio::time::timeout(Duration::from_millis(10), &mut tick)
                    .await
                    .is_err()
            );
            activity.send_replace(1);
            tokio::time::timeout(Duration::from_secs(2), tick).await?;
            activity.send_replace(0);
            let mut disarmed = with_window(Some(read), Duration::ZERO);
            assert!(
                tokio::time::timeout(Duration::from_millis(10), &mut disarmed)
                    .await
                    .is_err()
            );
            drop(activity);
            assert!(
                tokio::time::timeout(Duration::from_millis(10), disarmed)
                    .await
                    .is_err()
            );
            Ok::<(), Box<dyn std::error::Error>>(())
        })
    }
}
