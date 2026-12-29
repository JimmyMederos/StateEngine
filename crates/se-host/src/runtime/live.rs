//! Native home events stay armed while idle. Only live work arms the catch-up timer.
//! One live-work timer per host. Zero activity disarms it; missed ticks coalesce.
mod home;
use std::{future::Future, pin::Pin, time::Duration};
use std::{
    sync::{Arc, OnceLock},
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
    saw_key: OnceLock<()>,
    loss: OnceLock<HomeLoss>,
}

impl HomeWatch {
    pub(super) fn record_key(&self) {
        self.saw_key.get_or_init(|| ());
    }

    fn key_presence(&self) -> KeyPresence {
        match self.saw_key.get() {
            Some(()) => KeyPresence::Seen,
            None => KeyPresence::Unseen,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HomeLoss {
    Displaced,
    KeyMissing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyPresence {
    Unseen,
    Seen,
}

enum HomeProbe {
    Healthy,
    Displaced,
    KeyAbsent(KeyPresence),
    Inconclusive,
}

impl super::HostLease {
    fn observe_home(&self) -> std::io::Result<HomeProbe> {
        use se_store::StateFiles;
        use se_types::Read;

        if self.files.0.root_displaced()? {
            return Ok(HomeProbe::Displaced);
        }
        let key = self.files.0.root().join("credential");
        Ok(match self.files.readback(&key) {
            Ok(Read::Present { .. }) => {
                self.home.record_key();
                HomeProbe::Healthy
            }
            Ok(Read::Absent { .. }) => HomeProbe::KeyAbsent(self.home.key_presence()),
            Ok(Read::Unreadable { .. } | Read::Unknown { .. }) | Err(_) => HomeProbe::Inconclusive,
        })
    }

    /// Hold off background opens while the supervisor confirms a deletion.
    /// The database can disappear before the next checkpoint even though
    /// the directory is still pinned. A missing key alone does not fence it.
    pub(crate) fn check_home(&self) -> std::io::Result<bool> {
        let withdrawn = self.home_lost()
            || match self.observe_home()? {
                HomeProbe::Displaced => true,
                HomeProbe::KeyAbsent(KeyPresence::Seen) => self
                    .files
                    .0
                    .inspect_metadata(&self.files.0.root().join("state.db"))
                    .map_err(std::io::Error::other)?
                    .is_none(),
                HomeProbe::Healthy
                | HomeProbe::Inconclusive
                | HomeProbe::KeyAbsent(KeyPresence::Unseen) => false,
            };
        if withdrawn {
            self.home.requested.notify_one();
        }
        Ok(withdrawn)
    }

    pub(super) fn home_loss(&self) -> Option<HomeLoss> {
        self.home.loss.get().copied()
    }

    pub(crate) fn home_lost(&self) -> bool {
        self.home_loss().is_some()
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

const KEY_ABSENT_CONFIRMATIONS: u8 = 3;
const KEY_RECHECK: Duration = Duration::from_millis(150);

#[derive(Debug, PartialEq, Eq)]
enum HomePhase {
    Watching,
    Confirming(u8),
    Retry,
    Lost(HomeLoss),
}

impl HomePhase {
    fn observe(self, probe: HomeProbe) -> Self {
        let streak = match self {
            Self::Watching | Self::Retry => 0,
            Self::Confirming(count) => count,
            Self::Lost(reason) => return Self::Lost(reason),
        };
        match probe {
            HomeProbe::Healthy | HomeProbe::KeyAbsent(KeyPresence::Unseen) => Self::Watching,
            HomeProbe::Displaced => Self::Lost(HomeLoss::Displaced),
            HomeProbe::Inconclusive => Self::Retry,
            HomeProbe::KeyAbsent(KeyPresence::Seen) => {
                if streak + 1 >= KEY_ABSENT_CONFIRMATIONS {
                    Self::Lost(HomeLoss::KeyMissing)
                } else {
                    Self::Confirming(streak + 1)
                }
            }
        }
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
    let mut phase = HomePhase::Watching;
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
                Ok((armed, pin.observe_home().unwrap_or(HomeProbe::Inconclusive)))
            })
            .await
        }
        .await;
        let probe = if let Ok((armed, probe)) = observed {
            match armed {
                Ok(Some(source)) => watch = Some(source),
                Ok(None) => (),
                Err(error) => failure = Some(error),
            }
            probe
        } else {
            HomeProbe::Inconclusive
        };
        phase = phase.observe(probe);
        match phase {
            HomePhase::Lost(reason) => {
                lease.home.loss.get_or_init(|| reason);
                break;
            }
            HomePhase::Confirming(_) => {
                // A burst of failed admissions must not shorten the interval.
                tokio::select! {
                    _ = stopped.changed() => break,
                    () = tokio::time::sleep(KEY_RECHECK) => continue,
                }
            }
            HomePhase::Watching | HomePhase::Retry => (),
        }
        let request = lease.home.requested.notified();
        tokio::pin!(request);
        request.as_mut().enable();
        if phase == HomePhase::Watching
            && let Some(armed) = &mut watch
        {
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
    use crate::runtime::{HostedRuntime, initialize_host_process, test_support as fixture};

    #[test]
    fn only_consecutive_absences_confirm_key_loss() {
        use HomePhase::{Confirming, Lost, Retry, Watching};
        use HomeProbe::{Displaced, Healthy, Inconclusive, KeyAbsent};

        assert_eq!(Watching.observe(KeyAbsent(KeyPresence::Unseen)), Watching);
        assert_eq!(Watching.observe(Displaced), Lost(HomeLoss::Displaced));
        let mut phase = Watching;
        for count in 1..KEY_ABSENT_CONFIRMATIONS {
            phase = phase.observe(KeyAbsent(KeyPresence::Seen));
            assert_eq!(phase, Confirming(count));
        }
        assert_eq!(
            phase.observe(KeyAbsent(KeyPresence::Seen)),
            Lost(HomeLoss::KeyMissing)
        );
        for count in 1..KEY_ABSENT_CONFIRMATIONS {
            for (interruption, expected) in [(Healthy, Watching), (Inconclusive, Retry)] {
                let phase = Confirming(count).observe(interruption);
                assert_eq!(phase, expected);
                assert_eq!(phase.observe(KeyAbsent(KeyPresence::Seen)), Confirming(1));
            }
        }
        let mut phase = Watching;
        for _ in 0..10 {
            phase = phase.observe(Inconclusive);
            assert_eq!(phase, Retry);
        }
    }

    fn prepared(
        key: KeyPresence,
    ) -> Result<
        (fixture::Fixture, tokio::runtime::Runtime, HostedRuntime),
        Box<dyn std::error::Error>,
    > {
        let init = initialize_host_process()?;
        let f = fixture::Fixture::new()?;
        fixture::seed(&f)?;
        if key == KeyPresence::Unseen {
            let root = &f.options.state_directory;
            std::fs::rename(root.join("credential"), root.join("saved"))?;
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let host = rt.block_on(HostedRuntime::prepare(
            init,
            fixture::start(&f)?,
            rt.handle().clone(),
            &fixture::bound()?,
        ))?;
        Ok((f, rt, host))
    }

    #[test]
    fn keyless_home_waits_for_its_first_key() -> fixture::Check {
        let (f, rt, mut host) = prepared(KeyPresence::Unseen)?;
        let root = &f.options.state_directory;
        let (_stop, stopped) = watch::channel(None);
        let monitor = rt.spawn(watch_home(
            host.lease.clone(),
            host.blocking_pool(),
            stopped,
        ));
        rt.block_on(async { tokio::time::sleep(Duration::from_millis(600)).await });
        assert!(!monitor.is_finished());
        assert!(!host.lease.home_lost());
        assert!(!host.lease.check_home()?);
        std::fs::rename(root.join("saved"), root.join("credential"))?;
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while host.lease.home.key_presence() == KeyPresence::Unseen {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
        })?;
        std::fs::remove_file(root.join("credential"))?;
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), monitor).await })???;
        assert_eq!(host.lease.home_loss(), Some(HomeLoss::KeyMissing));
        let report = rt.block_on(host.drain_storage(&fixture::bound()?))?;
        assert!(report.writer_joined && report.pending.is_empty());
        Ok(())
    }

    #[test]
    fn background_opens_require_both_names_to_be_missing_before_withdrawal() -> fixture::Check {
        for key in [KeyPresence::Seen, KeyPresence::Unseen] {
            let (f, rt, mut host) = prepared(key)?;
            // Release SQLite's Windows handles while retaining the actual lease.
            let report = rt.block_on(host.drain_storage(&fixture::bound()?))?;
            assert!(report.writer_joined && report.pending.is_empty());
            let lease = host.lease.clone();
            drop(host);
            let root = &f.options.state_directory;
            if key == KeyPresence::Seen {
                std::fs::remove_file(root.join("credential"))?;
            }
            assert!(!lease.check_home()?);
            std::fs::remove_file(root.join("state.db"))?;
            assert_eq!(lease.check_home()?, key == KeyPresence::Seen);
            assert!(!lease.home_lost());
        }
        Ok(())
    }

    #[test]
    fn unreadable_key_and_brief_absence_keep_the_host_alive() -> fixture::Check {
        let (f, rt, mut host) = prepared(KeyPresence::Seen)?;
        let root = &f.options.state_directory;
        let key = root.join("credential");
        let saved = root.join("saved");
        let (stop, stopped) = watch::channel(None);
        let monitor = rt.spawn(watch_home(
            host.lease.clone(),
            host.blocking_pool(),
            stopped,
        ));
        let wait = |ms| rt.block_on(async { tokio::time::sleep(Duration::from_millis(ms)).await });
        wait(100);
        std::fs::rename(&key, &saved)?;
        std::fs::create_dir(&key)?;
        assert!(matches!(
            host.lease.observe_home()?,
            HomeProbe::Inconclusive
        ));
        host.admission_context().probe_home();
        wait(600);
        assert!(!monitor.is_finished() && !host.lease.home_lost());
        std::fs::remove_dir(&key)?;
        std::fs::rename(&saved, &key)?;
        host.admission_context().probe_home();
        wait(100);
        std::fs::rename(&key, &saved)?;
        host.admission_context().probe_home();
        wait(50);
        std::fs::rename(saved, key)?;
        wait(600);
        assert!(!monitor.is_finished() && !host.lease.home_lost());
        stop.send_replace(None);
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), monitor).await })???;
        assert_eq!(host.lease.home_loss(), None);
        let report = rt.block_on(host.drain_storage(&fixture::bound()?))?;
        assert!(report.writer_joined && report.pending.is_empty());
        Ok(())
    }

    #[test]
    fn probe_requests_cannot_accelerate_confirmation() -> fixture::Check {
        let (f, rt, mut host) = prepared(KeyPresence::Seen)?;
        std::fs::remove_file(f.options.state_directory.join("credential"))?;
        assert_eq!(host.lease.home.key_presence(), KeyPresence::Seen);
        assert!(!host.lease.check_home()?);
        let context = host.admission_context();
        let (_stop, stopped) = watch::channel(None);
        let started = std::time::Instant::now();
        rt.block_on(async {
            let monitor = watch_home(host.lease.clone(), host.blocking_pool(), stopped);
            tokio::pin!(monitor);
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    context.probe_home();
                    tokio::select! {
                        result = &mut monitor => return result,
                        () = tokio::time::sleep(Duration::from_millis(5)) => (),
                    }
                }
            })
            .await
        })??;
        assert!(started.elapsed() >= KEY_RECHECK * u32::from(KEY_ABSENT_CONFIRMATIONS - 1));
        assert!(context.home_lost());
        let report = rt.block_on(host.drain_storage(&fixture::bound()?))?;
        assert!(report.writer_joined && report.pending.is_empty());
        Ok(())
    }

    #[test]
    fn missing_key_stops_a_host_with_an_intact_directory() -> fixture::Check {
        let (f, rt, mut host) = prepared(KeyPresence::Seen)?;
        let root = &f.options.state_directory;
        let endpoint = root.join("endpoint.json");
        std::fs::write(&endpoint, b"{}")?;
        let (_stop, stopped) = watch::channel(None);
        let monitor = rt.spawn(watch_home(
            host.lease.clone(),
            host.blocking_pool(),
            stopped,
        ));
        rt.block_on(async { tokio::time::sleep(Duration::from_millis(100)).await });
        std::fs::write(root.join("unrelated"), b"data")?;
        rt.block_on(async { tokio::time::sleep(Duration::from_millis(500)).await });
        assert!(!monitor.is_finished());
        std::fs::remove_file(endpoint)?;
        std::fs::remove_file(root.join("credential"))?;
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), monitor).await })???;
        assert_eq!(host.lease.home_loss(), Some(HomeLoss::KeyMissing));
        for name in ["runtime.lock", "state.db"] {
            assert!(root.join(name).is_file());
        }
        let report = rt.block_on(host.drain_storage(&fixture::bound()?))?;
        assert!(report.writer_joined && report.pending.is_empty());
        assert!(matches!(report.backup, se_types::Read::Unknown { .. }));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn admission_requests_a_probe_even_before_the_next_tick()
    -> Result<(), Box<dyn std::error::Error>> {
        let (f, rt, mut host) = prepared(KeyPresence::Seen)?;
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
