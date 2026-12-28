//! Serial retirement of idle shared servers under the host's lease.
use super::*;

impl LaunchCoordinator {
    /// Re-check after every lifecycle change whether the shared server is idle.
    pub(in crate::process) fn watch_codex_server(self: &Arc<Self>) -> Result<()> {
        let mut slot = self
            .codex_server
            .watcher
            .lock()
            .map_err(|_| error("Codex watcher", "poisoned task slot"))?;
        let mut activity = self.subscribe_activity();
        let coordinator = Arc::downgrade(self);
        *slot = Some(tokio::spawn(async move {
            loop {
                let Some(current) = coordinator.upgrade() else {
                    return;
                };
                if current.stopping.load(std::sync::atomic::Ordering::Acquire)
                    || current.capability_admission.home_lost()
                {
                    return;
                }
                let retired = async {
                    let deadline = Deadline::idle()?.stage(Duration::from_secs(30))?;
                    current.retire_idle_codex_server(&deadline).await
                }
                .await;
                if let Err(failure) = retired
                    && !current.capability_admission.home_lost()
                {
                    diagnostic!("Codex shared server was not stopped: {}", failure.body);
                }
                drop(current);
                if activity.changed().await.is_err() {
                    return;
                }
            }
        }));
        Ok(())
    }

    /// Wake the parked observer and join any retirement already in flight.
    /// Never cancel a native stop or detach its final record update.
    pub(in crate::process) async fn join_codex_watcher(&self, deadline: &Deadline) -> Result<()> {
        self.activity.send_modify(|_| {});
        let task = {
            let mut slot = self
                .codex_server
                .watcher
                .lock()
                .map_err(|_| error("Codex watcher", "poisoned task slot"))?;
            slot.take()
        };
        let Some(mut watcher) = task else {
            return Ok(());
        };
        match crate::runtime::pool::within(deadline, &mut watcher).await {
            Ok(result) => result.map_err(|e| error("Codex watcher", e)),
            Err(failure) => {
                *self
                    .codex_server
                    .watcher
                    .lock()
                    .map_err(|_| error("Codex watcher", "poisoned task slot"))? = Some(watcher);
                Err(failure)
            }
        }
    }
}
