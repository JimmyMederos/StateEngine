//! Bounded finite work on the supplied executor. Normal capacities share work;
//! capacity one keeps the original foreground/maintenance split. Both keep
//! maintenance at one actual job and preserve foreground progress.
use crate::Deadline;
use se_types::{Result, SeError};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{
    runtime::Handle,
    sync::Semaphore,
    time::{Instant, timeout_at},
};

#[derive(Clone)]
pub struct BlockingPool {
    runtime: Handle,
    slots: Arc<Semaphore>,
    background: Arc<Semaphore>,
    /// Turns for reads that can keep a job for most of a second: at most half
    /// the jobs, so the others always answer everything else.
    long_reads: Arc<Semaphore>,
    capacity: u32,
    class_override: Option<BlockingClass>,
}
#[derive(Clone, Copy)]
pub enum BlockingClass {
    Foreground,
    Background,
}
impl BlockingPool {
    pub fn handle(&self) -> Handle {
        self.runtime.clone()
    }
    pub fn new(runtime: Handle) -> Self {
        Self::configured(runtime, se_config::config_policy::DEFAULT_BLOCKING_JOBS)
    }
    pub fn with_jobs(runtime: Handle, jobs: std::num::NonZeroU32) -> Result<Self> {
        if jobs.get() > se_config::config_policy::MAX_BLOCKING_JOBS {
            return Err(SeError::invalid(
                "host blocking jobs",
                "an effective cap in 1..=8; one selects the legacy foreground/maintenance split",
            ));
        }
        Ok(Self::configured(runtime, jobs.get()))
    }
    fn configured(runtime: Handle, capacity: u32) -> Self {
        Self {
            runtime,
            slots: Arc::new(Semaphore::new(capacity as usize)),
            background: Arc::new(Semaphore::new(1)),
            long_reads: Arc::new(Semaphore::new((capacity as usize / 2).max(1))),
            capacity,
            class_override: None,
        }
    }
    pub fn background_handle(&self) -> Self {
        Self {
            class_override: Some(BlockingClass::Background),
            ..self.clone()
        }
    }
    /// Listener native checks share the foreground admission with planning and
    /// continuation jobs. A timed-out job retains its slot until it really exits.
    pub fn foreground_admission(&self) -> Arc<Semaphore> {
        Arc::clone(&self.slots)
    }
    /// A turn for one long read, or `None` when none came free within
    /// `patience`. It waits without a job. The read keeps the turn until it
    /// really ends, whether or not anyone still wants its answer.
    pub async fn long_read(
        &self,
        deadline: &Deadline,
        patience: Duration,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        let turn = Arc::clone(&self.long_reads).acquire_owned();
        match tokio::time::timeout(patience, within(deadline, turn)).await {
            Ok(turn) => turn?
                .map(Some)
                .map_err(|_| pool_error("long-read admission closed")),
            Err(_) => Ok(None),
        }
    }
    pub async fn run<T, F>(&self, class: BlockingClass, deadline: &Deadline, work: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        let job = self.start(class, deadline, work).await?;
        let result = within(deadline, job)
            .await?
            .map_err(|error| pool_error(&format!("bounded blocking job failed: {error}")))?;
        deadline.remaining()?;
        result
    }
    /// Maintenance can produce owned readiness descriptors and its next wake.
    /// Join that finite work even when native IO outlives the admission clock;
    /// losing the result would strand already-committed pending work.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub async fn run_background_owned<T, F>(&self, deadline: &Deadline, work: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        self.start(BlockingClass::Background, deadline, work)
            .await?
            .await
            .map_err(|error| pool_error(&format!("owned maintenance work failed: {error}")))?
    }
    async fn start<T, F>(
        &self,
        class: BlockingClass,
        deadline: &Deadline,
        work: F,
    ) -> Result<tokio::task::JoinHandle<Result<T>>>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        deadline.remaining()?;
        let class = self.class_override.unwrap_or(class);
        // A maintenance job holds its gate before shared admission. At most
        // one such job can occupy a finite-work slot.
        let maintenance = match class {
            BlockingClass::Foreground => None,
            BlockingClass::Background => Some(
                within(deadline, Arc::clone(&self.background).acquire_owned())
                    .await?
                    .map_err(|_| pool_error("maintenance admission closed"))?,
            ),
        };
        // On an unknown/one-core host, keep the original independent
        // foreground and maintenance slots. Otherwise maintenance shares one
        // job from the configured total, retaining the rest for foreground.
        let permit = if self.capacity == 1 && matches!(class, BlockingClass::Background) {
            None
        } else {
            Some(
                within(deadline, Arc::clone(&self.slots).acquire_owned())
                    .await?
                    .map_err(|_| pool_error("bounded blocking admission closed"))?,
            )
        };
        deadline.remaining()?;
        Ok(self.runtime.spawn_blocking(move || {
            let _permits = (permit, maintenance);
            work()
        }))
    }
    /// Resource-producing/closing jobs must return their custody even if the
    /// caller's clock expires during native work. Admission is deadline-bound;
    /// the finite native job is joined, never detached with an owned result.
    pub async fn run_owned<T, F>(&self, deadline: &Deadline, work: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        let permit = self.admit_owned(deadline).await?;
        self.run_admitted_owned(permit, work).await
    }
    pub async fn admit_owned(
        &self,
        deadline: &Deadline,
    ) -> Result<tokio::sync::OwnedSemaphorePermit> {
        let permit = within(deadline, Arc::clone(&self.slots).acquire_owned())
            .await?
            .map_err(|_| pool_error("owned-work admission closed"))?;
        deadline.remaining()?;
        Ok(permit)
    }
    pub async fn run_admitted_owned<T, F>(
        &self,
        permit: tokio::sync::OwnedSemaphorePermit,
        work: F,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        self.runtime
            .spawn_blocking(move || {
                let _permit = permit;
                work()
            })
            .await
            .map_err(|error| pool_error(&format!("owned blocking work failed: {error}")))?
    }
    /// Called after fencing admission and joining connection tasks. Acquire in
    /// maintenance's gate-then-shared order, so queued maintenance cannot deadlock
    /// against shutdown. Holding every shared permit also joins timed-out jobs.
    pub async fn quiesce(&self, deadline: &Deadline) -> Result<()> {
        let maintenance = within(deadline, Arc::clone(&self.background).acquire_owned())
            .await?
            .map_err(|_| pool_error("maintenance admission closed"))?;
        let total = within(
            deadline,
            Arc::clone(&self.slots).acquire_many_owned(self.capacity),
        )
        .await?
        .map_err(|_| pool_error("shared blocking admission closed"))?;
        drop((total, maintenance));
        Ok(())
    }
}
/// Cancellation is observed while awaiting a queue slot or finite job. Dropping
/// a JoinHandle never frees its occupied permit or cancels native work.
pub async fn within<T>(deadline: &Deadline, future: impl Future<Output = T>) -> Result<T> {
    let mut future = std::pin::pin!(future);
    loop {
        let remaining = deadline.remaining()?;
        let tick = std::time::Instant::now() + remaining.min(Duration::from_millis(50));
        if let Ok(value) = timeout_at(Instant::from_std(tick), &mut future).await {
            return Ok(value);
        }
    }
}
fn pool_error(reason: &str) -> SeError {
    se_core::scope::unreadable("host blocking pool", reason)
}
