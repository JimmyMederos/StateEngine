//! Narrow host-supplied runtime ports for `se-remote-host`.
use se_harness::{BlockingClass, BlockingPool, ClientOptions, Deadline};
use se_remote::RemoteFuture;
use se_types::Result;
use std::time::Duration;

/// Default blocking-pool bound for remote session and authorization checks.
pub const SESSION_BLOCKING_TIMEOUT: Duration = Duration::from_secs(30);

/// Host-supplied bounded pool. Keep job outputs typed across the blocking boundary.
pub trait BlockingRunner: Send + Sync {
    fn pool(&self) -> &BlockingPool;
}

pub fn deadline_for(timeout: Duration) -> Result<Deadline> {
    Deadline::from_options(&ClientOptions {
        expected_generation: None,
        timeout,
        cancelled: Default::default(),
    })
}

pub async fn run_foreground<T: Send + 'static>(
    runner: &dyn BlockingRunner,
    timeout: Duration,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    runner
        .pool()
        .run(BlockingClass::Foreground, &deadline_for(timeout)?, work)
        .await
}

pub async fn run_owned<T: Send + 'static>(
    runner: &dyn BlockingRunner,
    timeout: Duration,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    runner.pool().run_owned(&deadline_for(timeout)?, work).await
}

/// Host observer for accepted writer completion faults.
pub trait WriterFaultObserver: Send + Sync {
    fn observe_writer(&self, error: &se_store::StoreError);
}

/// Background reads are cancellable. An owned job must run to completion.
pub enum MailRead {
    Owned,
    Background,
}

/// Narrow host runtime port for source-side return-mail couriers.
pub trait ReturnMailHost: Send + Sync + 'static {
    fn generation(&self) -> u64;
    /// The local Owner, as whom this host writes its own notices.
    fn owner(&self) -> se_types::HumanId;
    fn enable_return_mail(&self);
    fn check_open(&self) -> Result<()>;
    fn resolve_binding<'a>(
        &'a self,
        alias: &'a str,
        call: se_remote::RemoteCallContext,
        admission: &'a se_store::Admission,
        terminal: &'a se_core::admission::HumanTerminal,
    ) -> RemoteFuture<'a, se_remote::broker::Binding>;
    fn connection<'a>(
        &'a self,
        binding: &'a se_remote::broker::Binding,
        call: &'a se_remote::RemoteCallContext,
    ) -> RemoteFuture<'a, std::sync::Arc<dyn se_remote::RemoteClient>>;
    fn store_info(&self) -> RemoteFuture<'_, se_store::StoreInfo>;
    fn read<T: Send + 'static>(
        &self,
        mode: MailRead,
        work: impl FnOnce(&se_store::ReadPhase) -> se_store::StoreResult<T> + Send + 'static,
    ) -> RemoteFuture<'_, T>;
    fn submit_batch(
        &self,
        batch: se_store::AtomicBatch,
        operation: &'static str,
        key: se_types::IdempotencyKey,
    ) -> RemoteFuture<'_, se_store::CommitReceipt>;
}

/// Run a typed owned read against the host's pooled read phase.
pub async fn return_mail_read<T: Send + 'static>(
    host: &impl ReturnMailHost,
    work: impl FnOnce(&se_store::ReadPhase) -> se_store::StoreResult<T> + Send + 'static,
) -> Result<T> {
    host.read(MailRead::Owned, work).await
}

/// Run a typed background read against the host's pooled read phase.
pub async fn return_mail_background_read<T: Send + 'static>(
    host: &impl ReturnMailHost,
    work: impl FnOnce(&se_store::ReadPhase) -> se_store::StoreResult<T> + Send + 'static,
) -> Result<T> {
    host.read(MailRead::Background, work).await
}
