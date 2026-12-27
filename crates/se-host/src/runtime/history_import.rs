//! Host side of owner history import: foreground jobs, generation-checked read
//! pins, the ordinary writer with its abandoned-waiter observer, and the
//! active owner profiles. The import logic lives in `se-history-import`.
use super::{BlockingClass, ExecutionContext, executor};
use crate::client::lease::Deadline;
use se_core::{admission::read_scope, ops::AnyOutput};
use se_history_import::{BlockingWork, HistoryPort, PortFuture, ReadPin};
use se_store::{Admission, AtomicBatch, CommitReceipt, Profile, ReadStore};
use se_types::{Read, Result};

impl HistoryPort for ExecutionContext {
    fn run_blocking<'a>(
        &'a self,
        deadline: &'a Deadline,
        work: BlockingWork,
    ) -> PortFuture<'a, ()> {
        Box::pin(self.blocking.run(BlockingClass::Foreground, deadline, work))
    }
    fn snapshot(&self, admission: &Admission, read: ReadPin<'_>) -> Result<()> {
        executor::check_generation(&self.reader, self.generation)?;
        super::with_open_snapshot(self.reader.snapshot(read_scope(admission)), read)
    }
    fn append<'a>(
        &'a self,
        batch: AtomicBatch,
        deadline: &'a Deadline,
    ) -> PortFuture<'a, CommitReceipt> {
        Box::pin(super::submit::import(self, batch, deadline))
    }
    fn owner_profiles(&self) -> Read<Vec<Profile>> {
        match self.custody.get() {
            Some(custody) => match custody.import_profiles() {
                Ok(value) => Read::Present { value },
                Err(error) => Read::Unreadable {
                    source: "active owner profile configuration".into(),
                    reason: error.to_string(),
                    error: Some(Box::new(error.into_body())),
                },
            },
            None => Read::Unknown {
                what:
                    "active owner profile configuration is not available through a native coordinator"
                        .into(),
            },
        }
    }
}

/// The owner operation's only entry. `Kernel::plan` already enforced the
/// owner-only surface; the import repeats generation checks on every job.
pub(super) async fn execute(
    context: ExecutionContext,
    input: se_core::ops::ImportNode,
    admission: Admission,
    kernel: se_core::dispatch::Kernel,
    deadline: &Deadline,
) -> Result<AnyOutput> {
    let context: se_history_import::Context = std::sync::Arc::new(context);
    se_history_import::execute(context, input, admission, kernel, deadline).await
}
