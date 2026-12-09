//! Runtime start and stop bounds. Both grow with the time a verified backup of
//! a large store may need, so clean close and migration are never cut short.
use crate::client::{
    ClientOptions,
    lease::{CALL_TIMEOUT, Deadline},
};
use se_types::Result;
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

/// Shutdown: an ordinary call plus the clean-close backup allowance.
pub fn shutdown_timeout(state_directory: &Path) -> Duration {
    CALL_TIMEOUT + se_store::backup_allowance(state_directory)
}

/// Startup: the caller's ordinary bound plus the pre-migration backup
/// allowance when this build must migrate the store first.
pub fn startup_timeout(base: Duration, state_directory: &Path) -> Duration {
    base.min(CALL_TIMEOUT) + se_store::migration_allowance(state_directory)
}

/// Forgetting: two call margins plus four backup allowances (backup fence,
/// rewrite/checkpoint, and replacement backups), capped at `LIFECYCLE_TIMEOUT`.
pub fn erasure_timeout(state_directory: &Path) -> Duration {
    CALL_TIMEOUT.saturating_mul(2) + se_store::backup_allowance(state_directory).saturating_mul(4)
}

/// The deadline a forget call's client waits under.
pub fn erasure_deadline(state_directory: &Path) -> Result<Deadline> {
    deadline(erasure_timeout(state_directory))
}

/// A fresh deadline for one of these bounds, capped at `LIFECYCLE_TIMEOUT`.
pub fn deadline(timeout: Duration) -> Result<Deadline> {
    Deadline::from_lifecycle_options(&ClientOptions {
        expected_generation: None,
        timeout,
        cancelled: Arc::new(AtomicBool::new(false)),
    })
}
