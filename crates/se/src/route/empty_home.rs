//! Read-only exclusion for the two explicit post-remove operations. Holding
//! this file excludes setup, uninstall, hosts and direct writers before a
//! credential is changed. Setup retains that same exclusive lock itself.
use super::files::Files;
use se_core::{scope, store_error::store_error};
use se_store::{Admission, ReadStore, Snapshot, StateFiles};
use se_types::{Result, SeError};
use std::{fs::File, num::NonZeroU32, time::Duration};

pub fn lock<R: ReadStore>(
    files: &Files,
    reader: &R,
    admission: &Admission,
    timeout: Duration,
) -> Result<File> {
    let mut options = super::execute::options();
    options.timeout = timeout;
    let bound = se_host::client::lease::Deadline::from_options(&options)?;
    let path = files.0.root().join("runtime.lock");
    let lock = scope::require_present(
        files.readback(&path).map_err(|e| store_error(&e))?,
        "runtime lock",
        "Restore the protected runtime lock before retrying explicit setup or removal.",
    )?;
    let why = |e| format!("runtime or direct writer is active: {e}");
    let step = "Stop the host with `se down` (same `--home`) and retry.";
    lock.try_lock()
        .map_err(|e| scope::unreadable_with("empty-home exclusion", &why(e), step))?;
    verify(files, reader, admission, bound.remaining()?)?;
    Ok(lock)
}
/// Caller already retains the exclusive runtime lock, as setup does while
/// creating credentials and committing its registration.
pub fn verify<R: ReadStore>(
    files: &Files,
    reader: &R,
    admission: &Admission,
    timeout: Duration,
) -> Result<()> {
    let mut options = super::execute::options();
    options.timeout = timeout;
    let bound = se_host::client::lease::Deadline::from_options(&options)?;
    let mut admitted = admission.clone();
    admitted.scope = se_store::Scope::Registry;
    let mut snapshot = super::select::open_snapshot(reader, &admitted)?;
    let projects = snapshot
        .projects(se_store::ReadBudget {
            page: se_types::PageRequest {
                after: None,
                limit: NonZeroU32::new(1)
                    .ok_or_else(|| SeError::invalid("project check", "positive bound"))?,
                max_bytes: NonZeroU32::new(64 * 1024)
                    .ok_or_else(|| SeError::invalid("project bytes", "positive bound"))?,
            },
            deadline: bound.remaining()?.min(Duration::from_secs(5)),
        })
        .map_err(|e| store_error(&e));
    let closed = snapshot.close().map_err(|e| store_error(&e));
    let projects = projects?;
    closed?;
    if !projects.items().is_empty() || !projects.window().complete() {
        let reason = "registered projects remain or their inventory is incomplete; the original credential must be restored rather than regenerated";
        let step = "Restore the original credential for this home, or run `se remove --all` first.";
        return Err(scope::unreadable_with("empty-home exclusion", reason, step));
    }
    match reader.runtime_owner().map_err(|e| store_error(&e))? {
        se_types::Read::Present { value } => {
            super::process::witness_exit(files, &value.epoch.owner, &bound)?
        }
        se_types::Read::Absent { .. } => (),
        other => {
            scope::require_present(
                other,
                "empty-home prior runtime owner",
                "Restore the recorded runtime identity before declaring the home idle.",
            )?;
        }
    }
    Ok(())
}
