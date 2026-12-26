//! An absent endpoint is only a hint. Exclude starts and writers, then prove
//! the prior host exited and no unresolved native custody remains in this home.
use super::super::{execute, files::Files, owner, process};
use se_core::{ops::*, scope, store_error::store_error};
use se_host::client::{ClientOptions, lease::Deadline};
use se_store::{ReadStore, StateFiles};
use se_types::{Read, Result};

pub(super) fn observe<R: ReadStore>(
    files: &Files,
    reader: &R,
    options: &ClientOptions,
) -> Result<Option<AnyOutput>> {
    let bound = Deadline::from_options(options)?;
    let lock = scope::require_present(
        files
            .readback(&files.0.root().join("runtime.lock"))
            .map_err(|error| store_error(&error))?,
        "already-down native exclusion",
        "Restore the protected runtime lock before retrying se down.",
    )?;
    acquire_exclusion(&lock, files, &bound)?;
    // The exclusive native lease prevents publication or a custody commit
    // between the fresh endpoint, complete inventory and process readbacks.
    match execute::endpoint(files)? {
        Read::Absent { .. } => (),
        _ => {
            return Err(scope::unreadable(
                "already-down endpoint readback",
                "The protected endpoint changed while acquiring exclusion. Run se status for this home and retry se down; its endpoint was preserved.",
            ));
        }
    }
    let mut budget = owner::budget()?;
    budget.deadline = budget.deadline.min(bound.remaining()?);
    let inventory = reader
        .owner_guard(files, budget)
        .map_err(|error| store_error(&error))?;
    match reader
        .runtime_owner()
        .map_err(|error| store_error(&error))?
    {
        Read::Present { value } => process::witness_exit(files, &value.epoch.owner, &bound)?,
        Read::Absent { .. } => (),
        other => {
            scope::require_present(
                other,
                "already-down prior host identity",
                "Restore access to this home's protected runtime owner before retrying se down.",
            )?;
        }
    }
    bound.remaining()?;
    // A login's shared Codex server outlives the host by design; its record is
    // custody too, and a recovery host adopts and stops that server.
    let shared_codex_recorded = se_host::codex_recovery_required(files.0.root())?;
    if !inventory.processes.is_empty() || shared_codex_recorded {
        // Exclusion and the original host's exit were observed. The caller
        // must run normal native reconciliation and stop that recovery host;
        // cleanup debt is neither absent nor an already-down success.
        return Ok(None);
    }
    Ok(Some(RuntimeStop {
        complete: true,
        already_down: true,
        stops: Vec::new(),
        witness: Witness {
            state: WitnessState::Witnessed,
            method: "exclusive runtime lease, absent endpoint, complete empty unresolved custody and prior-host exit readback".into(),
            observed_at: receipt::timestamp(execute::now_us()?)?,
            detail: Some("Already down; no host was running. No process was stopped.".into()),
        },
    }
    .into()))
}

fn acquire_exclusion(lock: &std::fs::File, files: &Files, bound: &Deadline) -> Result<()> {
    let wait = bound.remaining()?.min(se_host::DEFAULT_ROUTE_WAIT);
    let deadline = std::time::Instant::now() + wait;
    let mut pause = std::time::Duration::from_millis(2);
    let endpoint = files.0.root().join("endpoint.json");
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) => {
                let absent = matches!(
                    std::fs::symlink_metadata(&endpoint),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                );
                if !absent {
                    if !matches!(execute::endpoint(files)?, Read::Absent { .. }) {
                        return Err(scope::unreadable(
                            "already-down endpoint readback",
                            "The protected endpoint changed while acquiring exclusion. Run se status for this home and retry se down; its endpoint was preserved.",
                        ));
                    }
                    return Err(scope::unreadable(
                        "already-down native exclusion",
                        "The runtime or a direct writer still holds this home. Run se status for this home and retry se down after the current owner completes; the missing endpoint does not prove exit.",
                    ));
                }
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(scope::unreadable(
                        "already-down native exclusion",
                        "The runtime or a direct writer still holds this home: would block. Run se status for this home and retry se down after the current owner completes; the missing endpoint does not prove exit.",
                    ));
                }
                std::thread::sleep(remaining.min(pause));
                pause = (pause * 2).min(std::time::Duration::from_millis(20));
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(scope::unreadable(
                    "already-down native exclusion",
                    &format!(
                        "The runtime or a direct writer still holds this home: {error}. Run se status for this home and retry se down after the current owner completes; the missing endpoint does not prove exit."
                    ),
                ));
            }
        }
    }
}
