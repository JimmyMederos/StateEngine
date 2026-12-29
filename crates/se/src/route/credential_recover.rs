//! Offline recovery of a deleted machine credential. It runs before ordinary
//! dispatch, which needs that credential to reach a host, and never starts one.
use super::{credential, execute, files::Files, owner, process, setup};
use crate::bootstrap::Bootstrap;
use se_core::{
    ops::{
        AgentCommand, AnyOutput, CredentialRecover, CredentialRecoverOutput, inputs::Validate,
        receipt,
    },
    scope,
    store_error::store_error,
};
use se_host::client::lease::Deadline;
use se_store::{ReadStore, SqliteReader, StateFiles};
use se_types::{Code, Detail, Read, Result, SeError, details};
use std::{
    fs::{File, TryLockError},
    path::Path,
    time::Duration,
};

const OPERATION: &str = "credential.recover";
/// A stopped host releases its lock just before its process ends.
const HOST_EXIT_WAIT: Duration = Duration::from_millis(500);

pub fn execute(cx: &Bootstrap, input: &CredentialRecover) -> Result<AnyOutput> {
    let stopped = setup::uncommitted(input.validate().and_then(|()| StoppedHome::hold(cx)))?;
    let home = cx.home.display().to_string();
    let next = format!(
        "Run `{} up` to start the host.",
        AgentCommand::se_prefix(crate::hint_home(&cx.home, cx.json))
    );
    Ok(match credential::recover(&stopped.files)? {
        credential::Recovery::Created => CredentialRecoverOutput::recovered(home, next),
        credential::Recovery::AlreadyPresent => {
            CredentialRecoverOutput::already_present(home, next)
        }
    }
    .into())
}

/// An initialized home whose owner is the caller, with its host proved gone.
/// The exclusive lock keeps hosts and direct writers out until this is dropped.
struct StoppedHome {
    files: Files,
    _lock: File,
}
impl StoppedHome {
    fn hold(cx: &Bootstrap) -> Result<Self> {
        refuse_selected_access(cx)?;
        let at = receipt::timestamp(execute::now_us()?)?;
        let setup::Setup::Present((files, reader)) = setup::inspect_existing(&cx.home, at)? else {
            return Err(setup::required(cx));
        };
        authorize(cx, &files, &reader)?;
        let lock = exclude_writers(&files)?;
        // Custody recorded before the lock was held may name the caller's tree.
        authorize(cx, &files, &reader)?;
        require_host_exited(&files, &reader)?;
        Ok(Self { files, _lock: lock })
    }
}

/// The command line and environment refuse these first; this keeps the rule
/// with the operation, whichever way it is reached.
fn refuse_selected_access(cx: &Bootstrap) -> Result<()> {
    if cx.read_only() {
        return Err(SeError::invalid(
            "--read-only",
            "a command that changes nothing; credential recovery may create a file",
        ));
    }
    if cx.selections.act_as.is_some() || cx.session.is_some() {
        return Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired {
                op: OPERATION.into(),
            },
        )));
    }
    Ok(())
}

/// The store names its owner by an opaque ID, so the OS owner to match is the
/// native owner of the protected home itself.
fn authorize(cx: &Bootstrap, files: &Files, reader: &SqliteReader) -> Result<()> {
    let inventory = owner::inventory(reader, files)?;
    let [_registered] = inventory.owners.as_slice() else {
        return Err(scope::unreadable(
            "store owner",
            "expected exactly one protected owner registration; an empty or ambiguous store cannot grant recovery",
        ));
    };
    owner::from_inventory(&inventory)?.authorize(
        OPERATION,
        &home_owner(files.0.root())?,
        cx.session.is_some(),
        false,
    )
}

fn home_owner(home: &Path) -> Result<String> {
    let pin = se_proc::PermissionRepairPin::open(home)
        .map_err(|error| scope::unreadable("state home owner", &error.to_string()))?
        .ok_or_else(|| {
            scope::unreadable("state home owner", "the state home directory disappeared")
        })?;
    Ok(pin.snapshot().owner.clone())
}

fn exclude_writers(files: &Files) -> Result<File> {
    let lock = scope::require_present(
        files
            .readback(&files.0.root().join("runtime.lock"))
            .map_err(|error| store_error(&error))?,
        "runtime lock",
        "Restore this home's original protected runtime.lock, then retry; recovery never creates one.",
    )?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(in_use(
            files,
            "a running host or another StateEngine command holds this home",
        )),
        Err(TryLockError::Error(error)) => {
            Err(scope::unreadable("runtime lock", &error.to_string()))
        }
    }
}

fn require_host_exited(files: &Files, reader: &SqliteReader) -> Result<()> {
    match reader
        .runtime_owner()
        .map_err(|error| store_error(&error))?
    {
        Read::Present { value } => {
            let mut options = execute::options();
            options.timeout = HOST_EXIT_WAIT;
            let bound = Deadline::from_options(&options)?;
            process::witness_exit(files, &value.epoch.owner, &bound).map_err(|error| {
                if error.code() == Code::DeadlineExceeded {
                    in_use(files, "the recorded host process has not been seen to exit")
                } else {
                    error
                }
            })
        }
        Read::Absent { .. } => Ok(()),
        Read::Unreadable { source, reason, .. } => Err(scope::unreadable(&source, &reason)),
        Read::Unknown { what } => Err(scope::unreadable("recorded host process", &what)),
    }
}

fn in_use(files: &Files, reason: &str) -> SeError {
    let se = AgentCommand::se_prefix(Some(files.0.root()));
    SeError::new(Detail::StateConflict(details::StateConflict {
        subject: "machine credential recovery".into(),
        reason: format!("{reason}; no credential was created"),
        next_step: format!(
            "Stop the host with `{se} down`, or wait for the other command to finish, then retry `{se} credential recover`."
        ),
        stop_conflict: None,
    }))
}
