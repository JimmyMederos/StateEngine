//! Offline recovery of a deleted machine credential. It runs before ordinary
//! dispatch, which needs that credential to reach a host, and never starts one.
use super::{credential, execute, files::Files, identity, inspection, owner, process, setup};
use crate::bootstrap::Bootstrap;
use se_core::{
    ops::{AgentCommand, AnyOutput, CredentialRecover, CredentialRecoverOutput, inputs::Validate},
    scope,
    store_error::store_error,
};
use se_host::client::lease::Deadline;
use se_store::{IdleHome, ReadStore, SqliteReader, StateFiles, UntouchedStore};
use se_types::{Code, Detail, Read, Result, SeError, details};
use std::{fs::TryLockError, time::Duration};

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
    _lock: IdleHome,
}
impl StoppedHome {
    /// Every check here leaves the home as it was: even a read-only connection
    /// to its store could create or change the log files beside it.
    fn hold(cx: &Bootstrap) -> Result<Self> {
        refuse_selected_access(cx)?;
        let setup::Setup::Present((files, store)) = inspection::observe(&cx.home)? else {
            return Err(setup::required(cx));
        };
        let UntouchedStore {
            schema,
            idle,
            reader,
        } = store;
        let Some((phase, reader)) = reader else {
            return Err(
                inspection::unsupported_schema(schema, &cx.home).unwrap_or_else(|| {
                    scope::unreadable("state store", "its recorded schema could not be read")
                }),
            );
        };
        drop(phase);
        let admitted = admit(cx, &files, &reader, idle);
        let retired = reader.retire().map_err(|error| store_error(&error));
        let lock = inspection::settled(admitted, retired)?;
        Ok(Self { files, _lock: lock })
    }
}

/// `idle` is the home's lock, held since before its store was read.
fn admit(
    cx: &Bootstrap,
    files: &Files,
    reader: &SqliteReader,
    idle: Option<IdleHome>,
) -> Result<IdleHome> {
    // An agent is refused as an agent, whether or not the home is in use.
    authorize(cx, files, reader)?;
    let lock = idle.ok_or_else(|| not_held(files))?;
    identity::require_machine(files)?;
    require_host_exited(files, reader)?;
    // Custody recorded until that host ended may name the caller's tree.
    authorize(cx, files, reader)?;
    Ok(lock)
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

/// The retained root already proved that this OS user alone owns the home, so
/// what remains to check is that the caller is no agent of it.
fn authorize(cx: &Bootstrap, files: &Files, reader: &SqliteReader) -> Result<()> {
    let inventory = owner::inventory(reader, files)?;
    let [_registered] = inventory.owners.as_slice() else {
        return Err(scope::unreadable(
            "store owner",
            "expected exactly one protected owner registration; an empty or ambiguous store cannot grant recovery",
        ));
    };
    let observed = owner::from_inventory(&inventory)?;
    observed.authorize(OPERATION, observed.os_owner(), cx.session.is_some(), false)
}

/// Why the home's lock was not there to take.
fn not_held(files: &Files) -> SeError {
    let lock = files
        .readback(&files.0.root().join("runtime.lock"))
        .map_err(|error| store_error(&error))
        .and_then(|lock| {
            scope::require_present(
                lock,
                "runtime lock",
                "Restore this home's original protected runtime.lock, then retry; recovery never creates one.",
            )
        });
    match lock.map(|lock| lock.try_lock()) {
        Err(error) => error,
        Ok(Err(TryLockError::Error(error))) => {
            scope::unreadable("runtime lock", &error.to_string())
        }
        // Free now means that its holder has just finished.
        Ok(Ok(()) | Err(TryLockError::WouldBlock)) => in_use(
            files,
            "a running host or another StateEngine command holds this home",
        ),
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
