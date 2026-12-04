//! Registry-declared host operations never acquire a direct writer lease.
//! Bootstrap can run once before submission; the keyed call itself is never retried.
use super::{admit::Caller, execute, files::Files};
use crate::bootstrap::Bootstrap;
use se_core::{
    ops::{AnyOp, AnyOutput, CliSelections},
    registry::RuntimeNeed,
    scope,
};
use se_host::client::{
    ClientOptions,
    lease::{ClientCredential, Deadline},
};
use se_types::{Read, Result, SeError};
use std::sync::Arc;

fn forward_once<R: se_store::ReadStore>(
    cx: &Bootstrap,
    files: &Files,
    reader: &R,
    caller: &Caller,
    operation: AnyOp,
    selections: &CliSelections,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<AnyOutput> {
    let options = execute::options();
    let bound = Deadline::from_options(&options)?;
    let automatic = operation.meta().runtime == RuntimeNeed::HostAutoStart;
    let target = if automatic {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            super::autostart::endpoint(cx, files, &bound, diagnostic)?
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = diagnostic;
            return Err(SeError::new(se_types::Detail::RuntimeNotRunning(
                se_types::details::RuntimeNotRunning {
                    op: operation.meta().name.into(),
                    reason: "native automatic host startup is unavailable on this platform".into(),
                },
            )));
        }
    } else {
        match execute::endpoint(files)? {
            Read::Present { value } => value,
            Read::Absent { .. } => return Err(stopped(operation.meta().name)),
            Read::Unreadable { source, reason, .. } => {
                return Err(scope::unreadable(&source, &reason));
            }
            Read::Unknown { what } => return Err(scope::unreadable("runtime endpoint", &what)),
        }
    };
    // Bootstrap has its own se-up budget before any operation is submitted.
    // The ensuing call still gets the ordinary bounded IPC budget; a slow
    // but successful bootstrap must not leave just milliseconds for custody.
    let bound = if automatic {
        Deadline::from_options(&options)?
    } else {
        bound
    };
    se_proc::native_ipc::restore_image_hint(
        &files.0,
        target.image_sha256,
        cx.session.is_none().then_some(&target.epoch.owner),
        &bound.native_bound(),
    )
    .map_err(|error| {
        scope::unreadable("protected executable cache", &error.to_string()).with_cause(error)
    })?;
    let remove_all = matches!(&operation, AnyOp::ProjectRemove(input) if input.all);
    let credential = execute::credential(cx, files)?;
    let observation = caller
        .owner
        .as_ref()
        .map(|owner| owner.native_observation());
    let options = ClientOptions {
        expected_generation: Some(target.generation),
        timeout: bound.remaining()?,
        cancelled: Arc::clone(&bound.native_bound().cancelled),
    };
    let output = match operation {
        AnyOp::ClientWatch(input) if input.follow => cx.watch.forward(
            &target,
            credential,
            input,
            selections,
            observation,
            &options,
        ),
        operation => crate::ipc::forward(
            &target,
            credential,
            operation,
            selections,
            observation,
            &options,
        ),
    }?;
    if remove_all {
        // Stopping the host waits for its clean-close backup, which grows with the store.
        let shutdown = se_host::lifecycle_bound::shutdown_timeout(&cx.home);
        Ok(super::remove::complete(
            files,
            reader,
            &caller.admission,
            &target,
            output,
            &se_host::lifecycle_bound::deadline(shutdown)?,
        ))
    } else {
        Ok(output)
    }
}

/// No endpoint is published, so nothing was submitted: starting the runtime is the whole fix.
fn stopped(op: &str) -> SeError {
    let mut error = SeError::new(se_types::Detail::RuntimeNotRunning(
        se_types::details::RuntimeNotRunning {
            op: op.into(),
            reason: "the runtime is stopped".into(),
        },
    ));
    error.body = error.body.with_remedy(se_types::Remedy {
        text: "Runtime is stopped. Run `se up` first, then retry.".into(),
        command: None,
    });
    error
}

/// The status observation as a request that a thread can own.
///
/// A status read may start this before its own local build and collect the
/// answer only on the path that merges it, so every other path can return
/// without waiting for a daemon that is slow, paused or gone. `ProjectStatus`
/// neither autostarts a host nor prompts, so nothing here writes or asks: the
/// request is one bounded read and its answer is advisory to the local build.
pub(super) struct StatusRequest {
    home: std::path::PathBuf,
    endpoint: se_host::EndpointRecord,
    credential: ClientCredential,
    selections: CliSelections,
    presence: Option<se_host::client::presence::OwnerPresence>,
    options: ClientOptions,
}

impl StatusRequest {
    /// Read the endpoint, credential and native presence now, then hand the
    /// owned request to a thread. Fails exactly where the ordinary forwarded
    /// path fails, before any work is started.
    pub(super) fn prepare(
        cx: &Bootstrap,
        files: &Files,
        caller: &Caller,
        selections: &CliSelections,
    ) -> Result<Self> {
        let endpoint = match execute::endpoint(files)? {
            Read::Present { value } => value,
            Read::Absent { .. } => {
                return Err(stopped(
                    AnyOp::ProjectStatus(se_core::ops::ProjectStatus::default())
                        .meta()
                        .name,
                ));
            }
            Read::Unreadable { source, reason, .. } => {
                return Err(scope::unreadable(&source, &reason));
            }
            Read::Unknown { what } => return Err(scope::unreadable("runtime endpoint", &what)),
        };
        let credential = execute::credential(cx, files)?;
        let presence = caller.owner.as_ref().map(|owner| {
            se_host::client::presence::OwnerPresence::from_observation(owner.native_observation())
        });
        Ok(Self {
            home: cx.home.clone(),
            endpoint,
            credential,
            selections: selections.clone(),
            presence,
            options: execute::options(),
        })
    }

    /// The one bounded call. The image cache is restored here, on this thread,
    /// so the worker holds no shared state the local path needs.
    pub(super) fn run(self) -> Result<AnyOutput> {
        let bound = Deadline::from_options(&self.options)?;
        se_proc::native_ipc::restore_image_hint_at(
            &self.home,
            self.endpoint.image_sha256,
            matches!(&self.credential, ClientCredential::Machine(_))
                .then_some(&self.endpoint.epoch.owner),
            &bound.native_bound(),
        )
        .map_err(|error| {
            scope::unreadable("protected executable cache", &error.to_string()).with_cause(error)
        })?;
        crate::ipc::forward_owned(
            &self.endpoint,
            self.credential,
            AnyOp::ProjectStatus(se_core::ops::ProjectStatus {
                watch_only: cfg!(any(windows, target_os = "macos")),
                ..Default::default()
            }),
            &self.selections,
            self.presence,
            &ClientOptions {
                expected_generation: Some(self.endpoint.generation),
                timeout: bound.remaining()?,
                cancelled: Arc::clone(&bound.native_bound().cancelled),
            },
        )
    }
}

/// Human confirmation changes only explicit takeover consent and binds the
/// second request to the inventory that was shown before the answer.
pub fn forward<R: se_store::ReadStore>(
    cx: &Bootstrap,
    files: &Files,
    reader: &R,
    caller: &Caller,
    operation: AnyOp,
    selections: &CliSelections,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<AnyOutput> {
    let retry = match &operation {
        AnyOp::AgentLaunch(input) if !input.override_live => Some(input.clone()),
        _ => None,
    };
    let result = forward_once(cx, files, reader, caller, operation, selections, diagnostic);
    let (Some(mut input), Err(failure)) = (retry, &result) else {
        return result;
    };
    let se_types::Detail::LaunchConfirmationRequired(inventory) = failure.body.detail() else {
        return result;
    };
    use std::io::IsTerminal;
    if cx.json
        || !std::io::stdin().is_terminal()
        || !std::io::stderr().is_terminal()
        || !matches!(
            caller.terminal,
            se_core::admission::HumanTerminal::OutsideAgentTree
        )
    {
        return result;
    }
    diagnostic(&failure.body.message())
        .map_err(|error| scope::unreadable("launch inventory output", &error.to_string()))?;
    diagnostic("Stop these sessions and all their managed jobs, then relaunch? [y/N]")
        .map_err(|error| scope::unreadable("launch confirmation output", &error.to_string()))?;
    use std::io::{BufRead, Read};
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .take(32)
        .read_line(&mut answer)
        .map_err(|error| scope::unreadable("launch confirmation input", &error.to_string()))?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err(se_types::SeError::new(se_types::Detail::Cancelled(
            se_types::details::Cancelled {
                op: "launch confirmation".into(),
            },
        )));
    }
    input.override_live = true;
    input.force_selection = Some(se_core::ops::agent_launch::ForceSelection {
        lifecycles: inventory.lifecycles.clone(),
        sessions: inventory.sessions.clone(),
    });
    forward_once(
        cx,
        files,
        reader,
        caller,
        AnyOp::AgentLaunch(input),
        selections,
        diagnostic,
    )
}
