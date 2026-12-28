//! Registry-declared host operations never acquire a direct writer lease.
//! Bootstrap can run once before submission; the keyed call itself is never retried.
use super::{admit::Caller, execute, files::Files};
use crate::bootstrap::Bootstrap;
use se_core::{
    ops::{AnyOp, AnyOutput, CliSelections, client::CallBudget},
    registry::RuntimeNeed,
    scope,
};
use se_host::client::{
    ClientOptions,
    lease::{self, ClientCredential, Deadline},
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
    let bound = super::setup::uncommitted(Deadline::from_options(&options))?;
    let automatic = operation.meta().runtime == RuntimeNeed::HostAutoStart;
    // Automatic startup may retain a stale endpoint or launch a host daemon, so
    // only the non-automatic read-only preparation path may stamp committed: no.
    let (target, started_host) = resolve_target(
        cx,
        files,
        &bound,
        automatic,
        operation.meta().name,
        diagnostic,
    )?;
    // Bootstrap has its own se-up budget before any operation is submitted.
    // The ensuing call still gets its bounded IPC budget; a slow
    // but successful bootstrap must not leave just milliseconds for custody.
    // Forgetting rewrites the store and replaces its backups, which grows with its size.
    let bound = pre_send(
        automatic,
        started_host,
        match operation.call_budget() {
            CallBudget::Erasure => se_host::lifecycle_bound::erasure_deadline(&cx.home),
            CallBudget::Launch => Deadline::new(lease::CLIENT_LAUNCH_TIMEOUT, options.cancelled),
            CallBudget::Ordinary | CallBudget::Watch | CallBudget::MailWait(_) => {
                if automatic {
                    Deadline::from_options(&options)
                } else {
                    Ok(bound)
                }
            }
        },
    )?;
    pre_send(
        automatic,
        started_host,
        se_proc::native_ipc::restore_image_hint(
            &files.0,
            target.image_sha256,
            cx.session.is_none().then_some(&target.epoch.owner),
            &bound.native_bound(),
        )
        .map_err(cache_error),
    )?;
    let remove_all = matches!(&operation, AnyOp::ProjectRemove(input) if input.all);
    let credential = pre_send(automatic, started_host, execute::credential(cx, files))?;
    let observation = caller
        .owner
        .as_ref()
        .map(|owner| owner.native_observation());
    let options = pre_send(
        automatic,
        started_host,
        bound_options(target.generation, &bound),
    )?;
    let output = match operation {
        AnyOp::ClientWatch(i) if i.follow => cx.watch.forward(crate::ipc::watch::WatchCall {
            endpoint: &target,
            credential,
            input: i,
            selections,
            observation,
            options: &options,
            policy: crate::ipc::PreReplyPolicy::from_autostart(started_host),
        }),
        op if started_host => crate::ipc::forward_after_autostart(
            &target,
            credential,
            op,
            selections,
            observation,
            &options,
        ),
        op => crate::ipc::forward(&target, credential, op, selections, observation, &options),
    }?;
    if remove_all {
        // Stopping the host waits for its clean-close backup, which grows with the store.
        let shutdown = se_host::lifecycle_bound::shutdown_timeout(&cx.home);
        let dl = se_host::lifecycle_bound::deadline(shutdown)?;
        Ok(super::remove::complete(
            files,
            reader,
            &caller.admission,
            &target,
            output,
            &dl,
        ))
    } else {
        Ok(output)
    }
}

fn pre_send<T>(automatic: bool, started_host: bool, result: Result<T>) -> Result<T> {
    if started_host {
        result.map_err(super::setup::after_prior_write)
    } else if automatic {
        result
    } else {
        super::setup::uncommitted(result)
    }
}
fn resolve_target(
    cx: &Bootstrap,
    files: &Files,
    bound: &Deadline,
    automatic: bool,
    op_name: &str,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<(se_host::EndpointRecord, bool)> {
    if automatic {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let host = super::autostart::endpoint_status(cx, files, bound, diagnostic)?;
            Ok((host.endpoint, host.started))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (cx, files, bound, diagnostic);
            Err(SeError::new(se_types::Detail::RuntimeNotRunning(
                se_types::details::RuntimeNotRunning {
                    op: op_name.into(),
                    reason: "native automatic host startup is unavailable on this platform".into(),
                },
            )))
        }
    } else {
        let _ = (cx, bound, diagnostic);
        Ok((
            super::setup::uncommitted(running_endpoint(files, op_name))?,
            false,
        ))
    }
}
fn bound_options(generation: se_types::Generation, bound: &Deadline) -> Result<ClientOptions> {
    Ok(ClientOptions {
        expected_generation: Some(generation),
        timeout: bound.remaining()?,
        cancelled: Arc::clone(&bound.native_bound().cancelled),
    })
}

fn cache_error(error: impl std::error::Error + Send + Sync + 'static) -> SeError {
    scope::unreadable("protected executable cache", &error.to_string()).with_cause(error)
}

fn running_endpoint(files: &Files, op: &str) -> Result<se_host::EndpointRecord> {
    match execute::endpoint(files)? {
        Read::Present { value } => Ok(value),
        Read::Absent { .. } => Err(stopped(op)),
        Read::Unreadable { source, reason, .. } => Err(scope::unreadable(&source, &reason)),
        Read::Unknown { what } => Err(scope::unreadable("runtime endpoint", &what)),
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
        let op = AnyOp::ProjectStatus(se_core::ops::ProjectStatus::default());
        let endpoint = running_endpoint(files, op.meta().name)?;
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
        let owner = matches!(&self.credential, ClientCredential::Machine(_))
            .then_some(&self.endpoint.epoch.owner);
        se_proc::native_ipc::restore_image_hint_at(
            &self.home,
            self.endpoint.image_sha256,
            owner,
            &bound.native_bound(),
        )
        .map_err(cache_error)?;
        let status = AnyOp::ProjectStatus(se_core::ops::ProjectStatus {
            watch_only: cfg!(any(windows, target_os = "macos")),
            ..Default::default()
        });
        let options = bound_options(self.endpoint.generation, &bound)?;
        crate::ipc::forward_owned(
            &self.endpoint,
            self.credential,
            status,
            &self.selections,
            self.presence,
            &options,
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
    let io_err = |subject| move |e: std::io::Error| scope::unreadable(subject, &e.to_string());
    diagnostic(&failure.body.message()).map_err(io_err("launch inventory output"))?;
    diagnostic("Stop these sessions and all their managed jobs, then relaunch? [y/N]")
        .map_err(io_err("launch confirmation output"))?;
    use std::io::{BufRead, Read};
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .take(32)
        .read_line(&mut answer)
        .map_err(io_err("launch confirmation input"))?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        let detail = se_types::details::Cancelled {
            op: "launch confirmation".into(),
        };
        return Err(se_types::SeError::new(se_types::Detail::Cancelled(detail))
            .with_committed(se_types::ErrorCommitted::No));
    }
    input.override_live = true;
    input.force_selection = Some(se_core::ops::agent_launch::ForceSelection {
        lifecycles: inventory.lifecycles.clone(),
        sessions: inventory.sessions.clone(),
    });
    let op = AnyOp::AgentLaunch(input);
    forward_once(cx, files, reader, caller, op, selections, diagnostic)
}

/// Execute under the direct writer lease, naming a committed operation when
/// the store close fails after COMMIT.
pub(super) fn execute_direct(
    cx: &crate::bootstrap::Bootstrap,
    files: &super::files::Files,
    caller: &super::admit::Caller,
    selections: &se_core::ops::CliSelections,
    op: AnyOp,
    lease: super::files::DirectLease<&super::files::Files>,
) -> Result<AnyOutput> {
    use se_core::scope;
    use se_store::{DirectStore, SqliteFactory, StoreFactory, StoreOptions};
    use std::time::Duration;
    let store_options = StoreOptions {
        state_directory: cx.home.clone(),
        busy_timeout: Duration::from_millis(250),
    };
    let mut store = super::setup::uncommitted(scope::require_present(
        SqliteFactory::open_direct(&store_options, &lease)
            .map_err(|e| super::setup::uncommitted_store(&e))?,
        "initialized direct store",
        "Restore access to the initialized store in this same data home before retrying with the original --key; do not recreate or replace the store.",
    ))?;
    let base_facts = super::setup::uncommitted(super::execute::facts())?;
    let harness_prep = match &op {
        AnyOp::AgentCreate(input) => input.harness.as_deref().map(|h| (h, input.provider)),
        AnyOp::AgentConfigure(input) => input.harness.as_deref().map(|h| (h, None)),
        _ => None,
    };
    let (configuration, config_published) = if let Some((harness, provider)) = harness_prep
        && matches!(caller.admission.actor, se_store::Actor::Human(_))
        && caller.admission.session.is_none()
    {
        super::harness_setup::prepare_direct_agent_harness(cx, files, harness, provider)?
    } else {
        (cx.config.value.clone(), false)
    };
    // The same data home the host binds for its own writes.
    let kernel_result = se_core::dispatch::Kernel::new(base_facts)
        .and_then(|k| k.with_configuration(configuration));
    let kernel = (if config_published {
        kernel_result.map_err(super::setup::after_prior_write)
    } else {
        super::setup::uncommitted(kernel_result)
    })?
    .with_config_origin(cx.config.origin.label())
    .with_command_home(&cx.home);
    let operation_name = op.meta().name;
    let result = super::direct::execute(
        &mut store,
        &lease,
        super::direct::DirectCall {
            admission: &caller.admission,
            terminal: &caller.terminal,
            kernel: &kernel,
            op,
            selections,
            prior_write: config_published,
        },
    );
    let closed = store
        .close()
        .map_err(|e| se_core::store_error::store_error(&e));
    match result {
        Ok(outcome) => {
            if let Err(error) = closed {
                return Err(match &outcome {
                    super::direct::Outcome::Committed {
                        key,
                        natural_events,
                        events,
                        ..
                    } => super::direct::committed_failure(
                        operation_name,
                        key.as_ref(),
                        natural_events,
                        events,
                        error,
                    ),
                    _ => error,
                });
            }
            outcome.into_output()
        }
        Err(error) => Err(match closed {
            Ok(()) => error,
            Err(close) => error.with_cause(close),
        }),
    }
}
