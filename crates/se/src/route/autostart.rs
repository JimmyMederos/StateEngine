//! Shared finite runtime rendezvous for explicit startup, launch and native hooks.
//! No request is submitted here; authentication remains the forwarding step.
use super::{execute, files::Files};
use crate::{
    bootstrap::Bootstrap,
    config::Origin,
    runtime::host::{StartupFailure, StartupOrigin},
};
use se_host::client::lease::Deadline;
use se_proc::{NativeProcessApi, NativeProcessRuntime, RuntimeExitObservation};
use se_types::{Read, Result, SeError};
use std::time::Duration;

pub(crate) fn endpoint(
    cx: &Bootstrap,
    files: &Files,
    bound: &Deadline,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<se_host::EndpointRecord> {
    endpoint_with_origin(
        cx,
        files,
        bound,
        diagnostic,
        StartupOrigin::Automatic,
        &mut None,
    )
}

pub(super) fn endpoint_with_origin(
    cx: &Bootstrap,
    files: &Files,
    call_bound: &Deadline,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
    origin: StartupOrigin,
    endpoint_recovery: &mut Option<se_core::ops::EndpointRecovery>,
) -> Result<se_host::EndpointRecord> {
    let expected = endpoint_expected(&cx.home)?;
    let expected = expected.as_ref();
    let configuration = endpoint_configuration(cx);
    let started = std::time::Instant::now();
    let mut failure: Option<Box<StartupFailure>> = None;
    let mut abort_requested = false;
    let mut migrating: Option<Deadline> = None;
    loop {
        let bound = migrating.as_ref().unwrap_or(call_bound);
        if let Err(error) = bound.remaining() {
            return Err(endpoint_deadline_exceeded(cx, started, error, failure));
        }
        let route = match se_host::route_endpoint(&cx.home, expected) {
            Ok(route) => route,
            Err(error) => match endpoint_route_error(files, error, &mut failure) {
                Some(error) => return Err(error),
                None => {
                    pause(bound);
                    continue;
                }
            },
        };
        match route {
            se_host::EndpointRoute::Live(endpoint) => {
                if let Some(endpoint) =
                    endpoint_live_settled(&mut failure, &mut abort_requested, endpoint, bound)?
                {
                    return Ok(endpoint);
                }
            }
            se_host::EndpointRoute::Start { recovery } => {
                if recovery.is_some() {
                    *endpoint_recovery = recovery;
                }
                if let Some(failed) = failure {
                    // There is no winner holding the exclusive lease. Preserve
                    // the actual failed attempt rather than spawning repeatedly.
                    let error = SeError {
                        body: failed.error.body.clone(),
                        cause: None,
                    };
                    return Err(retain(error, Some(failed)));
                }
                let machine = super::identity::require_machine(files)?;
                // Explicit callers size their own bound. An automatic start is the
                // only point a command pays for the migration probe.
                if origin == StartupOrigin::Automatic && migrating.is_none() {
                    migrating = Some(migration_bound(bound, &cx.home)?);
                }
                let bound = migrating.as_ref().unwrap_or(call_bound);
                let attempt = endpoint_start(&cx.home, &configuration, machine, origin, bound);
                match attempt {
                    Ok(started) => {
                        report_started(
                            &started,
                            &cx.home,
                            endpoint_recovery.as_ref(),
                            origin,
                            bound,
                            diagnostic,
                        )?;
                        return Ok(started.endpoint);
                    }
                    Err(failed) => failure = Some(failed),
                }
            }
        }
    }
}
/// The rest of `bound` plus the pre-migration backup allowance, keeping its
/// cancellation and the lifecycle cap.
fn migration_bound(bound: &Deadline, home: &std::path::Path) -> Result<Deadline> {
    Deadline::from_lifecycle_options(&se_host::client::ClientOptions {
        expected_generation: None,
        timeout: bound.remaining()? + se_store::migration_allowance(home),
        cancelled: bound.cancelled(),
    })
}
#[cfg(unix)]
fn endpoint_expected(home: &std::path::Path) -> Result<Option<se_host::IpcEndpoint>> {
    let expected = se_host::IpcEndpoint::UnixSocket(se_types::NativePath::from_local(
        crate::config::unix_socket_paths()?
            .expected_path(home)
            .map_err(|error| {
                se_core::scope::unreadable("expected runtime socket", &error.to_string())
                    .with_cause(error)
            })?,
    )?);
    Ok(Some(expected))
}
#[cfg(windows)]
fn endpoint_expected(_home: &std::path::Path) -> Result<Option<se_host::IpcEndpoint>> {
    Ok(None)
}
fn endpoint_configuration(cx: &Bootstrap) -> std::path::PathBuf {
    match &cx.config.origin {
        Origin::File(path) => path.clone(),
        Origin::BuiltIn => cx.home.join("config.toml"),
    }
}
fn endpoint_deadline_exceeded(
    cx: &Bootstrap,
    started: std::time::Instant,
    error: SeError,
    failure: Option<Box<StartupFailure>>,
) -> SeError {
    let pending = SeError::new(se_types::Detail::RuntimeStartPending(
        se_types::details::RuntimeStartPending {
            waited_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
        },
    ))
    .with_cause(error);
    if let Some(failed) = failure {
        // Its public refusal already names the failed native phase and
        // startup log. Retaining it only as an internal cause hides both.
        let original = SeError {
            body: failed.error.body.clone(),
            cause: None,
        };
        return retain(original, Some(failed));
    }
    crate::runtime::host::startup_log::pending(
        &cx.home,
        pending,
        "the current runtime.lock holder to publish endpoint.json or release its lease; this request has not started a runtime child",
    )
}
fn endpoint_route_error(
    files: &Files,
    error: SeError,
    failure: &mut Option<Box<StartupFailure>>,
) -> Option<SeError> {
    // A held lease with no publication is a concurrent bootstrap
    // or writer. A malformed/mismatched present record still refuses.
    let unpublished = if error.code() == se_types::Code::StateConflict {
        match execute::endpoint(files) {
            Ok(Read::Absent { .. }) => true,
            Ok(_) => false,
            Err(read_error) => return Some(retain(read_error, failure.take())),
        }
    } else {
        false
    };
    if unpublished {
        return None;
    }
    Some(retain(error, failure.take()))
}
fn endpoint_live_settled(
    failure: &mut Option<Box<StartupFailure>>,
    abort_requested: &mut bool,
    endpoint: se_host::EndpointRecord,
    bound: &Deadline,
) -> Result<Option<se_host::EndpointRecord>> {
    if failure
        .as_ref()
        .and_then(|failed| failed.child.as_ref())
        .and_then(|child| child.identity())
        .is_some_and(|identity| identity.pid.0 == endpoint.epoch.owner.fields().pid.get())
    {
        // Our own published-but-unconfirmed owner is not a winning
        // competitor. Keep its exact child/commit state for recovery.
        if let Some(failed) = failure.take() {
            let error = SeError {
                body: failed.error.body.clone(),
                cause: None,
            };
            return Err(retain(error, Some(failed)));
        }
    }
    match settle(failure, abort_requested) {
        Ok(true) => Ok(Some(endpoint)),
        Ok(false) => {
            pause(bound);
            Ok(None)
        }
        Err(error) => Err(retain(error, failure.take())),
    }
}
fn endpoint_start(
    home: &std::path::Path,
    configuration: &std::path::Path,
    machine: se_types::MachineId,
    origin: StartupOrigin,
    bound: &Deadline,
) -> std::result::Result<crate::runtime::host::StartedHost, Box<StartupFailure>> {
    match origin {
        StartupOrigin::Explicit => crate::runtime::host::start(home, configuration, machine, bound),
        StartupOrigin::Automatic => {
            crate::runtime::host::start_with_origin(home, configuration, machine, origin, bound)
        }
    }
}
fn report_started(
    started: &crate::runtime::host::StartedHost,
    home: &std::path::Path,
    recovery: Option<&se_core::ops::EndpointRecovery>,
    origin: StartupOrigin,
    bound: &Deadline,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<()> {
    if let Read::Present { value } = &started.detachment_record
        && let Some(notice) = value.launch_notice(home)
    {
        diagnostic(&notice).map_err(|error| {
            se_core::scope::unreadable("host lifetime diagnostic", &error.to_string())
                .with_cause(error)
        })?;
    }
    if matches!(origin, StartupOrigin::Explicit) {
        super::process::from_identity(&started.ready.identity, bound)?;
    }
    if matches!(origin, StartupOrigin::Automatic)
        && let Some(recovery) = recovery
    {
        diagnostic(&format!(
            "Retained stale runtime endpoint {} as {}",
            recovery.original.to_local()?.display(),
            recovery.retained.to_local()?.display()
        ))
        .map_err(|error| {
            se_core::scope::unreadable("automatic host startup diagnostic", &error.to_string())
                .with_cause(error)
        })?;
    }
    if matches!(origin, StartupOrigin::Explicit)
        && !matches!(started.detachment_record, Read::Present { .. })
    {
        let reason = match &started.detachment_record {
            Read::Absent { checked } => checked.clone(),
            Read::Unreadable { source, reason, .. } => format!("{source}: {reason}"),
            Read::Unknown { what } => what.clone(),
            Read::Present { .. } => String::new(),
        };
        diagnostic(&format!(
            "Host is running; its protected detachment observation needs retry: {reason}"
        ))
        .map_err(|error| {
            se_core::scope::unreadable("startup diagnostic", &error.to_string()).with_cause(error)
        })?;
    }
    Ok(())
}
fn pause(bound: &Deadline) {
    std::thread::park_timeout(
        bound
            .at()
            .saturating_duration_since(std::time::Instant::now())
            .min(Duration::from_millis(10)),
    );
}
fn settle(failure: &mut Option<Box<StartupFailure>>, abort_requested: &mut bool) -> Result<bool> {
    let Some(child) = failure.as_mut().and_then(|failure| failure.child.as_mut()) else {
        return Ok(true);
    };
    // A distinct winner owns the home's exclusive lease. Revoke only our
    // retained uncommitted bootstrap child; an ambiguous commit stays pinned.
    if !child.commit_pending() && !*abort_requested {
        NativeProcessRuntime::abort_runtime(child).map_err(|error| {
            se_core::scope::unreadable("competing startup cancellation", &format!("{error:?}"))
        })?;
        *abort_requested = true;
    }
    match NativeProcessRuntime::witness_runtime(child).map_err(|error| {
        se_core::scope::unreadable("competing startup child", &format!("{error:?}"))
    })? {
        RuntimeExitObservation::Pending { .. } => Ok(false),
        RuntimeExitObservation::Exited(witness) => {
            NativeProcessRuntime::release_runtime(child, &witness).map_err(|error| {
                se_core::scope::unreadable("competing startup child release", &format!("{error:?}"))
            })?;
            if let Some(failure) = failure {
                failure.child = None;
            }
            Ok(true)
        }
    }
}
fn retain(error: SeError, failure: Option<Box<StartupFailure>>) -> SeError {
    match failure {
        Some(failure) => error.with_cause(RetainedStartup(failure)),
        None => error,
    }
}
#[derive(Debug)]
struct RetainedStartup(Box<StartupFailure>);
impl std::fmt::Display for RetainedStartup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.error.fmt(f)
    }
}
impl std::error::Error for RetainedStartup {}
