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
    endpoint_status(cx, files, bound, diagnostic).map(|host| host.endpoint)
}

pub(crate) fn endpoint_status(
    cx: &Bootstrap,
    files: &Files,
    bound: &Deadline,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<RunningHost> {
    endpoint_with_origin(
        cx,
        files,
        bound,
        diagnostic,
        StartupOrigin::Automatic,
        &mut None,
    )
}

/// The host owns runtime.lock for its whole lifetime. This separate lock
/// orders automatic bootstraps with the complete stop, including a cold
/// recovery host started by down itself. Explicit up remains independent.
pub(super) fn exclude_starts(files: &Files) -> Result<std::fs::File> {
    transition(files, Transition::Stop)
}

enum Transition {
    AutomaticStart,
    Stop,
}

fn transition(files: &Files, action: Transition) -> Result<std::fs::File> {
    use std::fs::TryLockError;
    use std::time::Instant;

    let file = super::files::lock_file(files, "runtime-start.lock")
        .map_err(|e| se_core::store_error::store_error(&e))?;
    let until = Instant::now() + se_host::DEFAULT_ROUTE_WAIT;
    let mut pause = se_types::Backoff::new(Duration::from_millis(2), Duration::from_millis(50));
    let reason = loop {
        let locked = match action {
            Transition::Stop => file.try_lock(),
            Transition::AutomaticStart => file.try_lock_shared(),
        };
        match locked {
            Ok(()) => return Ok(file),
            Err(TryLockError::Error(error)) => {
                return Err(
                    se_core::scope::unreadable("host lifecycle lock", &error.to_string())
                        .with_cause(error),
                );
            }
            Err(TryLockError::WouldBlock) => match action {
                Transition::AutomaticStart => {
                    break "The host is stopping. Automatic startup was withheld.";
                }
                Transition::Stop if Instant::now() < until => std::thread::sleep(pause.failed()),
                Transition::Stop => break "Another host start or stop is still in progress.",
            },
        }
    };
    Err(SeError::new(se_types::Detail::StateConflict(se_types::details::StateConflict {
        subject: "host lifecycle".into(),
        reason: reason.into(),
        next_step: "Wait for the current host operation to finish, then retry the command with its original key.".into(),
    })).with_committed(se_types::ErrorCommitted::No))
}

/// A live host, and whether this request is the one that started it.
pub(crate) struct RunningHost {
    pub endpoint: se_host::EndpointRecord,
    pub started: bool,
}

pub(super) fn endpoint_with_origin(
    cx: &Bootstrap,
    files: &Files,
    call_bound: &Deadline,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
    origin: StartupOrigin,
    endpoint_recovery: &mut Option<se_core::ops::EndpointRecovery>,
) -> Result<RunningHost> {
    let expected = endpoint_expected(&cx.home)?;
    let expected = expected.as_ref();
    let configuration = endpoint_configuration(cx);
    let started = std::time::Instant::now();
    let mut failure: Option<Box<StartupFailure>> = None;
    let mut abort_requested = false;
    let mut start_guard = None;
    let mut migrating: Option<Deadline> = None;
    loop {
        let bound = migrating.as_ref().unwrap_or(call_bound);
        if let Err(error) = bound.remaining() {
            return Err(endpoint_deadline_exceeded(cx, started, error, failure));
        }
        let route = match se_host::route_endpoint_within(&cx.home, expected, Duration::ZERO) {
            Ok(route) => route,
            Err(error) => match endpoint_route_error(files, error, &mut failure) {
                Some(error) => return Err(error),
                None => {
                    if origin == StartupOrigin::Automatic && start_guard.is_none() {
                        start_guard = Some(transition(files, Transition::AutomaticStart)?);
                    }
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
                    return Ok(RunningHost {
                        endpoint,
                        started: false,
                    });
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
                if origin == StartupOrigin::Automatic {
                    // A live host needs no start permission. Re-route after
                    // acquiring it, as another starter may have won.
                    if start_guard.is_none() {
                        start_guard = Some(transition(files, Transition::AutomaticStart)?);
                        continue;
                    }
                    refuse_inside_agent_job(cx)?;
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
                        return Ok(RunningHost {
                            endpoint: started.endpoint,
                            started: true,
                        });
                    }
                    Err(failed) => failure = Some(failed),
                }
            }
        }
    }
}
/// Windows managed jobs forbid breakaway, so a host started automatically
/// from inside an agent tree could not leave that agent's job: it would run,
/// and be killed, as part of the agent. Refuse before any child exists and
/// name the owner's explicit start. Elsewhere a started host detaches from
/// the caller, and an enclosing non-StateEngine job (an IDE or CI runner) is
/// no agent tree, so both still start automatically.
#[cfg(windows)]
fn refuse_inside_agent_job(cx: &Bootstrap) -> Result<()> {
    let at = se_core::ops::receipt::timestamp(super::execute::now_us()?)?;
    let observed = match super::setup::inspect(&cx.home, at)? {
        super::setup::Setup::Absent(_) => super::owner::without_store(&cx.home)?,
        super::setup::Setup::Present(reader) => {
            let files = Files::open(&cx.home).map_err(|e| se_core::store_error::store_error(&e))?;
            super::owner::from_inventory(&super::owner::inventory(&reader, &files)?)?
        }
    };
    inside_agent_job(observed.native_observation().agent_trees())
}
/// The refusal for an automatic start whose caller matched any agent tree.
#[cfg(any(windows, test))]
fn inside_agent_job(trees: &[se_proc::AgentTreeMatch]) -> Result<()> {
    // The shared precedence (`AgentTreeRelation`): definite membership is
    // stated as such; a vanished persistent job alone is stated as unproved.
    let text = match se_proc::AgentTreeRelation::of(trees) {
        se_proc::AgentTreeRelation::Outside => return Ok(()),
        se_proc::AgentTreeRelation::Witnessed(_) => {
            "No StateEngine host is running, and this process is inside a StateEngine-managed agent's Windows job, which forbids breaking away: a host started here would run and stop as part of that agent. The owner starts the host from their own terminal with `se up`."
        }
        se_proc::AgentTreeRelation::UnobservablePersistentJob(_) => {
            "No StateEngine host is running, and this process runs inside a Windows job while a recorded agent's persistent job can no longer be observed, so it may be inside that agent's job and a host started here could run and stop as part of it. The owner starts the host with `se up` from a process outside every Windows job, for example a Command Prompt opened from the Run dialog (Win+R, then cmd)."
        }
    };
    let mut refusal = SeError::new(se_types::Detail::OwnerRequired(
        se_types::details::OwnerRequired {
            op: "automatic host start".into(),
        },
    ));
    refusal.body = refusal.body.with_remedy(se_types::Remedy {
        text: text.into(),
        command: None,
    });
    Err(refusal)
}
#[cfg(not(windows))]
fn refuse_inside_agent_job(_cx: &Bootstrap) -> Result<()> {
    Ok(())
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
pub(super) fn endpoint_expected(home: &std::path::Path) -> Result<Option<se_host::IpcEndpoint>> {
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
pub(super) fn endpoint_expected(_home: &std::path::Path) -> Result<Option<se_host::IpcEndpoint>> {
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
    // A held lease with no publication is a concurrent bootstrap or writer.
    // If endpoint.json appeared right after the zero-wait probe, loop to pick
    // it up; a malformed/mismatched present record still refuses.
    let retryable_unpublished = matches!(
        error.body.detail(),
        se_types::Detail::StateConflict(conflict)
            if conflict.reason.contains("no endpoint is published")
    );
    if retryable_unpublished {
        match execute::endpoint(files) {
            Ok(Read::Absent { .. } | Read::Present { .. }) => return None,
            Ok(Read::Unreadable { .. } | Read::Unknown { .. }) => (),
            Err(read_error) => return Some(retain(read_error, failure.take())),
        }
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
        StartupOrigin::Explicit(se_store::MigrationPolicy::Upgrade) => {
            crate::runtime::host::start(home, configuration, machine, bound)
        }
        StartupOrigin::Explicit(se_store::MigrationPolicy::Refuse) | StartupOrigin::Automatic => {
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
    if matches!(origin, StartupOrigin::Explicit(_)) {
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
    if matches!(origin, StartupOrigin::Explicit(_))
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

#[cfg(test)]
mod tests {
    use se_proc::{AgentTreeBasis, AgentTreeMatch};

    /// Every agent-tree relation, including an unobservable persistent job,
    /// refuses an automatic start and names the owner's `se up`; no relation
    /// lets an IDE or CI job start the host as before.
    #[test]
    fn an_automatic_start_inside_any_agent_tree_names_se_up() {
        let remedy = |trees: &[AgentTreeMatch]| {
            super::inside_agent_job(trees)
                .err()
                .and_then(|error| error.body.remedy(&se_types::RenderCx::default()).ok())
                .map(|remedy| remedy.text)
                .unwrap_or_default()
        };
        let vanished = AgentTreeMatch {
            record_index: 0,
            basis: AgentTreeBasis::VanishedPersistentJob,
        };
        let witnessed = AgentTreeMatch {
            record_index: 1,
            basis: AgentTreeBasis::WindowsJob,
        };
        assert!(super::inside_agent_job(&[]).is_ok());
        let alone = remedy(std::slice::from_ref(&vanished));
        assert!(alone.contains("`se up`") && alone.contains("can no longer be observed"));
        for trees in [vec![witnessed.clone()], vec![vanished, witnessed]] {
            let definite = remedy(&trees);
            assert!(
                definite.contains("`se up`") && definite.contains("managed agent's Windows job"),
                "{trees:?}: {definite}"
            );
        }
    }

    #[test]
    fn acquire_setup_returns_none_promptly_when_endpoint_appears_mid_wait()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::route::files::{DirectLease, Files, setup_lock};
        use std::{
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::{Duration, Instant},
        };

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "se-files-lease-midwait-{}-{nonce}",
            std::process::id()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(&dir)?;

        let files = Files::create(&dir)?;
        let held = setup_lock(&files)?.ok_or("expected initial setup_lock")?;
        let done = Arc::new(AtomicBool::new(false));
        let done_bg = Arc::clone(&done);
        let endpoint = dir.join("endpoint.json");
        let bg = std::thread::spawn(move || -> std::result::Result<(), String> {
            std::thread::sleep(Duration::from_millis(80));
            std::fs::write(&endpoint, b"{}").map_err(|e| e.to_string())?;
            let limit = Instant::now() + Duration::from_secs(5);
            while !done_bg.load(Ordering::Acquire) && Instant::now() < limit {
                std::thread::sleep(Duration::from_millis(10));
            }
            drop(held);
            Ok(())
        });

        let started = Instant::now();
        let identity = se_store::LeaseIdentity {
            store: None,
            generation: 1,
            mode: se_store::LeaseMode::DirectClient,
        };
        let got = DirectLease::acquire_setup(files, identity)?;
        let elapsed = started.elapsed();
        done.store(true, Ordering::Release);
        bg.join().map_err(|_| "lock holder panicked")??;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            got.is_none(),
            "expected Ok(None) once endpoint.json appeared"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "acquire_setup waited too long after endpoint.json appeared: {elapsed:?}"
        );
        Ok(())
    }

    #[test]
    fn acquire_within_honors_short_wait_when_locked_without_endpoint()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::route::files::{DirectLease, Files, setup_lock};
        use std::time::{Duration, Instant};

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "se-files-lease-shortwait-{}-{nonce}",
            std::process::id()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(&dir)?;

        let files = Files::create(&dir)?;
        let held = setup_lock(&files)?.ok_or("expected initial setup_lock")?;
        let started = Instant::now();
        let identity = se_store::LeaseIdentity {
            store: None,
            generation: 1,
            mode: se_store::LeaseMode::DirectClient,
        };
        let got = DirectLease::acquire_within(
            files,
            &dir.join("runtime.lock"),
            identity,
            Duration::from_millis(50),
        )?;
        let elapsed = started.elapsed();
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(got.is_none());
        assert!(
            elapsed < Duration::from_secs(1),
            "acquire_within(50ms) waited too long: {elapsed:?}"
        );
        Ok(())
    }
}
