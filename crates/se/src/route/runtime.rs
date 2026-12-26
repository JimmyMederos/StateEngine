//! Explicit host control through the native bootstrap and authenticated fixed
//! stop protocol. No connection failure permits a direct-write fallback.
use super::{admit::Caller, execute, files::Files};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use super::{process, status};
use crate::bootstrap::Bootstrap;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use crate::config::Origin;
use se_core::{ops::*, scope};
use se_host::client::{
    BlockingIpcClient,
    lease::{Deadline, StopRequest},
};
use se_types::{Result, SeError};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use std::num::NonZeroU32;
#[path = "runtime/already_down.rs"]
mod already_down;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "runtime/completion.rs"]
mod completion;
#[path = "runtime/conditional.rs"]
mod conditional;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "runtime/discovery.rs"]
mod discovery;
#[path = "runtime/stops.rs"]
mod stops;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn up(
    cx: &Bootstrap,
    files: &Files,
    caller: &Caller,
    _input: RuntimeUp,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<AnyOutput> {
    if caller.owner.is_none() {
        return Err(SeError::invalid("runtime owner", "native owner authority"));
    }
    let mut options = execute::options();
    // A pending schema migration backs the store up before the host is ready.
    options.timeout = se_host::lifecycle_bound::startup_timeout(options.timeout, &cx.home);
    let bound = Deadline::from_lifecycle_options(&options)?;
    let Rendezvoused {
        endpoint,
        endpoint_recovery,
        process,
        started,
    } = rendezvous(cx, files, &mut options, &bound, diagnostic)?;
    #[cfg(feature = "remote")]
    if let Some(notice) = se_host::remote::startup_notice(files, &cx.home)? {
        diagnostic(&notice).map_err(|error| {
            scope::unreadable(
                "remote access security notice",
                "The host started, but its remote device invalidation notice could not be printed",
            )
            .with_cause(error)
        })?;
    }
    Ok(RuntimeStart {
        state: "running".into(),
        process,
        generation: endpoint.generation.get(),
        endpoint: status::endpoint_name(&endpoint)?,
        started,
        endpoint_recovery,
    }
    .into())
}
/// One request owns the latest retention receipt, including a failed startup's
/// receipt. Merge it before inspecting the result so every exit reports it.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
struct Rendezvous {
    recovery: Option<se_core::ops::EndpointRecovery>,
    /// Whether any attempt of this request started a host.
    started: bool,
}
/// The authenticated host `se up` reports.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
struct Rendezvoused {
    endpoint: se_host::EndpointRecord,
    endpoint_recovery: Option<se_core::ops::EndpointRecovery>,
    process: ProcessView,
    started: bool,
}
/// Preserve the failed phase before rendering retention as `state-conflict`.
/// Startup and deadline failures cannot authorize another bootstrap.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
enum Phase {
    /// `autostart` could not route or start: it already decided what to do.
    Startup(SeError),
    /// The request clock ran out after retention.
    Deadline(SeError),
    /// Credential and process-observation failures are not endpoint failures.
    Authentication { error: SeError, unreachable: bool },
}
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl Rendezvous {
    fn new() -> Self {
        Self {
            recovery: None,
            started: false,
        }
    }
    /// Route and authenticate, absorbing a receipt before any error is read.
    fn attempt(
        &mut self,
        cx: &Bootstrap,
        files: &Files,
        options: &mut se_host::client::ClientOptions,
        bound: &Deadline,
        diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
    ) -> std::result::Result<(se_host::EndpointRecord, ProcessView), Phase> {
        let mut routed = None;
        let endpoint = super::autostart::endpoint_with_origin(
            cx,
            files,
            bound,
            diagnostic,
            crate::runtime::host::StartupOrigin::Explicit,
            &mut routed,
        );
        // Merged before the error is read: the failed attempt may be the one that
        // retained the record.
        if routed.is_some() {
            self.recovery = routed;
        }
        let super::autostart::RunningHost { endpoint, started } =
            endpoint.map_err(Phase::Startup)?;
        self.started |= started;
        options.timeout = bound.remaining().map_err(Phase::Deadline)?;
        let process =
            discovery::authenticate(cx, files, &endpoint, options, bound).map_err(|error| {
                // Read before rendering: rendering replaces the code with
                // `state-conflict`, and only the endpoint-unreachable cause may
                // authorize a retry.
                let unreachable = discovery::endpoint_unreachable(&error);
                Phase::Authentication { error, unreachable }
            })?;
        Ok((endpoint, process))
    }
    /// Render any phase from the one receipt this request owns.
    fn refuse(&self, cx: &Bootstrap, phase: Phase) -> SeError {
        let error = match phase {
            Phase::Startup(error) | Phase::Deadline(error) => error,
            Phase::Authentication { error, .. } => error,
        };
        discovery::after_recovery(cx, self.recovery.as_ref(), error)
    }
}
/// Retry one unreachable endpoint only after its host releases the lease.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn rendezvous(
    cx: &Bootstrap,
    files: &Files,
    options: &mut se_host::client::ClientOptions,
    bound: &Deadline,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<Rendezvoused> {
    let mut rendezvous = Rendezvous::new();
    let first = rendezvous.attempt(cx, files, options, bound, diagnostic);
    let (endpoint, process) = match first {
        Ok(value) => value,
        // Every phase other than a refused authentication is final as it stands.
        Err(phase @ (Phase::Startup(_) | Phase::Deadline(_))) => {
            return Err(rendezvous.refuse(cx, phase));
        }
        Err(Phase::Authentication {
            error: refusal,
            unreachable: true,
        }) => {
            let wait = match bound.remaining() {
                Ok(remaining) => remaining.min(se_host::DEFAULT_ROUTE_WAIT),
                Err(error) => return Err(rendezvous.refuse(cx, Phase::Deadline(error))),
            };
            match discovery::route_within(cx, wait) {
                // A held lease is a live host that answered nothing: the original
                // refusal names what to do, and retrying would report a second
                // failure as if it were the first.
                Ok(se_host::EndpointRoute::Live(_)) => {
                    return Err(rendezvous.refuse(
                        cx,
                        Phase::Authentication {
                            error: refusal,
                            unreachable: true,
                        },
                    ));
                }
                Ok(se_host::EndpointRoute::Start { recovery }) => {
                    if recovery.is_some() {
                        rendezvous.recovery = recovery;
                    }
                }
                Err(error) => return Err(rendezvous.refuse(cx, Phase::Startup(error))),
            }
            rendezvous
                .attempt(cx, files, options, bound, diagnostic)
                .map_err(|phase| rendezvous.refuse(cx, phase))?
        }
        // An authentication call that failed for any other reason (credential
        // preparation, process observation) is not a refusal from the endpoint
        // and must not retain or start anything.
        Err(
            phase @ Phase::Authentication {
                unreachable: false, ..
            },
        ) => {
            return Err(rendezvous.refuse(cx, phase));
        }
    };
    Ok(Rendezvoused {
        endpoint,
        endpoint_recovery: rendezvous.recovery,
        process,
        started: rendezvous.started,
    })
}
/// The public CLI keeps its original process as the sole standalone host.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn foreground(
    cx: &Bootstrap,
    ready: &mut (dyn FnMut(AnyOutput) -> Result<()> + Send),
) -> Result<u8> {
    let setup = super::setup::inspect_phase(&cx.home, None)?;
    let super::setup::Setup::Present((files, (reader, mut phase))) = setup else {
        return Err(super::setup::required(cx));
    };
    let admitted = super::admit::observe(cx, &mut phase, &files);
    let closed = phase
        .close()
        .map_err(|error| se_core::store_error::store_error(&error));
    let caller = match (admitted, closed) {
        (Ok(caller), Ok(())) => caller,
        (Err(error), Ok(())) | (Ok(_), Err(error)) => return Err(error),
        (Err(error), Err(close)) => return Err(error.with_cause(close)),
    };
    if caller.owner.is_none() {
        return Err(SeError::invalid("runtime owner", "native owner authority"));
    }
    let machine = super::identity::require_machine(&files)?;
    let recovery = match discovery::route(cx)? {
        se_host::EndpointRoute::Live(endpoint) => {
            let options = execute::options();
            let bound = Deadline::from_options(&options)?;
            let process = discovery::authenticate(cx, &files, &endpoint, &options, &bound)?;
            return Err(SeError::new(se_types::Detail::StateConflict(
                se_types::details::StateConflict {
                    subject: "foreground host".into(),
                    reason: format!("A StateEngine host is already running for this home (PID {}).", process.pid),
                    next_step: "Run se status with the same --home to inspect and use the existing host, or se down before starting a foreground host.".into(),
                },
            ))
            .with_committed(se_types::ErrorCommitted::No));
        }
        se_host::EndpointRoute::Start { recovery } => recovery,
    };
    let configuration = match &cx.config.origin {
        Origin::File(path) => path.clone(),
        Origin::BuiltIn => cx.home.join("config.toml"),
    };
    drop(reader);
    drop(files);
    crate::runtime::host::foreground(cx.home.clone(), configuration, machine, &mut |listener| {
        let endpoint = listener.endpoint();
        let bound = Deadline::from_options(&execute::options())?;
        ready(
            RuntimeStart {
                state: "running".into(),
                process: process::observe(endpoint, &bound)?,
                generation: endpoint.generation.get(),
                endpoint: status::endpoint_name(endpoint)?,
                started: true,
                endpoint_recovery: listener
                    .endpoint_recovery()
                    .cloned()
                    .or_else(|| recovery.clone()),
            }
            .into(),
        )
    })
    .map_err(|error| discovery::after_recovery(cx, recovery.as_ref(), error))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn up(
    _cx: &Bootstrap,
    _files: &Files,
    _caller: &Caller,
    _input: RuntimeUp,
    _diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<AnyOutput> {
    Err(SeError::new(se_types::Detail::FeatureUnavailable(
        se_types::details::FeatureUnavailable {
            subject: "detached runtime startup".into(),
            reason: "this build implements detached host and process supervision only on Linux, macOS and Windows".into(),
            next_step: "Use a Linux, macOS or Windows installation for se up and hosted agent work".into(),
        },
    )))
}

pub fn down<R: se_store::ReadStore>(
    cx: &Bootstrap,
    files: &Files,
    reader: &R,
    input: RuntimeDown,
    recover_cold: bool,
) -> Result<AnyOutput> {
    let options = execute::options();
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        // Connection failure is not authority. Startup's protected native lease
        // distinguishes a live owner from an obsolete routing record first.
        match discovery::route(cx)? {
            se_host::EndpointRoute::Live(endpoint) => {
                // Stop waits for the clean-close backup, which grows with the store.
                let mut options = options;
                options.timeout = se_host::lifecycle_bound::shutdown_timeout(&cx.home);
                down_live(files, reader, &endpoint, input, options)
            }
            se_host::EndpointRoute::Start { recovery } => {
                // The recovery host may migrate, then stops with a clean close: both
                // allowances share one clock, still capped at the 300 s lifecycle limit.
                let mut options = options;
                options.timeout = se_host::lifecycle_bound::shutdown_timeout(&cx.home)
                    + se_store::migration_allowance(&cx.home);
                let bound = Deadline::from_lifecycle_options(&options)?;
                let auxiliary =
                    se_host::LaunchCoordinator::grapt_recovery_required(&cx.home, &bound);
                let observed = already_down::observe(files, reader, &options).and_then(|closed| {
                    if let Some(output) = closed
                        && matches!(&auxiliary, Ok(false))
                    {
                        return Ok(output);
                    }
                    if !recover_cold {
                        return Err(scope::unreadable(
                            "already-down native custody",
                            &format!("Unresolved owned process or session cleanup, including private services, remains in this home{}. Run se down with this same --home to reconcile the retained custody, then retry se uninstall; this uninstall has not started a recovery host or changed durable history.", auxiliary.as_ref().err().map(|error| format!(": {error}")).unwrap_or_default()),
                        ));
                    }
                    if input.is_conditional() {
                        return Err(conditional::unresolved(auxiliary.as_ref().err()));
                    }
                    // A failed launch can leave exact cleanup debt after its
                    // host exits. Reuse startup's native reconciliation, then
                    // the authenticated stop protocol within this one clock.
                    let endpoint = super::autostart::endpoint_with_origin(
                        cx,
                        files,
                        &bound,
                        &mut |message| {
                            use std::io::Write;
                            writeln!(std::io::stderr().lock(), "{message}")
                        },
                        crate::runtime::host::StartupOrigin::Explicit,
                        &mut None,
                    )?
                    .endpoint;
                    let mut options = options;
                    options.timeout = bound.remaining()?;
                    down_live(files, reader, &endpoint, input, options)
                });
                match (observed, recovery) {
                    (Ok(AnyOutput::RuntimeDown(mut report)), Some(retained)) => {
                        report.value.witness.detail.get_or_insert_default().push_str(&format!(
                            " Retained stale endpoint {} as {}; no connection was made to its recorded address.",
                            retained.original.to_local()?.display(), retained.retained.to_local()?.display(),
                        ));
                        Ok(AnyOutput::RuntimeDown(report))
                    }
                    (Err(error), Some(retained)) => Err(SeError::new(se_types::Detail::StateConflict(
                        se_types::details::StateConflict {
                            subject: cx.home.display().to_string(),
                            reason: format!("Retained stale endpoint {} as {}, but shutdown remains unproved: {error}",
                                retained.original.to_local()?.display(), retained.retained.to_local()?.display()),
                            next_step: "Keep the retained record and run se status with this same --home; resolve the named custody before retrying se down.".into(),
                        }
                    )).with_cause(error)),
                    (result, _) => result,
                }
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (cx, recover_cold);
        let observed = execute::endpoint(files)?;
        if matches!(observed, se_types::Read::Absent { .. }) {
            return already_down::observe(files, reader, &options)?.ok_or_else(|| scope::unreadable(
                "already-down native custody",
                "Native cleanup remains unresolved; this platform cannot start its recovery host. Preserve the original home and use a supported native reconciliation route.",
            ));
        }
        let endpoint = scope::require_present(
            observed,
            "a live authenticated runtime endpoint for graceful down",
            "Run se status for this same data home and verify its recorded host; endpoint absence alone does not prove the host stopped.",
        )?;
        down_live(files, reader, &endpoint, input, options)
    }
}
fn down_live<R: se_store::ReadStore>(
    files: &Files,
    reader: &R,
    endpoint: &se_host::EndpointRecord,
    input: RuntimeDown,
    options: se_host::client::ClientOptions,
) -> Result<AnyOutput> {
    // Retain a bounded inventory before sending stop: loss of the control
    // channel must not discard the identities that may still own providers.
    let bound = se_host::client::lease::Deadline::from_lifecycle_options(&options)?;
    conditional::admit(files, endpoint, &input, &options)?;
    let conditional = input.is_conditional();
    let mut budget = super::owner::budget()?;
    budget.deadline = budget.deadline.min(bound.remaining()?);
    let inventory = reader.owner_guard(files, budget);
    let mut options = options;
    options.timeout = bound.remaining()?;
    down_endpoint(files, endpoint, input, &options).map_err(|mut error| {
        // The host answered: it is still running, with its reason and next step.
        if conditional && error.code() == se_types::Code::StateConflict {
            return error;
        }
        let identities = match &inventory {
            Ok(inventory) => inventory.processes.iter().map(|process| {
                format!("project {} principal {:?} session {:?} lifecycle {}", process.project,
                    process.identity.principal, process.identity.session, process.identity.record)
            }).collect::<Vec<_>>().join("; "),
            Err(error) => format!("pre-stop native inventory unreadable: {error}"),
        };
        let projects = inventory.as_ref().map(|value| value.processes.iter().map(|process| process.project.clone()).collect()).unwrap_or_default();
        error.body = error.body.with_remedy(se_types::Remedy {
            text: format!("No final stop result was received. Exit remains unproved for the pre-stop inventory: {identities}. Concurrent starts may add obligations; reread this home's status. {}", retry_cleanup(files, projects)),
            command: Some(se_types::Cmd::Manual),
        });
        error
    })
}
pub(super) fn down_endpoint(
    files: &Files,
    endpoint: &se_host::EndpointRecord,
    input: RuntimeDown,
    options: &se_host::client::ClientOptions,
) -> Result<AnyOutput> {
    use se_host::client::endpoint::RuntimeStopOutcome;
    let bound = Deadline::from_lifecycle_options(options)?;
    se_proc::native_ipc::restore_image_cache(
        files.0.root(),
        endpoint.image_sha256,
        &bound.native_bound(),
    )
    .map_err(|error| scope::unreadable("protected executable cache", &error.to_string()))?;
    let mut options = se_host::client::ClientOptions {
        expected_generation: options.expected_generation,
        timeout: options.timeout,
        cancelled: options.cancelled.clone(),
    };
    let now = execute::now_us()?;
    let deadline = now
        .checked_add(
            i64::try_from(bound.remaining()?.as_micros())
                .map_err(|_| SeError::invalid("stop deadline", "representable microseconds"))?,
        )
        .ok_or_else(|| SeError::invalid("stop deadline", "representable microseconds"))?;
    options.timeout = bound.remaining()?;
    let original_key = input.idempotency_key.clone();
    let reply = BlockingIpcClient::request_stop(
        endpoint,
        &super::credential::require(files)?,
        StopRequest {
            key: input.idempotency_key,
            deadline_at: se_types::UnixMicros::new(deadline as u64)?,
            if_idle: input.if_idle,
        },
        &options,
    )?;
    match reply.outcome {
        RuntimeStopOutcome::Refused { error } => Err(SeError {
            body: error.body().clone(),
            cause: None,
        }),
        RuntimeStopOutcome::Facts {
            achieved,
            retained_resume,
            pending,
        } => stop_verdict(
            files,
            endpoint,
            &original_key,
            &bound,
            achieved,
            retained_resume,
            pending,
        )
        .map(Into::into),
    }
}

/// Combine the stop reply with the post-transport closure record into one
/// verdict: complete only when every shutdown fact and stop is witnessed.
fn stop_verdict(
    files: &Files,
    endpoint: &se_host::EndpointRecord,
    original_key: &se_types::IdempotencyKey,
    bound: &Deadline,
    mut achieved: Vec<se_host::client::endpoint::RuntimeStopFact>,
    retained_resume: Vec<se_host::client::endpoint::RuntimeStopResume>,
    mut pending: Vec<String>,
) -> Result<RuntimeStop> {
    use se_host::client::endpoint::RuntimeStopFact as Fact;
    // The fixed reply precedes native closure. A protected post-transport
    // record supplies per-lifecycle facts without changing stop/v1.
    let mut report: Option<se_host::client::closure::RuntimeClosure> = None;
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    match completion::report(files, endpoint, original_key, bound) {
        Ok(value) => report = value,
        Err(error) => pending.push(format!(
            "Post-transport shutdown facts remain unproved: {error}"
        )),
    }
    if let Some(report) = &report {
        for reason in &report.pending {
            if !pending.contains(reason) {
                pending.push(reason.clone());
            }
        }
        if !report.resources_closed {
            pending.push("The original stop's post-transport receipt does not prove complete runtime resource closure.".into());
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if pending.is_empty() {
        match completion::witness(files, endpoint, original_key, bound) {
            Ok(()) => achieved.extend([Fact::ResourcesClosed, Fact::LeaseReleased]),
            Err(error) => pending.push(format!(
                "Final native resource/lease release remains unproved: {error}"
            )),
        }
    }
    let observed_at = receipt::timestamp(execute::now_us()?)?;
    let retained_count = retained_resume.len();
    let projects = retained_resume
        .iter()
        .map(|saved| saved.project.clone())
        .chain(
            report
                .iter()
                .flat_map(|report| report.stops.iter().map(|stop| stop.project.clone())),
        )
        .collect();
    let stops = stops::render(report.as_ref(), retained_resume, &observed_at, &mut pending);
    let missing: Vec<_> = [
        Fact::AgentsStopped,
        Fact::ResumeSaved,
        Fact::CaptureFlushed,
        Fact::DebtFlushed,
        Fact::WriterJoined,
        Fact::ResourcesClosed,
        Fact::LeaseReleased,
    ]
    .into_iter()
    .filter(|fact| !achieved.contains(fact))
    .collect();
    if !missing.is_empty() {
        let missing = missing
            .iter()
            .map(shutdown_fact)
            .collect::<Vec<_>>()
            .join(", ");
        pending.push(format!("Shutdown has not verified: {missing}. Preserve this data home and resolve these pending shutdown steps."));
    }
    let complete = pending.is_empty() && stops.iter().all(|stop| stop.complete);
    if !complete {
        pending.push(retry_cleanup(files, projects));
    }
    let mut detail = format!(
        "Verified: {}; saved conversation references: {retained_count}.",
        achieved
            .iter()
            .map(shutdown_fact)
            .collect::<Vec<_>>()
            .join(", ")
    );
    if !pending.is_empty() {
        detail.push_str(&format!(" Pending: {}", pending.join("; ")));
    }
    Ok(RuntimeStop {
        complete,
        already_down: false,
        stops,
        witness: Witness {
            state: if complete {
                WitnessState::Witnessed
            } else {
                WitnessState::Unknown
            },
            method: if complete {
                "authenticated shutdown stages and outside native completion readback"
            } else {
                "authenticated shutdown stages with pending completion readback"
            }
            .into(),
            observed_at: receipt::timestamp(execute::now_us()?)?,
            detail: Some(detail),
        },
    })
}

fn retry_cleanup(files: &Files, projects: Vec<se_types::ProjectId>) -> String {
    let Some(home) = AgentCommand::home_argument(files.0.root()) else {
        return AgentCommand::HOME_UNAVAILABLE.into();
    };
    let mut distinct = Vec::new();
    for project in projects {
        if !distinct.contains(&project) {
            distinct.push(project);
        }
    }
    let mut commands = Vec::new();
    for project in distinct {
        let argv = vec![
            "se".into(),
            "--home".into(),
            home.into(),
            "--project".into(),
            project.to_string(),
            "stop".into(),
            "--all".into(),
        ];
        let Some(command) = AgentCommand::from_argv(argv) else {
            return AgentCommand::HOME_UNAVAILABLE.into();
        };
        commands.push(format!("`{}`", command.command));
    }
    let Some(down) = AgentCommand::from_argv(vec![
        "se".into(),
        "--home".into(),
        home.into(),
        "down".into(),
    ]) else {
        return AgentCommand::HOME_UNAVAILABLE.into();
    };
    let stop = if commands.is_empty() {
        "Reread this home's status to identify unresolved projects; no complete target inventory was available".into()
    } else {
        format!(
            "{} {} to retry stopping every named project's saved agents",
            AgentCommand::instruction("Run"),
            commands.join(", then ")
        )
    };
    format!(
        "Cleanup is incomplete. {stop}, then `{}`. A stop refusal remains a failure; preserve the data home and the named lifecycle identities.",
        down.command
    )
}

fn shutdown_fact(fact: &se_host::client::endpoint::RuntimeStopFact) -> &'static str {
    use se_host::client::endpoint::RuntimeStopFact as Fact;
    match fact {
        Fact::AgentsStopped => "agents stopped",
        Fact::ResumeSaved => "resume information saved",
        Fact::WriterJoined => "storage writer stopped",
        Fact::CaptureFlushed => "captured work saved",
        Fact::DebtFlushed => "pending writes saved",
        Fact::ResourcesClosed => "service resources closed",
        Fact::LeaseReleased => "service lock released",
    }
}
