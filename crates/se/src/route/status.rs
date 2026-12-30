//! Finite store reads and protected endpoint/native identity observations for status.
use super::{execute, files::Files};
use crate::bootstrap::Bootstrap;
use se_core::{ops::*, scope, store_error::store_error};
use se_store::{
    Actor, Admission, MailDirection, MessageQuery, ReadScope, ReadStore, RuntimeOwnerHead, Scope,
    Snapshot, StoreResult,
};
use se_types::{Read, Result};

pub fn observe<R: ReadStore>(
    cx: &Bootstrap,
    reader: &R,
    files: &Files,
    admission: &Admission,
) -> Result<AnyOutput> {
    let deadline = super::session_observation::deadline()?;
    let owner = Some(reader.runtime_owner().map_err(|e| store_error(&e))?);
    let mut snapshot = super::select::open_snapshot(reader, admission)?;
    let result = observe_snapshot(cx, &mut snapshot, owner, files, admission).and_then(|output| {
        super::session_observation::prepare(output, &mut snapshot, admission, deadline)
    });
    let closed = snapshot.close().map_err(|e| store_error(&e));
    match result {
        Ok(value) => {
            closed?;
            let output = super::session_observation::finish(value, &cx.home)?;
            let output = summarize(cx, |scope| reader.snapshot(scope), output, admission)?;
            finish(cx, output, admission)
        }
        Err(error) => Err(match closed {
            Ok(()) => error,
            Err(close) => error.with_cause(close),
        }),
    }
}
#[derive(Default)]
pub struct ObserveOptions<'a> {
    pub watched: Option<&'a AnyOutput>,
    pub defer_git: bool,
    pub request: ProjectStatus,
    pub stopped_lock_held: bool,
}

pub fn observe_snapshot<S: Snapshot>(
    cx: &Bootstrap,
    snap: &mut S,
    owner: Option<Read<RuntimeOwnerHead>>,
    files: &Files,
    admission: &Admission,
) -> Result<AnyOutput> {
    observe_snapshot_watched(cx, snap, owner, files, admission, ObserveOptions::default())
}

pub fn observe_snapshot_watched<S: Snapshot>(
    cx: &Bootstrap,
    snap: &mut S,
    owner: Option<Read<RuntimeOwnerHead>>,
    files: &Files,
    admission: &Admission,
    options: ObserveOptions<'_>,
) -> Result<AnyOutput> {
    let generated = receipt::timestamp(execute::now_us()?)?;
    let mut output = status::missing(
        cx.home.display().to_string(),
        generated.clone(),
        "no project selected in this home".into(),
    );
    output.setup.state = SetupState::Configured;
    output.setup.reason = None;
    output.project = Read::Absent {
        checked: "no project selected; use --project or enter a registered repository".into(),
    };
    // Hold a shared native lock unless the caller already holds the exclusive
    // stopped-status lock on `runtime.lock` (re-locking on another descriptor
    // would self-contend). Either proves no host holds its exclusive writer lease.
    let (lease_held, _lease) = if options.stopped_lock_held {
        (true, None)
    } else {
        let lease = super::files::DirectLease::acquire_within(
            files,
            &cx.home.join("runtime.lock"),
            se_store::LeaseIdentity {
                store: Some(snap.info().id),
                generation: admission.generation,
                mode: se_store::LeaseMode::DirectClient,
            },
            std::time::Duration::from_millis(50),
        )
        .map_err(|e| store_error(&e))?;
        (lease.is_some(), lease)
    };
    if lease_held {
        output.runtime.state = "stopped".into();
    }
    if let Scope::Project(project) = &admission.scope {
        observe_project(cx, snap, files, admission, project, &options, &mut output)?;
    }
    observe_runtime(files, owner, lease_held, generated, &mut output)?;
    output.repository_request = Some(options.request);
    Ok(output.into())
}

/// The selected project's view, the caller's unread count and saved agents.
fn observe_project<S: Snapshot>(
    cx: &Bootstrap,
    snap: &mut S,
    files: &Files,
    admission: &Admission,
    project: &se_types::ProjectId,
    options: &ObserveOptions<'_>,
    output: &mut StatusOutput,
) -> Result<()> {
    let ObserveOptions {
        watched,
        defer_git,
        ref request,
        stopped_lock_held: _,
    } = *options;
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = watched;
    let record = scope::require_present(
        snap.project(project.clone()).map_err(|e| store_error(&e))?,
        "selected project",
        "Select an existing project in this data home with --project, or restore its original project metadata.",
    )?;
    if let Some(removal) = project_remove::removed_view(&record)? {
        show_removed(output, removal);
        return Ok(());
    }
    let Some((_, name, roots)) = super::select::active_project(&record.current.body) else {
        return Err(scope::unreadable(
            "project status",
            "selected project metadata is not active",
        ));
    };
    output.scope = "project".into();
    let root = roots
        .first()
        .map(|r| r.path.to_local().map(|p| p.display().to_string()))
        .transpose()?
        .unwrap_or_default();
    let git = if defer_git || root.is_empty() {
        None
    } else {
        git_observation(cx, files, project, &root, watched, &mut output.pending)
    };
    output.project = Read::Present {
        value: ProjectView {
            id: project.clone(),
            name: name.to_owned(),
            root,
            registered_at: receipt::timestamp(
                record
                    .original
                    .as_deref()
                    .unwrap_or(&record.current)
                    .recorded_at_us,
            )?,
            git,
        },
    };
    let query = MessageQuery {
        sender: None,
        recipient: Some(admission.actor.clone()),
        kind: None,
        unread_only: true,
        full_body: false,
        direction: MailDirection::OldestFirst,
    };
    let unread = snap.message_count(query).map_err(|e| store_error(&e))?;
    output.agents = Some(agent_status::select(
        super::select::budget(None)?,
        se_store::AgentSelection {
            include_retired: request.include_temp,
            ..Default::default()
        },
        &mut se_core::commit::Cx {
            read: snap,
            admission,
        },
    )?);
    match &admission.actor {
        Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
            return Err(se_types::SeError::invalid(
                "local status",
                "local human or agent authority",
            ));
        }
        Actor::Human(_) => output.inbox.owner_unread = Some(unread),
        Actor::Agent(agent) => {
            output.inbox.self_unread = Some(unread);
            let selected = receipt::named_agent(snap, agent)?;
            if let Some(session) = &admission.session {
                output.principal = Some(PrincipalView {
                    project: Named {
                        id: project.clone(),
                        name: name.to_owned(),
                    },
                    agent: selected,
                    session_id: session.clone(),
                });
            }
        }
    }
    Ok(())
}

/// A removed registration reads as absent, with the command that re-adopts it.
fn show_removed(output: &mut StatusOutput, removal: RemovalView) {
    output.scope = "project".into();
    output.project = Read::Absent {
        checked: format!(
            "registry: last registration of {} was removed",
            removal.project.name
        ),
    };
    output.capture.state = "off".into();
    output.atlas.state = "absent".into();
    let quoted_root = if cfg!(windows) {
        format!("'{}'", removal.root.replace('\'', "''"))
    } else {
        format!("'{}'", removal.root.replace('\'', "'\"'\"'"))
    };
    output.next = NextStep {
        text: "Re-adopt this folder".into(),
        command: format!("se init --repo {quoted_root}"),
        argv: vec![
            "se".into(),
            "init".into(),
            "--repo".into(),
            removal.root.clone(),
        ],
    };
    output.removal = Some(removal);
}

/// The published runtime endpoint, checked against the store's current owner.
fn observe_runtime(
    files: &Files,
    owner: Option<Read<RuntimeOwnerHead>>,
    lease_held: bool,
    generated: String,
    output: &mut StatusOutput,
) -> Result<()> {
    match execute::endpoint(files) {
        Ok(Read::Present { value: endpoint }) => {
            let owner = scope::require_present(
                owner.ok_or_else(|| {
                    scope::unreadable(
                        "runtime owner",
                        "status has no same-pin ownership observation",
                    )
                })?,
                "recorded runtime owner",
                "Restore access to the recorded runtime owner in this data home; do not treat an unreadable owner as a stopped host.",
            )?;
            if owner.epoch != endpoint.epoch || owner.generation != endpoint.generation {
                return Err(scope::unreadable(
                    "runtime endpoint",
                    "protected endpoint does not match the store's exact current owner generation",
                ));
            }
            if lease_held {
                output.pending.push(unknown("stale endpoint", "The shared native writer lease is held by this observation; the published endpoint is not an active host owner.".into()));
                return Ok(());
            }
            let options = execute::options();
            let observation_bound = se_host::client::lease::Deadline::from_options(&options)?;
            let verified = super::process::observe(&endpoint, &observation_bound);
            match verified {
                Ok(process) => {
                    output.runtime.state = "running".into();
                    output.runtime.host = Some(
                        match endpoint.kind {
                            se_host::HostKind::Standalone => "daemon",
                            se_host::HostKind::EmbeddedGrapt => "grapt",
                        }
                        .into(),
                    );
                    output.runtime.generation = Some(endpoint.generation.get());
                    output.runtime.endpoint = Some(endpoint_name(&endpoint)?);
                    output.runtime.version = Some(endpoint.package_version.clone());
                    output.runtime.observed_at = Some(generated);
                    output.runtime.process = Some(process);
                    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                    {
                        let bound = se_host::client::lease::Deadline::from_options(&options)?;
                        match crate::runtime::host::read_detachment(files, &endpoint, &bound) {
                            Ok(Read::Present { value }) => {
                                output.runtime.detachment_notice = value.session_notice(files.0.root());
                                output.runtime.detachment = Some(value.detachment);
                            }
                            Ok(Read::Absent { checked }) => output.pending.push(unknown("host detachment", checked)),
                            Ok(other) => output.pending.push(unknown("host detachment", format!("{other:?}"))),
                            Err(error) => output.pending.push(unknown("host detachment", error.to_string())),
                        }
                    }
                }
                Err(error) => output.pending.push(unknown("runtime observation", error.to_string())),
            }
        }
        Ok(Read::Absent { checked }) => output.pending.push(unknown("runtime observation", format!("No runtime connection file was found. Running agents have not been checked; use se doctor for this home. Details: {checked}"))),
        Ok(_) => {
            return Err(scope::unreadable(
                "runtime endpoint",
                "native endpoint read did not establish presence or absence",
            ));
        }
        Err(error) => output.pending.push(unknown("runtime observation", error.to_string())),
    }
    Ok(())
}

/// A fact this status could not establish, since no known time.
fn unknown(what: &str, detail: String) -> PendingFact {
    PendingFact {
        recovery: None,
        what: what.into(),
        since: None,
        detail,
    }
}

fn git_observation(
    cx: &Bootstrap,
    files: &Files,
    project: &se_types::ProjectId,
    root: &str,
    watched: Option<&AnyOutput>,
    pending: &mut Vec<PendingFact>,
) -> Option<GitView> {
    #[cfg(any(windows, target_os = "macos"))]
    let watched_git = match watched {
        Some(AnyOutput::ProjectStatus(live)) => match &live.value.project {
            Read::Present { value } if &value.id == project && value.root == root => {
                value.git.as_ref()
            }
            _ => None,
        },
        _ => None,
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = (project, watched);
    #[cfg(any(windows, target_os = "macos"))]
    let observe = || {
        super::git_state::observe_cached_watched(
            std::path::Path::new(root),
            files,
            &cx.home,
            watched_git,
        )
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let observe = || super::git_state::observe_cached(std::path::Path::new(root), files, &cx.home);
    // The cached observation may save a commit count in the home.
    let observed = if cx.read_only() {
        super::git_state::observe(std::path::Path::new(root))
    } else {
        observe()
    };
    match observed {
        Ok(observed) => {
            if let Some(view) = &observed
                && view.head.is_some()
                && view.commits.is_none()
            {
                pending.push(unknown("repository state", "Commit count is unknown: the history walk did not finish before its bounded deadline; the branch and uncommitted state are still reported.".into()));
            }
            if let Some(view) = &observed
                && view.head.is_some()
                && view.uncommitted.is_none()
            {
                pending.push(unknown("repository state", "Uncommitted state is unknown: the working-tree scan did not settle before its bounded deadline; the branch and commit count are still reported.".into()));
            }
            observed
        }
        Err(error) => {
            pending.push(unknown(
                "repository state",
                format!("Git state could not be read: {error}"),
            ));
            None
        }
    }
}

pub(super) fn complete_deferred_git(
    cx: &Bootstrap,
    files: &Files,
    output: &mut AnyOutput,
    watched: Option<&AnyOutput>,
) {
    let AnyOutput::ProjectStatus(status) = output else {
        return;
    };
    let Read::Present { value: project } = &mut status.value.project else {
        return;
    };
    if project.root.is_empty() {
        return;
    }
    project.git = git_observation(
        cx,
        files,
        &project.id,
        &project.root,
        watched,
        &mut status.value.pending,
    );
}

pub fn endpoint_name(endpoint: &se_host::EndpointRecord) -> Result<String> {
    Ok(match &endpoint.address {
        se_host::IpcEndpoint::UnixSocket(path) => path.to_local()?.display().to_string(),
        se_host::IpcEndpoint::WindowsPipe(name) => name.clone(),
    })
}

/// Carry host self-accounting alongside the CLI's independent native status.
/// A changed process or generation cannot lend its counters to the earlier view.
/// An agent caller's peer list from the host answer this read merged.
pub(super) fn host_peers(
    output: &mut AnyOutput,
    observed: Option<&Result<AnyOutput>>,
    admission: &Admission,
) {
    if let AnyOutput::ProjectStatus(status) = output {
        let agent = matches!(admission.actor, se_store::Actor::Agent(_));
        se_core::ops::agent_state::host_peers(&mut status.value.peers, observed, agent);
    }
}
pub(super) fn merge_resources(runtime: &mut RuntimeView, observed: &Result<AnyOutput>) {
    if !se_core::ops::HOST_SELF_ACCOUNTING {
        // This platform's host omits the measurement, so there is none to merge.
        return;
    }
    let hosted = match observed {
        Ok(AnyOutput::ProjectStatus(status)) => Ok(&status.value.runtime),
        Ok(_) => {
            Err("The host returned a different operation family for resource observation.".into())
        }
        Err(error) => Err(format!("Host resource observation failed: {error}")),
    };
    let hosted = hosted.and_then(|live| {
        let same_process = matches!((&runtime.process, &live.process), (Some(direct), Some(served))
            if direct.pid == served.pid && direct.started_at == served.started_at
                && direct.machine_id == served.machine_id && direct.exe == served.exe);
        if runtime.state == "running"
            && live.state == "running"
            && same_process
            && runtime.generation.is_some()
            && runtime.generation == live.generation
        {
            Ok(live)
        } else {
            Err("Host resource observation belongs to a different process or generation; retry status.".into())
        }
    });
    match hosted {
        Ok(live) => {
            runtime.resources = live.resources.clone();
            runtime.resources_unavailable = live.resources_unavailable.clone().or_else(|| {
                live.resources
                    .is_none()
                    .then(|| "The authenticated host did not report resource counters.".into())
            });
        }
        Err(reason) => {
            runtime.resources = None;
            runtime.resources_unavailable = Some(reason);
        }
    }
}

/// Complete cross-project reads after the selected project's read pin closes,
/// each in a fresh snapshot from `open`. No host answer changes what they read.
pub(super) fn summarize<S: Snapshot>(
    cx: &Bootstrap,
    open: impl Fn(ReadScope) -> StoreResult<S>,
    mut output: AnyOutput,
    admission: &Admission,
) -> Result<AnyOutput> {
    let AnyOutput::ProjectStatus(status) = &mut output else {
        return Ok(output);
    };
    let value = &mut status.value;
    let summaries = se_host::project_summaries::Summaries {
        open,
        admission,
        home: &cx.home,
        deadline: super::session_observation::deadline()?,
    };
    let request = value.repository_request.take().unwrap_or_default();
    if cx.selections.status_all {
        summaries.complete(request, value)?;
    }
    if value.chief.is_none() {
        value.chief = summaries.chief()?;
    }
    Ok(output)
}

/// Settle what the merged observations leave open, and advise the next step.
pub(super) fn finish(
    cx: &Bootstrap,
    mut output: AnyOutput,
    admission: &Admission,
) -> Result<AnyOutput> {
    se_core::ops::agent_state::settle(&mut output, super::execute::now_us()?)?;
    let AnyOutput::ProjectStatus(status) = &mut output else {
        return Ok(output);
    };
    let value = &mut status.value;
    se_host::adoption::status::observe(&cx.home, value);
    // A status of every project has already said how to observe one Atlas index.
    let observes_atlas = value.removal.is_none() && !cx.selections.status_all;
    if observes_atlas && value.runtime.state != "running" {
        value.atlas.state = if cx.config.value.atlas.enabled {
            "unknown"
        } else {
            "disabled"
        }
        .into();
        value.atlas.reason = Some(
            if cx.config.value.atlas.enabled && value.runtime.state == "stopped" {
                "The runtime is stopped; start it with se up to observe the Atlas index."
            } else if cx.config.value.atlas.enabled {
                "Atlas state is unknown because a live runtime could not be verified; inspect the pending runtime observations."
            } else {
                "Atlas is disabled in the selected config.toml."
            }
            .into(),
        );
    }
    if value.removal.is_none() {
        let rows = value.agents.as_ref().map_or(&[][..], |page| page.items());
        // A first launch is only advice while no agent has been launched; afterwards the
        // first launched agent is the one worth inspecting. A truncated page cannot show
        // that none was launched, so it never yields the first-launch hint.
        let complete = value
            .agents
            .as_ref()
            .is_none_or(|page| page.window().complete());
        let fresh = complete && rows.iter().all(|row| row.session.state == "never-launched");
        let row = if fresh {
            rows.first()
        } else {
            rows.iter()
                .find(|row| row.session.state != "never-launched")
                .or(rows.first())
        };
        if let Some(row) = row {
            let project = scope::project(admission)?;
            let external = row.external_seat.as_ref().is_some_and(|seat| seat.eligible);
            let command = match (fresh, external) {
                (true, false) => AgentCommand::launch_in_home(&row.id, &cx.home, &project, true)
                    .map(|command| (command, "Launch your first agent")),
                (true, true) => AgentCommand::home_argument(&cx.home).map(|home| {
                    let command =
                        AgentCommand::external_bridge(&row.id, Some(home), Some(&project));
                    (command, "Connect your external client's MCP bridge")
                }),
                (false, _) => None,
            };
            if let Some((command, text)) = command {
                value.next = super::command_hint::next(command, text);
            } else {
                value.next = next_command(
                    cx,
                    "Inspect your saved agent",
                    vec![
                        "--project".into(),
                        scope::project(admission)?.to_string(),
                        "agent".into(),
                        "show".into(),
                        row.id.to_string(),
                    ],
                )?;
            }
        } else {
            value.next = listing(cx)?;
        }
    }
    Ok(output)
}
fn listing(cx: &Bootstrap) -> Result<NextStep> {
    next_command(
        cx,
        "List your registered projects",
        vec!["status".into(), "--all".into()],
    )
}
fn next_command(cx: &Bootstrap, text: &str, tail: Vec<String>) -> Result<NextStep> {
    let home = AgentCommand::home_argument(&cx.home)
        .ok_or_else(|| scope::unreadable("status command", AgentCommand::HOME_UNAVAILABLE))?;
    let mut argv = vec!["se".into(), "--home".into(), home.into()];
    argv.extend(tail);
    let command = AgentCommand::from_argv(argv)
        .ok_or_else(|| scope::unreadable("status command", AgentCommand::HOME_UNAVAILABLE))?;
    Ok(super::command_hint::next(command, text))
}
