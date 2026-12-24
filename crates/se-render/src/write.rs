use super::{
    labels,
    read::{notification, repo_line},
};
use se_config::config_policy::ResolvedProfile;
use se_core::ops::outputs::*;
use std::io::{self, Write};

pub fn init(
    value: &InitOutput,
    home: Option<&std::path::Path>,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        out,
        "Project {} registered at {}",
        value.project.name, value.project.root
    )?;
    if let Some(git) = value.repo.git.as_ref() {
        repo_line(git, out)?;
    }
    writeln!(out, "State home: {}", value.home)?;
    writeln!(
        out,
        "Repository files written: {}",
        value.repo.files_touched
    )?;
    writeln!(
        out,
        "Agent {} uses {}",
        value.agent.name,
        labels::harness(value.agent.provider, value.agent.harness.as_deref())
    )?;
    profile(&value.agent.permission_profile, true, out)?;
    preset(&value.agent, out)?;
    for integration in &value.integrations {
        writeln!(
            out,
            "Integration {} ({}): {}",
            integration.path,
            integration.entry,
            outcome(integration.action)
        )?;
        witness(&integration.witness, out)?;
    }
    for change in &value.changed {
        writeln!(out, "  {change}")?;
    }
    if let Some(launched) = &value.launch {
        launch(launched, out)?;
    }
    if let Some(hint) = &value.import_hint {
        writeln!(out, "{hint}")?;
    }
    let hint_home = home.is_some().then_some(value.home.as_str());
    super::read::first_launch(
        hint_home,
        &value.project.root,
        &value.agent.name,
        &value.next,
        out,
    )?;
    let command = |setting: &str, set_to: &str| {
        let mut argv = vec!["se".to_owned()];
        if let Some(h) = hint_home {
            argv.extend(["--home".to_owned(), h.to_owned()]);
        }
        argv.extend([
            "config".to_owned(),
            "set".to_owned(),
            setting.to_owned(),
            set_to.to_owned(),
        ]);
        se_core::ops::AgentCommand::from_argv(argv).map(|c| {
            if value.next.text.starts_with("In cmd.exe, ") {
                c.for_cmd().unwrap_or(c)
            } else {
                c
            }
            .command
        })
    };
    let setting = format!("agent.{}.can-create", value.agent.name);
    let action = command(&setting, "true").map_or_else(
        || format!("set {setting} = true for this home"),
        |c| format!("run: {c}"),
    );
    let allowed = value
        .agent
        .harness
        .as_deref()
        .unwrap_or(value.agent.provider.id());
    let allow = command("delegation.allow", allowed).map_or_else(
        || format!("list {allowed} in [delegation].allow in config.toml"),
        |c| format!("allow what it may start (replaces existing list): {c}"),
    );
    writeln!(
        out,
        "To let {} delegate temporary agents, {action}, then {allow}",
        value.agent.name
    )?;
    Ok(())
}

/// Exactly what headless agents may do unattended under the saved preset.
fn preset(agent: &InitialAgent, out: &mut impl Write) -> io::Result<()> {
    use se_config::config_policy::Preset;
    match agent.permission_profile.preset {
        Preset::Locked => writeln!(
            out,
            "Preset locked: headless agents read and search only; no file edits and no shell commands."
        ),
        Preset::Default => writeln!(
            out,
            "Preset default: Codex runs in its workspace-write OS sandbox, ACP harnesses check requested file edits against the workspace (outside paths ask the Owner via se approve / se deny), and Claude uses its native auto mode (no OS workspace boundary)."
        ),
        Preset::Full if agent.permission_profile.bypass => writeln!(
            out,
            "Preset full: headless agents run in each harness's full-access mode (Codex danger-full-access, Claude bypassPermissions, ACP approve-all). Use --preset default|locked for stricter limits."
        ),
        Preset::Full => writeln!(
            out,
            "Preset full: headless agents edit files and run shell commands in workspace-write mode (legacy non-bypass full profile). Run se init --preset full to upgrade to native full access."
        ),
    }
}

pub(super) fn profile(
    value: &ResolvedProfile,
    headless: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    let sandbox = labels::permission(value.sandbox);
    if headless {
        writeln!(
            out,
            "Permission profile {}: {sandbox}, preset {}, network {}, bypass {}",
            value.name,
            value.preset.name(),
            labels::network(value.network),
            value.bypass
        )?;
    } else {
        let approval = labels::approval(value.approval);
        writeln!(
            out,
            "Permission profile {}: {sandbox}, approval {approval}, network {}, bypass {}",
            value.name,
            labels::network(value.network),
            value.bypass
        )?;
    }
    if !value.network {
        writeln!(
            out,
            "To enable network, set network = true under [profiles.{}] in this state home's config.toml, then relaunch the agent.",
            value.name
        )?;
    }
    Ok(())
}

fn launch(value: &LaunchOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "{} launched with {} (PID {})",
        value.agent.name,
        labels::provider(value.provider),
        value.process.pid
    )?;
    profile(&value.permission_profile, true, out)?;
    writeln!(out, "Conversation: {}", value.conversation_id)
}

pub fn message(value: &MessageOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Message {}: {} → {}",
        value.message_id, value.from.name, value.to.name
    )?;
    notification::delivery(&value.delivery, out)?;
    notification::render(&value.notification, out)?;
    writeln!(
        out,
        "Event: {}; request key: {}",
        value.event_id, value.idempotency_key
    )
}

pub fn working_state(value: &WorkingStateReceipt, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Working state saved for {} at revision {}",
        value.agent.name, value.revision
    )?;
    writeln!(out, "Request key: {}", value.idempotency_key)
}

pub fn move_output(value: &MoveOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Project {} moved from {} to {}",
        value.project.name,
        value.from.join(", "),
        value.to
    )?;
    match (&value.head, &value.branch) {
        (Some(head), Some(branch)) => writeln!(out, "Git identity: HEAD {head} on {branch}")?,
        (Some(head), None) => writeln!(out, "Git identity: HEAD {head}")?,
        _ => {}
    }
    writeln!(
        out,
        "Event: {}; request key: {}",
        value.commit.event_id, value.commit.idempotency_key
    )
}

pub fn runtime_start(value: &RuntimeStart, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Runtime {} (PID {}, generation {}){}",
        value.state,
        value.process.pid,
        value.generation,
        if value.started {
            ""
        } else {
            "; it was already running"
        }
    )?;
    writeln!(out, "Endpoint: {}", value.endpoint)?;
    if let Some(recovery) = &value.endpoint_recovery {
        writeln!(
            out,
            "Retained stale endpoint {} as {}",
            recovery
                .original
                .to_local()
                .map_err(io::Error::other)?
                .display(),
            recovery
                .retained
                .to_local()
                .map_err(io::Error::other)?
                .display()
        )?;
    }
    Ok(())
}

pub fn runtime_stop(value: &RuntimeStop, out: &mut impl Write) -> io::Result<()> {
    if value.already_down {
        if value.complete && matches!(value.witness.state, WitnessState::Witnessed) {
            writeln!(
                out,
                "{}",
                value
                    .witness
                    .detail
                    .as_deref()
                    .filter(|detail| !detail.is_empty())
                    .unwrap_or("Already down; no host was running. No process was stopped.")
            )?;
            return writeln!(
                out,
                "Verified an absent endpoint. Use --json for full absence checks."
            );
        }
        writeln!(out, "Already down; no host was running.")?;
        return witness(&value.witness, out);
    }
    stops(&value.stops, out)?;
    writeln!(
        out,
        "Runtime stop {}",
        if value.complete {
            "complete"
        } else {
            "incomplete"
        }
    )?;
    shutdown_witness(value.complete, &value.witness, out)
}

fn shutdown_witness(complete: bool, value: &Witness, out: &mut impl Write) -> io::Result<()> {
    if complete && matches!(value.state, WitnessState::Witnessed) {
        writeln!(
            out,
            "Pending writes saved. Shutdown verified. Use --json for full shutdown details."
        )
    } else {
        witness(value, out)
    }
}

pub fn uninstall(value: &UninstallOutput, out: &mut impl Write) -> io::Result<()> {
    uninstall_report(value, false, out)
}
pub fn uninstall_deferred(value: &UninstallOutput, out: &mut impl Write) -> io::Result<()> {
    uninstall_report(value, true, out)
}
fn uninstall_report(
    value: &UninstallOutput,
    deferred: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    if let Some(cleanup) = &value.home_cleanup {
        home_cleanup_report(cleanup, out)?;
    }
    stops(&value.stops, out)?;
    installed_files_report(&value.install_files, out)?;
    directories_report(&value.directories, out)?;
    integrations_report(&value.integrations, out)?;
    for directory in &value.recovery {
        recovery_directory(directory, out)?;
    }
    revocations_report(&value.revocations, out)?;
    path_report(&value.path, out)?;
    closing_report(value, deferred, out)
}
fn home_cleanup_report(cleanup: &InitializedHomeCleanup, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Initialized-home cleanup; executable and PATH retained."
    )?;
    match &cleanup.runtime {
        se_types::Read::Present { value } => runtime_stop(value, out)?,
        se_types::Read::Absent { checked } => {
            writeln!(out, "Runtime stop report absent. Checked: {checked}")?
        }
        se_types::Read::Unreadable { source, reason, .. } => {
            writeln!(out, "Runtime stop report unreadable at {source}: {reason}")?
        }
        se_types::Read::Unknown { what } => writeln!(out, "Runtime stop not verified: {what}")?,
    }
    for file in &cleanup.runtime_files {
        writeln!(out, "{}: {}", file.path, outcome(file.outcome))?;
        witness(&file.witness, out)?;
    }
    writeln!(out, "{}", cleanup.manual_data_removal)
}
fn installed_files_report(files: &[FileEffect], out: &mut impl Write) -> io::Result<()> {
    for file in files {
        writeln!(out, "{}: {}", file.path, outcome(file.outcome))?;
        witness(&file.witness, out)?;
    }
    Ok(())
}
fn directories_report(directories: &[DirectoryEffect], out: &mut impl Write) -> io::Result<()> {
    for directory in directories {
        let outcome = match directory.outcome {
            DirectoryOutcome::Removed => "removed",
            DirectoryOutcome::AlreadyAbsent => "already absent",
            DirectoryOutcome::NotEmptyPreserved => "nonempty directory preserved",
            DirectoryOutcome::Unreadable => "unreadable",
            DirectoryOutcome::Unsafe => "unsafe path preserved",
            DirectoryOutcome::Pending => "pending",
        };
        writeln!(out, "{}: {outcome}", directory.path)?;
        witness(&directory.witness, out)?;
    }
    Ok(())
}
fn integrations_report(integrations: &[IntegrationEffect], out: &mut impl Write) -> io::Result<()> {
    for integration in integrations {
        writeln!(
            out,
            "{} ({}): {}",
            integration.path,
            integration.entry,
            outcome(integration.action)
        )?;
        witness(&integration.witness, out)?;
    }
    Ok(())
}
fn recovery_directory(directory: &RecoveryDirectoryEffect, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "Recovery scan {}:", directory.directory)?;
    witness(&directory.witness, out)?;
    match &directory.copies {
        se_types::Read::Present { value: copies } => {
            if copies.is_empty() {
                writeln!(out, "  No recovery copies found")?;
            }
            for copy in copies {
                match &copy.restored_to {
                    Some(target) => writeln!(out, "  {} restored to {}", copy.path, target)?,
                    None => writeln!(out, "  {} preserved; recovery unresolved", copy.path)?,
                }
                witness(&copy.witness, out)?;
            }
        }
        se_types::Read::Absent { checked } => writeln!(out, "  Absent: {checked}")?,
        se_types::Read::Unreadable { source, reason, .. } => {
            writeln!(out, "  Unreadable {source}: {reason}")?
        }
        se_types::Read::Unknown { what } => writeln!(out, "  Unknown: {what}")?,
    }
    match &directory.temporary_files {
        se_types::Read::Present { value: files } => {
            for file in files {
                writeln!(
                    out,
                    "  Installer temporary {}: {}",
                    file.path,
                    outcome(file.outcome)
                )?;
                witness(&file.witness, out)?;
            }
        }
        se_types::Read::Absent { checked } => {
            writeln!(out, "  Installer temporaries absent: {checked}")?
        }
        se_types::Read::Unreadable { source, reason, .. } => {
            writeln!(out, "  Installer temporaries unreadable {source}: {reason}")?
        }
        se_types::Read::Unknown { what } => {
            writeln!(out, "  Installer temporaries unknown: {what}")?
        }
    }
    Ok(())
}
fn revocations_report(revocations: &[RevocationEffect], out: &mut impl Write) -> io::Result<()> {
    for revoked in revocations {
        writeln!(out, "Session {} credential revocation:", revoked.session)?;
        witness(&revoked.witness, out)?;
    }
    Ok(())
}
fn path_report(path: &PathEffect, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "PATH ({}):", path.scope)?;
    witness(&path.witness, out)?;
    for entry in &path.before_entries {
        writeln!(out, "  Before: {entry}")?;
    }
    for entry in &path.after_entries {
        writeln!(out, "  After: {entry}")?;
    }
    Ok(())
}
fn closing_report(value: &UninstallOutput, deferred: bool, out: &mut impl Write) -> io::Result<()> {
    for issue in &value.issues {
        writeln!(out, "Uninstall result check: {issue}")?;
    }
    if !value.complete && !deferred {
        writeln!(
            out,
            "Resolve the named pending outcomes, then retry se uninstall with the same --home and --key."
        )?;
    }
    for path in &value.preserved {
        writeln!(out, "Preserved: {path}")?;
    }
    writeln!(
        out,
        "Uninstall {}. Request key: {}",
        if deferred {
            "handoff pending"
        } else if value.complete {
            "complete"
        } else {
            "incomplete"
        },
        value.idempotency_key
    )
}

fn stops(values: &[StopFact], out: &mut impl Write) -> io::Result<()> {
    for stop in values {
        writeln!(
            out,
            "Stop {}: {}",
            stop.target,
            if stop.complete {
                "complete"
            } else {
                "incomplete"
            }
        )?;
        let stopped = stop.complete && matches!(stop.witness.state, WitnessState::Witnessed);
        if !stopped {
            witness(&stop.witness, out)?;
        }
        if let Some(command) = &stop.resume.command {
            writeln!(out, "  Resume conversation: {command}")?;
        }
        if let Some(reason) = &stop.resume.reason
            && !(stopped
                && stop.resume.mode == "unknown"
                && reason
                    == "The original conversation is retained when available; no provider resume command was independently verified. Runtime shutdown completion does not imply resume readiness.")
        {
            writeln!(out, "  Resume: {reason}")?;
        }
    }
    Ok(())
}

pub(super) fn witness(value: &Witness, out: &mut impl Write) -> io::Result<()> {
    let state = match value.state {
        WitnessState::Witnessed => "witnessed",
        WitnessState::Unknown => "unknown",
        WitnessState::Failed => "failed",
    };
    write!(out, "  {state} via {}", value.method)?;
    if let Some(detail) = &value.detail {
        write!(out, ": {detail}")?;
    }
    writeln!(out)
}

fn outcome(value: FileOutcome) -> &'static str {
    match value {
        FileOutcome::Written => "written",
        FileOutcome::Removed => "removed",
        FileOutcome::Unchanged => "unchanged",
        FileOutcome::AlreadyAbsent => "already absent",
        FileOutcome::ConflictKept => "edited file preserved",
        FileOutcome::Unreadable => "unreadable",
        FileOutcome::Pending => "pending",
    }
}
