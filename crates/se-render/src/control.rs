//! Human output preserves achieved native effects and every named obligation.
use super::write;
use se_config::config_policy::{Preset, ResolvedProfile};
use se_core::ops::{
    LaunchPendingState, LaunchReply, LaunchResult, RemoveResult, agent_launch::TakeoverReport,
    project_remove::RemovalWitness,
};
use se_types::Provider;
use std::{
    io::{self, Write},
    path::Path,
};

pub fn launch_at(value: &LaunchReply, home: Option<&Path>, out: &mut impl Write) -> io::Result<()> {
    let value = match value {
        LaunchReply::Running(value) => return running(value, home, out),
        LaunchReply::Pending(value) => value,
    };
    let state = match value.state {
        LaunchPendingState::Starting => "starting",
        LaunchPendingState::SetupNeeded => "setup needed",
    };
    writeln!(
        out,
        "Agent {}: {state} ({}, window)",
        value.agent.name,
        super::labels::provider(value.provider)
    )?;
    writeln!(
        out,
        "The original launch is still retained; it has not activated yet."
    )?;
    if matches!(value.state, LaunchPendingState::SetupNeeded) {
        writeln!(
            out,
            "Complete the welcome or workspace trust prompt in the existing window."
        )?;
    }
    if let Some(takeover) = &value.takeover {
        stopped_previous(takeover, out)?;
    }
    let names = super::read::named::Names::from_pairs([(
        value.agent.id.to_string(),
        value.agent.name.clone(),
    )]);
    if let Some(command) = &value.retry_command {
        writeln!(
            out,
            "Check launch: {}",
            names.command(&command.argv, &command.command, false)
        )?;
    } else {
        writeln!(
            out,
            "Repeat the original launch arguments with --key {} to check this same request.",
            value.idempotency_key
        )?;
    }
    writeln!(
        out,
        "Lifecycle: {}; request key: {}",
        value.lifecycle_id, value.idempotency_key
    )
}

/// Summarize what the active preset allows this headless agent to run.
fn headless_preset_note_for(
    provider: Provider,
    profile: &ResolvedProfile,
    max_preset: Option<Preset>,
    agent: Option<&str>,
    home: Option<&Path>,
    out: &mut impl Write,
) -> io::Result<()> {
    // ResolvedProfile always sets preset = Full for bypass profiles, so custom
    // named bypass profiles keep the generic profile note while `full` uses the preset note.
    if profile.bypass && profile.name != "full" {
        return writeln!(
            out,
            "Profile {}: this named bypass profile runs without sandbox restrictions and approves all protocol requests automatically (no interactive approval in headless mode).",
            profile.name
        );
    }
    let se = super::se_prefix(home);
    let label = profile.preset.name();
    let cap = max_preset.unwrap_or(Preset::Full);
    let choices: Vec<&str> = match profile.preset {
        Preset::Locked => [Preset::Default, Preset::Full],
        Preset::Default => [Preset::Full, Preset::Locked],
        Preset::Full => [Preset::Default, Preset::Locked],
    }
    .into_iter()
    .filter(|candidate| *candidate <= cap)
    .map(Preset::name)
    .collect();
    let change = choices.join("|");
    let rules = match (provider, profile.preset, profile.bypass) {
        (Provider::Claude, Preset::Locked, _) => {
            "reads and searches only; built-in file-edit and shell tools are disabled, and any out-of-preset tool prompt pauses for Owner approval via se approve / se deny"
        }
        (Provider::Claude, Preset::Default, _) => {
            "runs in Claude Code's native auto mode (edits files and runs commands under Claude's safety checks; StateEngine does not enforce a workspace-only file boundary on Claude; network off blocks WebFetch/WebSearch only, not shell commands; escalations go to Owner approval via se approve / se deny)"
        }
        (Provider::Claude, Preset::Full, true) => {
            "runs in Claude Code's full-access mode (bypassPermissions, without sandbox restrictions) and edits files and runs shell commands without prompting"
        }
        (Provider::Claude, Preset::Full, false) => {
            "edits files and runs any shell command without prompting (network off blocks WebFetch/WebSearch only; no sandbox bypass)"
        }
        (Provider::Codex, Preset::Locked, _) => {
            "runs in Codex's read-only OS sandbox (network follows the profile); actions needing permission go to Owner approval via se approve / se deny; .git is read-only so Codex cannot commit on locked"
        }
        (Provider::Codex, Preset::Default, _) if cap < Preset::Full => {
            "runs in Codex's workspace-write OS sandbox (network follows the profile); actions needing escalation go to Owner approval via se approve / se deny; Codex keeps .git read-only, so Codex cannot commit on default — commit from your terminal"
        }
        (Provider::Codex, Preset::Default, _) => {
            "runs in Codex's workspace-write OS sandbox (network follows the profile); actions needing escalation go to Owner approval via se approve / se deny; Codex keeps .git read-only, so Codex cannot commit on default — use the full profile or commit from your terminal"
        }
        (Provider::Codex, Preset::Full, false) if cap < Preset::Full => {
            "runs in Codex's workspace-write OS sandbox (network follows the profile); actions outside the sandbox go to Owner approval via se approve / se deny; Codex keeps .git read-only, so Codex cannot commit in this non-bypass profile — commit from your terminal"
        }
        (Provider::Codex, Preset::Full, false) => {
            "runs in Codex's workspace-write OS sandbox (network follows the profile); actions outside the sandbox go to Owner approval via se approve / se deny; Codex keeps .git read-only, so Codex cannot commit in this non-bypass profile — use the full profile or commit from your terminal"
        }
        (Provider::Codex, Preset::Full, true) => {
            "runs in Codex's full-access mode (danger-full-access, without sandbox restrictions, network enabled) and can edit files, run commands, and commit to git without prompting"
        }
        (Provider::Acp, Preset::Locked, _) => {
            "reads and searches only; tool calls outside the locked preset pause for Owner approval via se approve / se deny"
        }
        (Provider::Acp, Preset::Default, _) => {
            "approves reads and in-workspace file edits; when the harness asks permission for file edits/deletes/moves outside the workspace, third-party tools, or off-network protocol fetch, requests pause for Owner approval via se approve / se deny (harnesses that do not ask before editing and shell commands are not OS-confined to the workspace)"
        }
        (Provider::Acp, Preset::Full, true) => {
            "runs in full-access mode (without sandbox restrictions) and approves all protocol tool calls automatically"
        }
        (Provider::Acp, Preset::Full, false) => {
            "edits files, runs shell commands, and approves tool calls automatically; network off blocks protocol fetch calls only (no OS shell firewall; no sandbox bypass)"
        }
        (Provider::Grapt, Preset::Locked, _) => {
            "reads and searches only with no interactive prompts"
        }
        (Provider::Grapt, Preset::Full, true) => {
            "runs in Grapt's full-access mode (without sandbox restrictions) with no interactive prompts"
        }
        (Provider::Grapt, Preset::Default, _) | (Provider::Grapt, Preset::Full, false) => {
            "edits files and runs workspace commands in Grapt with no interactive prompts"
        }
    };
    write!(out, "Preset {label}: this headless agent {rules}. ")?;
    match agent {
        _ if change.is_empty() => {
            writeln!(
                out,
                "Delegation capped at {label} by [delegation].max_preset."
            )
        }
        Some("main") if profile.name == label => writeln!(
            out,
            "Change it with `{se} init --preset {change}` or `{se} config set agent.main.profile {change}`."
        ),
        Some(name) => writeln!(
            out,
            "Profile {}: switch this agent with `{se} config set agent.{name}.profile {change}` (define profiles under [profiles.<name>] in config.toml).",
            profile.name
        ),
        None => writeln!(
            out,
            "Choose another profile with `--profile` on `{se} delegate`."
        ),
    }
}

fn codex_home_note(provider: Provider, out: &mut impl Write) -> io::Result<()> {
    if provider == Provider::Codex {
        writeln!(
            out,
            "Codex home note: Codex CLI shares your Codex home and may add [projects.<dir>] trust_level entries to your Codex config.toml."
        )?;
    }
    Ok(())
}

pub(super) fn delegate_start(
    value: &se_core::ops::DelegateStartOutput,
    home: Option<&Path>,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        out,
        "Delegated {} ({}) on {} [profile {}, ttl {}s]
Session: {}",
        value.name,
        value.agent_id,
        super::labels::provider(value.provider),
        value.profile,
        value.ttl_seconds,
        value.session_id
    )?;
    if let Some(path) = &value.worktree_path {
        let path = path.to_local().map_err(io::Error::other)?;
        writeln!(
            out,
            "Worktree: {}",
            se_types::terminal::line(&path.display().to_string())
        )?;
    }
    if let Some(branch) = &value.worktree_branch {
        writeln!(
            out,
            "Branch: {}{}",
            se_types::terminal::line(branch),
            value
                .worktree_base_sha
                .as_deref()
                .map_or_else(String::new, |base| format!(
                    " (from {})",
                    se_types::terminal::preview_line(base, 12, "")
                ))
        )?;
    }
    if let Some(profile) = &value.permission_profile {
        headless_preset_note_for(value.provider, profile, value.max_preset, None, home, out)?;
    }
    codex_home_note(value.provider, out)
}

pub(super) fn delegate_cancel(
    value: &se_core::ops::DelegateCancelOutput,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        out,
        "Cancelled temporary agent {} ({}): retired={}, stopped_lifecycle={}",
        value.name, value.agent_id, value.retired, value.stopped_lifecycle
    )?;
    match &value.worktree {
        Some(worktree) => writeln!(out, "{}", worktree.text()),
        None => Ok(()),
    }
}

fn running(value: &LaunchResult, home: Option<&Path>, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Agent {}: {} ({}, {})",
        value.agent.name,
        value.state,
        super::labels::provider(value.provider),
        value.surface
    )?;
    if let Some(workspace) = &value.workspace {
        writeln!(out, "Workspace: {}", se_types::terminal::line(workspace))?;
    }
    writeln!(
        out,
        "Process: PID {}, started {}",
        value.process.pid, value.process.started_at
    )?;
    let containment = if value.containment == "contained" {
        "contained (process-tree cleanup only, not an OS sandbox)"
    } else {
        value.containment.as_str()
    };
    writeln!(out, "Process containment: {containment}")?;
    if let Some(takeover) = &value.takeover {
        stopped_previous(takeover, out)?;
    }
    if let Some(reason) = &value.containment_cause {
        writeln!(
            out,
            "Containment reason: {}",
            se_core::ops::containment_cause_description(reason)
        )?;
    }
    write::profile(&value.permission_profile, value.surface == "headless", out)?;
    if value.surface == "headless" {
        headless_preset_note_for(
            value.provider,
            &value.permission_profile,
            value.max_preset,
            Some(&value.agent.name),
            home,
            out,
        )?;
    }
    codex_home_note(value.provider, out)?;
    writeln!(
        out,
        "Model: {}",
        value.model.as_deref().unwrap_or("provider default")
    )?;
    match &value.mail_notifications {
        se_types::Read::Present { value } => writeln!(
            out,
            "Mail notifications: {}",
            if *value { "connected" } else { "not connected" }
        )?,
        other => writeln!(
            out,
            "Mail notifications: unavailable ({})",
            read_reason(other)
        )?,
    }
    if let Some(notice) = &value.harness_policy_notice {
        writeln!(out, "{notice}")?;
    }
    write!(
        out,
        "Conversation: {} ({}",
        value.conversation_id,
        if value.resumed { "resumed" } else { "fresh" }
    )?;
    if value.resumed {
        match &value.saved_conversation_age {
            se_types::Read::Present { value } => match &value.age_seconds {
                se_types::Read::Present { value } => {
                    write!(out, "; saved session {} old at launch", age(*value))?
                }
                other => write!(
                    out,
                    "; saved session age unavailable: {}",
                    read_reason(other)
                )?,
            },
            other => write!(
                out,
                "; saved session age unavailable: {}",
                read_reason(other)
            )?,
        }
    }
    writeln!(out, ")")?;
    if let se_types::Read::Present { value } = &value.saved_conversation_age {
        writeln!(out, "Saved session started: {}", value.session_started_at)?;
    }
    if let Some(binding) = &value.grapt_binding {
        super::read::grapt::launch(binding, out)?;
    }
    launch_followups(value, out)
}

fn launch_followups(value: &LaunchResult, out: &mut impl Write) -> io::Result<()> {
    let names = super::read::named::Names::from_pairs([(
        value.agent.id.to_string(),
        value.agent.name.clone(),
    )]);
    if let Some(command) = &value.resume.command {
        let friendly = value.resume.argv.as_deref().map_or_else(
            || names.rewrite_text(command),
            |argv| names.command(argv, command, false),
        );
        writeln!(out, "Resume: {friendly}")?;
    }
    if let Some(reason) = &value.resume.reason {
        writeln!(out, "Resume: {reason}")?;
    }
    if let Some(command) = &value.replies {
        writeln!(
            out,
            "Read replies: {}",
            names.command(&command.argv, &command.command, false)
        )?;
    } else {
        writeln!(
            out,
            "Read replies: {}",
            se_core::ops::AgentCommand::HOME_UNAVAILABLE
        )?;
    }
    writeln!(
        out,
        "Event: {}; request key: {}",
        value.event_id, value.idempotency_key
    )
}
fn stopped_previous(takeover: &TakeoverReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Previous session retired: {} ({})",
        takeover.previous_session, takeover.scope
    )?;
    if takeover.previous_sessions.len() > 1 {
        for session in &takeover.previous_sessions {
            writeln!(out, "Retired previous session: {session}")?;
        }
    }
    for service in &takeover.external_services {
        writeln!(
            out,
            "Jobs in {service} were not stopped; only the engine binding was retired."
        )?;
    }
    if let Some(failure) = &takeover.inventory_failure {
        writeln!(out, "Job inventory unavailable: {failure}")?;
        writeln!(
            out,
            "Individually witnessed job exits: {} (a partial count)",
            takeover.jobs_stopped.len()
        )?;
    } else {
        writeln!(out, "Jobs stopped: {}", takeover.jobs_stopped.len())?;
    }
    for job in &takeover.jobs_stopped {
        writeln!(out, "  PID {}: {}", job.pid, job.command)?;
    }
    for job in &takeover.jobs_unproved {
        writeln!(
            out,
            "  Individual exit unproved, PID {}: {}",
            job.pid, job.command
        )?;
    }
    for job in &takeover.jobs_remaining {
        writeln!(
            out,
            "Job still live outside stopped scope: PID {}: {}",
            job.pid, job.command
        )?;
    }
    writeln!(out, "Stop witness: {}", takeover.witness)?;
    Ok(())
}

fn removal_witness(value: &RemovalWitness, out: &mut impl Write) -> io::Result<()> {
    write!(out, "  {}", value.state)?;
    if let Some(method) = &value.method {
        write!(out, " via {method}")?;
    }
    if let Some(detail) = &value.detail {
        write!(out, ": {detail}")?;
    }
    writeln!(out)
}
pub fn remove(value: &RemoveResult, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "Remove {}: {}", value.scope, value.outcome)?;
    for project in &value.projects {
        writeln!(out, "Project {}: {}", project.project.name, project.outcome)?;
        for agent in &project.agents_stopped {
            writeln!(
                out,
                "Agent {} (was {})",
                agent.agent.name, agent.prior_state
            )?;
            removal_witness(&agent.witness, out)?;
        }
        for process in &project.processes_stopped {
            writeln!(out, "Process PID {}", process.process.pid)?;
            removal_witness(&process.witness, out)?;
        }
        for pending in &project.processes_may_remain {
            super::stop::agent(pending, out)?;
        }
        for credential in &project.credentials_revoked {
            writeln!(
                out,
                "Credential {} ({}): {}",
                credential.credential_id, credential.kind, credential.state
            )?;
        }
        for integration in &project.integrations {
            writeln!(
                out,
                "Integration {} ({}): {}",
                integration.path, integration.entry, integration.action
            )?;
            removal_witness(&integration.witness, out)?;
        }
        for item in &project.removed {
            writeln!(
                out,
                "Removed: {}{}",
                item.what,
                item.path
                    .as_ref()
                    .map(|path| format!(" ({path})"))
                    .unwrap_or_default()
            )?;
        }
        for item in &project.kept {
            writeln!(
                out,
                "Kept: {}{}; {}",
                item.what,
                item.path
                    .as_ref()
                    .map(|path| format!(" ({path})"))
                    .unwrap_or_default(),
                item.note
            )?;
        }
        for pending in &project.remaining {
            writeln!(out, "Remaining: {}: {}", pending.what, pending.reason)?;
            if let Some(command) = &pending.command {
                writeln!(out, "Next: {command}")?;
            }
        }
    }
    writeln!(out, "Runtime: {}", value.runtime.action)?;
    removal_witness(&value.runtime.witness, out)?;
    writeln!(
        out,
        "Machine credential: {}",
        value.machine_credential.state
    )?;
    removal_witness(&value.machine_credential.witness, out)?;
    writeln!(out, "{}: {}", value.next.text, value.next.command)?;
    writeln!(out, "Request key: {}", value.idempotency_key)
}

fn age(seconds: u64) -> String {
    let (count, unit) = if seconds >= 86_400 {
        (seconds / 86_400, "day")
    } else if seconds >= 3_600 {
        (seconds / 3_600, "hour")
    } else if seconds >= 60 {
        (seconds / 60, "minute")
    } else {
        (seconds, "second")
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}
fn read_reason<T>(read: &se_types::Read<T>) -> &str {
    match read {
        se_types::Read::Absent { checked } => checked,
        se_types::Read::Unknown { what } => what,
        se_types::Read::Unreadable { reason, .. } => reason,
        se_types::Read::Present { .. } => "not reported",
    }
}
