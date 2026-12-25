use se_core::ops::outputs::*;
use se_types::terminal;
use std::io::{self, Write};

pub fn agent(value: &AgentReceipt, out: &mut impl Write) -> io::Result<()> {
    let outcome = match value.outcome {
        AgentOutcome::Created => "created",
        AgentOutcome::Existing => "already exists",
        AgentOutcome::Renamed => "renamed",
        AgentOutcome::Configured => "configured",
        AgentOutcome::Unchanged => "unchanged",
    };
    writeln!(out, "Agent {}: {outcome}", value.agent.name)?;
    if matches!(value.commit.state, se_types::CommitState::Replayed) {
        writeln!(
            out,
            "Original receipt replayed; identity details reflect that recorded change."
        )?;
    }
    if let Some(previous) = &value.previous_name {
        writeln!(out, "Previous name: {previous}")?;
    }
    let provider = super::labels::harness(value.agent.provider, value.agent.harness.as_deref());
    writeln!(
        out,
        "Provider: {provider}; permission profile: {}",
        value.agent.profile
    )?;
    if let Some(model) = &value.agent.model {
        writeln!(out, "Model: {model}")?;
    }
    if let Some(effort) = &value.agent.reasoning_effort {
        writeln!(out, "Reasoning effort: {}", terminal::line(effort))?;
    }
    if let Some(role) = &value.agent.role {
        writeln!(out, "Role: {}", terminal::line(role))?;
    }
    writeln!(out, "No process started.")?;
    writeln!(
        out,
        "Event: {}; request key: {}",
        value.commit.event_id, value.commit.idempotency_key
    )
}

pub fn config(value: &AgentConfigReceipt, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "{} for {}", value.key, value.agent.name)?;
    writeln!(out, "Value: {}", value.value)?;
    writeln!(out, "Previous: {}", value.previous.value)?;
    let source = match value.previous.source {
        se_types::ConfigPreviousSource::Stored => "stored",
        se_types::ConfigPreviousSource::Default => "default",
    };
    writeln!(out, "Previous source: {source}")?;
    writeln!(
        out,
        "Recorded revision {}; current revision {}",
        value.revision, value.current_revision
    )?;
    if matches!(value.commit.state, se_types::CommitState::Replayed) {
        writeln!(
            out,
            "Original receipt replayed; the value above belongs to that recorded change."
        )?;
    }
    if !matches!(value.commit.state, se_types::CommitState::Replayed)
        && value.current_revision == value.revision
        && let Some(active) = &value.active_session_profile
    {
        match active {
            se_types::Read::Present { value: live }
                if Some(live.as_str()) != value.value.as_str() =>
            {
                writeln!(
                    out,
                    "Applies at next launch; the running session is still {}.",
                    terminal::line(live)
                )?;
            }
            se_types::Read::Unknown { .. } => {
                writeln!(
                    out,
                    "Applies at next launch; the running session keeps its launch-time permissions until restarted."
                )?;
            }
            se_types::Read::Unreadable { .. } => {
                writeln!(
                    out,
                    "Applies at next launch; the running session profile is unreadable, and any running session keeps its launch-time permissions until restarted."
                )?;
            }
            se_types::Read::Present { .. } | se_types::Read::Absent { .. } => {}
        }
    }
    writeln!(
        out,
        "Event: {}; request key: {}",
        value.commit.event_id, value.commit.idempotency_key
    )
}
/// `se config set delegation.KEY VALUE`: what config.toml now holds.
pub fn delegation(
    value: &se_core::ops::DelegationSetOutput,
    out: &mut impl Write,
) -> io::Result<()> {
    let shown = match &value.value {
        serde_json::Value::Array(items) if !items.is_empty() => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map_or_else(|| item.to_string(), str::to_owned)
            })
            .collect::<Vec<_>>()
            .join(","),
        serde_json::Value::String(text) => text.clone(),
        _ => "none".to_owned(),
    };
    if value.changed {
        writeln!(out, "{} = {shown}", value.key)?;
        writeln!(
            out,
            "Saved in {}; it applies to the next call.",
            value.configuration
        )
    } else {
        writeln!(
            out,
            "{} is already {shown} in {}; nothing changed.",
            value.key, value.configuration
        )
    }
}
pub fn config_value(value: &ConfigValueOutput, out: &mut impl Write) -> io::Result<()> {
    match &value.value {
        se_types::Read::Present { value: setting } => writeln!(out, "{}: {setting}", value.key)?,
        se_types::Read::Absent { checked } => writeln!(out, "{}: absent ({checked})", value.key)?,
        se_types::Read::Unreadable { source, reason, .. } => {
            writeln!(out, "{}: unreadable at {source}: {reason}", value.key)?
        }
        se_types::Read::Unknown { what } => writeln!(out, "{}: unknown ({what})", value.key)?,
    }
    if let Some(origin) = &value.origin {
        writeln!(out, "Source: {origin}")?;
    }
    Ok(())
}
pub fn config_page(value: &ConfigPageOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "Effective configuration:")?;
    let mut source = None;
    for row in value.page.items() {
        source = source.or_else(|| row.origin.clone());
        match &row.value {
            se_types::Read::Present { value: setting } => writeln!(out, "{}: {setting}", row.key)?,
            se_types::Read::Absent { checked } => writeln!(out, "{}: absent ({checked})", row.key)?,
            se_types::Read::Unreadable { source, reason, .. } => {
                writeln!(out, "{}: unreadable at {source}: {reason}", row.key)?
            }
            se_types::Read::Unknown { what } => writeln!(out, "{}: unknown ({what})", row.key)?,
        }
    }
    if let Some(source) = source {
        writeln!(out, "Source: {source}")?;
    }
    if let Some(next) = value.page.next() {
        writeln!(out, "Continue the same command with --cursor {next}")?;
    }
    if !value.page.window().complete() {
        writeln!(
            out,
            "This page is incomplete; its JSON window describes the remaining omissions."
        )?;
    }
    Ok(())
}
pub fn agent_status_at(
    value: &AgentStatusOutput,
    home: Option<&std::path::Path>,
    out: &mut impl Write,
) -> io::Result<()> {
    match &value.agent {
        se_types::Read::Present { value } => {
            writeln!(out, "Agent {} ({})", value.name, value.id)?;
            if let Some(role) = &value.role {
                writeln!(out, "Role: {}", terminal::line(role))?;
            }
            if let Some(harness) = &value.harness {
                writeln!(out, "Harness: {harness}")?;
            }
            let mismatch = super::read::live_profile_mismatch_note(value).unwrap_or_default();
            writeln!(
                out,
                "Permission profile: {}{mismatch}",
                terminal::line(&value.profile)
            )?;
            super::transcript::render(&value.session.transcript, out)?;
            if let Some(model) = &value.model {
                writeln!(out, "Model: {model}")?;
            }
            writeln!(out, "Session: {}", value.session.state)?;
            if let Some(session) = &value.session.session_id {
                writeln!(out, "Session ID: {session}")?;
            }
            if let Some(surface) = &value.session.surface {
                writeln!(out, "Surface: {surface}")?;
            }
            if let Some(containment) = &value.session.containment {
                let label = if containment == "contained" {
                    "contained (process-tree cleanup only, not an OS sandbox)"
                } else {
                    containment.as_str()
                };
                writeln!(out, "Recorded process containment: {label}")?;
            }
            if let Some(reason) = &value.session.containment_cause {
                writeln!(
                    out,
                    "Containment reason: {}",
                    se_core::ops::containment_cause_description(reason)
                )?;
            }
            if let Some(notice) = &value.harness_policy_notice {
                writeln!(out, "{notice}")?;
            }
            super::acp::pending_approvals(&value.pending_approvals, "", home, out)?;
            if let Some(activity) = &value.provider_activity {
                super::read::provider::activity(activity, "", out)?;
            }
            if let Some(runtime) = &value.acp_runtime {
                super::acp::runtime(runtime, "", out)?;
            }
            if let Some(context) = &value.context {
                super::read::context::window(context, "", out)?;
            }
            writeln!(out, "Conversation: {}", value.conversation.state)?;
            if let Some(conversation) = &value.conversation.id {
                writeln!(out, "Conversation ID: {conversation}")?;
            }
            super::read::render_idle_last_reply("", value, out)?;
            if let Some(unread) = value.unread {
                writeln!(out, "Unread messages: {unread}")?;
            }
            if let Some(runtime) = &value.grapt_runtime {
                super::read::grapt::runtime(runtime, "", out)?;
            }
            super::read::resume_advice(&value.resume, "", out)?;
        }
        se_types::Read::Absent { checked } => writeln!(out, "Agent absent: {checked}")?,
        se_types::Read::Unreadable { source, reason, .. } => {
            writeln!(out, "Agent unreadable at {source}: {reason}")?
        }
        se_types::Read::Unknown { what } => writeln!(out, "Agent unknown: {what}")?,
    }
    Ok(())
}

pub(super) fn agents(
    value: &se_core::ops::AgentPage,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
    writeln!(out, "Agents in {}", value.project.name)?;
    let items = value.page.items();
    let ordered = super::read::order_with_children(items);
    for (indent, agent) in ordered {
        let badge = super::read::agent_badge(agent);
        let mismatch = super::read::live_profile_mismatch_note(agent).unwrap_or_default();
        writeln!(
            out,
            "{indent}{} ({}){badge} — {}; saved profile {}{mismatch}",
            agent.name,
            agent.id,
            super::labels::harness(agent.provider, agent.harness.as_deref()),
            terminal::line(&agent.profile)
        )?;
        if let Some(role) = &agent.role {
            writeln!(out, "{indent}  Role: {}", terminal::line(role))?;
        }
        writeln!(out, "{indent}  Session: {}", agent.session.state)?;
        if let Some(activity) = &agent.provider_activity {
            super::read::provider::activity(activity, &format!("{indent}  "), out)?;
        }
        if let Some(runtime) = agent.acp_runtime.as_ref().filter(|runtime| {
            matches!(
                runtime,
                se_types::Read::Present { .. } | se_types::Read::Unreadable { .. }
            )
        }) {
            super::acp::runtime(runtime, &format!("{indent}  "), out)?;
        }
        if let Some(runtime) = &agent.grapt_runtime {
            super::read::grapt::runtime(runtime, &format!("{indent}  "), out)?;
        }
        if let Some(session) = &agent.session.session_id {
            writeln!(out, "{indent}  Session ID: {session}")?;
        }
        if let Some(reason) = &agent.resume.reason {
            writeln!(out, "{indent}  Resume: {reason}")?;
        }
    }
    if value.page.items().is_empty() {
        writeln!(out, "No agents in this page.")?;
    }
    if let Some(next) = value.page.next() {
        writeln!(out, "Continue the same command with --cursor {next}")?;
    }
    if !value.page.window().complete() {
        writeln!(
            out,
            "This page is incomplete; its JSON window describes the remaining omissions."
        )?;
    }
    Ok(())
}

pub fn harness_at(
    value: &se_core::ops::HarnessAddOutput,
    home: Option<&std::path::Path>,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(
        out,
        "Harness {} saved in {}",
        value.name, value.configuration
    )?;
    let mut words = vec![value.command.as_str()];
    words.extend(value.arguments.iter().map(String::as_str));
    writeln!(out, "Runs: {}", words.join(" "))?;
    if !value.environment.is_empty() {
        writeln!(out, "Reads environment: {}", value.environment.join(", "))?;
    }
    writeln!(
        out,
        "Launch profile {} is mapped to the agent's native default; launch checks that the agent speaks ACP and reports its permissions.",
        value.profile
    )?;
    let se = super::se_prefix(home);
    writeln!(
        out,
        "Next: {se} init --harness {name} for a new project, or {se} agent add NAME --harness {name}",
        name = value.name
    )
}

pub fn harness_list(
    value: &se_core::ops::HarnessListOutput,
    out: &mut impl Write,
) -> io::Result<()> {
    if let Some(config) = &value.configuration {
        writeln!(out, "Harnesses ({}):", terminal::line(config))?;
    } else {
        writeln!(out, "Harnesses (built-in defaults):")?;
    }
    if value.harnesses.is_empty() {
        writeln!(out, "  No harnesses found.")?;
        return Ok(());
    }
    for entry in &value.harnesses {
        use se_core::ops::{HarnessAvailability as Avail, HarnessEntryKind as Kind};
        let (kind, configured) = match entry.kind {
            Kind::Builtin => (
                "built-in",
                if entry.configured { ", configured" } else { "" },
            ),
            Kind::Configured => ("configured", ""),
            Kind::Preset => ("preset", if entry.configured { ", configured" } else { "" }),
        };
        let status = match entry.status {
            Avail::Available => "available",
            Avail::NotFound => "not-found",
            Avail::Unavailable => "unavailable",
        };
        writeln!(
            out,
            "  {} ({}) — [{kind}{configured}] {status}",
            terminal::line(&entry.name),
            terminal::line(&entry.title),
        )?;
        if let Some(executable) = &entry.executable {
            writeln!(out, "    Executable: {}", terminal::line(executable))?;
        } else if let Some(command) = &entry.command {
            writeln!(out, "    Command: {}", terminal::line(command))?;
        }
        if let Some(reason) = &entry.reason {
            writeln!(out, "    Status: {}", terminal::line(reason))?;
        }
        if let Some(reason) = &entry.unsupported_reason {
            writeln!(out, "    Not launchable here: {}", terminal::line(reason))?;
        }
        if let Some(url) = &entry.setup_url {
            writeln!(out, "    Setup: {}", terminal::line(url))?;
        }
    }
    Ok(())
}
