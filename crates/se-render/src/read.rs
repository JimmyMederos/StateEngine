#[path = "context.rs"]
pub(super) mod context;
#[path = "grapt.rs"]
pub(super) mod grapt;
#[path = "named.rs"]
pub(crate) mod named;
#[path = "notification.rs"]
pub(super) mod notification;
#[path = "provider.rs"]
pub(super) mod provider;
use se_core::ops::outputs::*;
use se_types::{OmissionReason, Page, Read, terminal};
use std::io::{self, Write};

pub fn status(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    if matches!(value.setup.state, SetupState::NotSetUp) {
        return not_set_up(value, out);
    }
    let healthy_stopped = healthy_stopped_runtime(value);
    header_lines(value, out)?;
    project_lines(value, out)?;
    runtime_lines(value, out)?;
    agents_section(value, out)?;
    peers_section(value, out)?;
    projects_section(value, out)?;
    chief_section(value, out)?;
    unread_lines(value, out)?;
    recording_lines(value, healthy_stopped, out)?;
    atlas_lines(value, out)?;
    pending_lines(value, healthy_stopped, out)?;
    next_lines(value, out)
}
fn not_set_up(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    let se = (!value.setup.home.is_empty())
        .then(|| se_core::ops::AgentCommand::quoted_word(&value.setup.home))
        .flatten()
        .map_or_else(|| "se".into(), |quoted| format!("se --home {quoted}"));
    writeln!(out, "StateEngine {} — no project here yet.", value.version)?;
    writeln!(
        out,
        "  An agent ({} or {}) works in a project: a folder StateEngine tracks.",
        super::labels::provider(se_types::Provider::Claude),
        super::labels::provider(se_types::Provider::Codex)
    )?;
    writeln!(
        out,
        "  Start: {se} init            (registers this folder; your files and Git history stay as they are)"
    )?;
    writeln!(
        out,
        "  Then:  {se} status          (inspect the saved project and agent)"
    )
}
fn healthy_stopped_runtime(value: &StatusOutput) -> bool {
    value.runtime.state == "stopped"
        && value.agents.as_ref().is_some_and(|agents| {
            agents.window().complete()
                && agents.items().iter().all(|agent| {
                    matches!(agent.session.state.as_str(), "stopped" | "never-launched")
                })
        })
}
fn header_lines(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "StateEngine {}", value.version)?;
    writeln!(out, "State home: {}", value.setup.home)?;
    if let Some(reason) = &value.setup.reason {
        writeln!(out, "Setup: {reason}")?;
    }
    Ok(())
}
fn project_lines(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    match &value.project {
        Read::Present { value } => {
            writeln!(
                out,
                "Project: {} ({})",
                terminal::line(&value.name),
                terminal::line(&value.root)
            )?;
            if let Some(git) = &value.git {
                repo_line(git, out)?;
            }
        }
        Read::Absent { .. } => writeln!(out, "No project selected.")?,
        Read::Unreadable { source, reason, .. } => {
            writeln!(out, "Project unreadable: {source}: {reason}")?
        }
        Read::Unknown { what } => writeln!(out, "Project unknown: {what}")?,
    }
    Ok(())
}
fn runtime_lines(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "Runtime: {}", value.runtime.state)?;
    if let Some(reason) = &value.runtime.resources_unavailable {
        writeln!(out, "Host resources unavailable: {reason}")?;
    }
    if matches!(
        value.runtime.detachment.as_ref(),
        Some(HostDetachment::SessionOnly)
    ) {
        writeln!(
            out,
            "Host: runs as a session process and may stop when this login session ends"
        )?;
        if let Some(reason) = &value.runtime.detachment_notice {
            writeln!(out, "  Background lifetime: {reason}")?;
        }
    } else if matches!(
        value.runtime.detachment,
        Some(HostDetachment::UserManagerUnit)
    ) {
        writeln!(
            out,
            "Host: runs in its own user-manager scope and survives login-session cleanup"
        )?;
    }
    if let Some(process) = &value.runtime.process {
        writeln!(
            out,
            "  PID {} (started {})",
            process.pid, process.started_at
        )?;
    }
    Ok(())
}
pub(super) fn order_with_children(
    items: &[se_core::ops::AgentRow],
) -> Vec<(&'static str, &se_core::ops::AgentRow)> {
    let mut out = Vec::with_capacity(items.len());
    let mut emitted = vec![false; items.len()];
    for (idx, row) in items.iter().enumerate() {
        if row.ephemeral
            && let Some(parent) = row.created_by.as_deref()
            && items
                .iter()
                .any(|candidate| candidate.id.as_str() == parent)
        {
            continue;
        }
        emitted[idx] = true;
        out.push(("", row));
        for (child_idx, child) in items.iter().enumerate() {
            if !emitted[child_idx]
                && child.ephemeral
                && child.created_by.as_deref() == Some(row.id.as_str())
            {
                emitted[child_idx] = true;
                out.push(("  ", child));
            }
        }
    }
    for (idx, row) in items.iter().enumerate() {
        if !emitted[idx] {
            out.push(("", row));
        }
    }
    out
}

pub(super) fn agent_badge(agent: &se_core::ops::AgentRow) -> &'static str {
    match (agent.ephemeral, agent.retired) {
        (true, true) => " [temp, retired]",
        (true, false) => " [temp]",
        (false, true) => " [retired]",
        (false, false) => "",
    }
}
fn render_external_seat(
    indent: &str,
    ext: &se_core::ops::ExternalSeatView,
    out: &mut impl Write,
) -> io::Result<()> {
    write!(out, "    {indent}External seat: {}", ext.state)?;
    if let Some(session_id) = &ext.session_id {
        write!(out, " (session {session_id}")?;
        if let Some(expires_at) = &ext.expires_at {
            write!(out, ", expires {expires_at}")?;
        }
        write!(out, ")")?;
    }
    if let Some(reason) = &ext.revocation_reason {
        write!(out, " — {reason}")?;
    }
    writeln!(out)
}

fn render_agent_header(
    indent: &str,
    agent: &se_core::ops::AgentRow,
    out: &mut impl Write,
) -> io::Result<()> {
    let state = match &agent.state {
        Some(state) if agent.session.state != "never-launched" => crew_state(state),
        _ if agent.session.state == "never-launched" => "not started yet".into(),
        _ => agent.session.state.clone(),
    };
    let state = terminal::line(&state);
    let refusal = if super::acp::latest_refusal(agent).is_some() {
        " — tool request refused"
    } else {
        ""
    };
    writeln!(
        out,
        "  {indent}Agent {}{}: {state} — unread messages {}{refusal}",
        terminal::line(&agent.name),
        agent_badge(agent),
        count(agent.unread)
    )?;
    if let Some(ext) = &agent.external_seat {
        render_external_seat(indent, ext, out)?;
    }
    Ok(())
}

fn agents_section(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    let names = named::Names::of(value);
    if let Some(agents) = &value.agents {
        for (indent, agent) in order_with_children(agents.items()) {
            render_agent_header(indent, agent, out)?;
            super::acp::pending_approvals(&agent.pending_approvals, indent, out)?;
            super::acp::unread_attention_note(agent, out)?;
            if let Some(question) = agent.state.as_ref().and_then(|s| s.waiting_on.as_ref()) {
                writeln!(
                    out,
                    "    Waiting on {} to answer {} (asked {})",
                    question.to, question.message_id, question.asked_at
                )?;
            }
            if let Some(review) = agent.state.as_ref().and_then(|s| s.review.as_ref()) {
                writeln!(
                    out,
                    "    Waiting on review by {} since {}: {}",
                    review.to.join(", "),
                    review.handed_at,
                    review.summary
                )?;
            }
            if let Some(se_types::Read::Present { value: note }) = &agent.working_note
                && !note.text.is_empty()
            {
                let more = if note.truncated { " …" } else { "" };
                writeln!(out, "    Note: {}{more}", note.text)?;
            }
            if let Some(se_types::Read::Present { value: background }) = &agent.background
                && let Some(oldest) = &background.oldest
            {
                writeln!(
                    out,
                    "    Background: {} process(es), oldest {} since {}",
                    background.processes, oldest.command, oldest.started_at
                )?;
            }
            if let Some(harness) = &agent.harness {
                writeln!(out, "    Harness: {harness}")?;
            }
            if agent.session.end_reason.as_deref()
                == Some(se_core::ops::process_commit::ENDED_BY_REBOOT)
            {
                writeln!(
                    out,
                    "    The previous session ended when the machine rebooted."
                )?;
            }
            if agent.session.state != "never-launched" {
                super::transcript::render(&agent.session.transcript, out)?;
            }
            if let Some(reason) = &agent.session.containment_cause {
                writeln!(
                    out,
                    "    Containment reason: {}",
                    se_core::ops::containment_cause_description(reason)
                )?;
            }
            if let Some(notice) = &agent.harness_policy_notice {
                writeln!(out, "    {notice}")?;
            }
            // Absent or unknown activity repeats the session state; JSON and agent show keep it.
            if let Some(activity) = agent.provider_activity.as_ref().filter(|activity| {
                matches!(activity, Read::Present { .. } | Read::Unreadable { .. })
            }) {
                provider::activity(activity, "    ", out)?;
            }
            // Only a reading belongs in the overview; agent show and JSON keep the reason.
            if let Some(context) = agent
                .context
                .as_ref()
                .filter(|context| matches!(context, Read::Present { .. } | Read::Unreadable { .. }))
            {
                context::window(context, "    ", out)?;
            }
            if let Some(login) = &agent.codex_login {
                provider::codex_login(login, "    ", out)?;
            }
            if let Some(runtime) = &agent.acp_runtime {
                super::acp::runtime(runtime, "    ", out)?;
            }
            let live_runtime = matches!(&agent.acp_runtime, Some(Read::Present { .. }));
            if !live_runtime && let Some(reason) = super::acp::latest_refusal(agent) {
                writeln!(out, "    Tool request refused: {}", terminal::line(reason))?;
            }
            if let Some(runtime) = &agent.grapt_runtime {
                grapt::runtime(runtime, "    ", out)?;
            }
            let mut resume = agent.resume.clone();
            if let (Some(argv), Some(command)) = (&resume.argv, &resume.command) {
                resume.command = Some(names.command(argv, command, false));
            }
            resume_advice(&resume, "    ", out)?;
        }
        omissions(agents, out)?;
    }
    Ok(())
}
fn peers_section(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    match &value.peers {
        None => Ok(()),
        Some(se_types::Read::Present { value: peers }) => {
            if peers.is_empty() {
                writeln!(out, "  Peers: none")?;
            }
            for peer in peers {
                let state = peer
                    .state
                    .as_ref()
                    .map_or_else(|| "state unknown".into(), peer_crew_state);
                writeln!(
                    out,
                    "  Peer {}: {}",
                    terminal::line(&peer.name),
                    terminal::line(&state)
                )?;
                if let Some(question) = peer.state.as_ref().and_then(|s| s.waiting_on.as_ref()) {
                    writeln!(
                        out,
                        "    Waiting on {} (asked {})",
                        question.to, question.asked_at
                    )?;
                }
                if let Some(se_types::Read::Present { value: note }) = &peer.working_note
                    && !note.text.is_empty()
                {
                    let more = if note.truncated { " …" } else { "" };
                    writeln!(out, "    Note: {}{more}", note.text)?;
                }
            }
            Ok(())
        }
        Some(se_types::Read::Absent { .. }) => writeln!(out, "  Peers: none"),
        Some(se_types::Read::Unknown { what }) => writeln!(out, "  Peers: unknown ({what})"),
        Some(se_types::Read::Unreadable { reason, .. }) => {
            writeln!(out, "  Peers: unreadable ({reason})")
        }
    }
}
/// "working for 4m", "idle for 2h 5m", or the bare state when its start is unknown.
fn peer_crew_state(state: &se_core::ops::AgentStateView) -> String {
    crew_state_with(state, "waiting for owner approval")
}

fn crew_state(state: &se_core::ops::AgentStateView) -> String {
    crew_state_with(state, "needs your approval")
}

fn crew_state_with(state: &se_core::ops::AgentStateView, approval_label: &str) -> String {
    let label = match state.state.as_str() {
        "approval-needed" => approval_label,
        "attention" => "needs attention",
        "running" => "running (turns not observed)",
        "turn-unreadable" => "running (turn state unreadable)",
        "review" => "waiting on review",
        "background" => "idle, background process running",
        other => other,
    };
    match state.elapsed_seconds {
        Some(s) if s >= 3_600 => format!("{label} for {}h {}m", s / 3_600, s % 3_600 / 60),
        Some(s) if s >= 60 => format!("{label} for {}m", s / 60),
        Some(s) => format!("{label} for {s}s"),
        None => label.into(),
    }
}
fn projects_section(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    if let Some(projects) = &value.projects {
        for project in projects.items() {
            writeln!(
                out,
                "  {}: {} — {} agents running, {} unread for owner",
                terminal::line(&project.name),
                terminal::line(project.root.as_deref().unwrap_or("root unreadable")),
                count(project.agents_running),
                count(project.owner_unread)
            )?;
            for error in &project.errors {
                writeln!(out, "    Unreadable: {}", error.message())?;
            }
        }
        omissions(projects, out)?;
    }
    Ok(())
}
fn chief_section(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    let Some(chief) = &value.chief else {
        return Ok(());
    };
    writeln!(out, "Chief of Staff (coordination home {}):", chief.home_id)?;
    let runner = chief
        .provider
        .map(|provider| super::labels::harness(provider, chief.harness.as_deref()))
        .unwrap_or("unknown");
    writeln!(
        out,
        "  {} ({}) — {}, {}; {} attached projects, {} unread for owner",
        terminal::line(&chief.name),
        chief.agent_id,
        terminal::line(&chief.state),
        terminal::line(runner),
        chief.attached_projects,
        count(chief.owner_unread),
    )?;
    for error in &chief.errors {
        writeln!(out, "    Unreadable: {}", error.message())?;
    }
    Ok(())
}
fn unread_lines(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    if value.principal.is_some() {
        writeln!(
            out,
            "Your unread messages: {}",
            count(value.inbox.self_unread)
        )?;
    } else {
        writeln!(
            out,
            "Owner unread messages: {}",
            count(value.inbox.owner_unread)
        )?;
    }
    Ok(())
}
fn recording_lines(
    value: &StatusOutput,
    healthy_stopped: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    if !healthy_stopped || value.capture.state != "unknown" || value.atlas.state != "not-built" {
        writeln!(
            out,
            "Conversation recording: {}; code index: {}; history: {}",
            if value.capture.state == "unknown" {
                "not checked"
            } else {
                &value.capture.state
            },
            if value.atlas.state == "not-built" {
                "not built"
            } else {
                &value.atlas.state
            },
            value.atlas.history
        )?;
    }
    if let Some(reason) = &value.atlas.reason {
        writeln!(out, "  Atlas: {reason}")?;
    }
    Ok(())
}
fn atlas_lines(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    if let Some(summary) = &value.atlas.summary {
        let c = &summary.coverage;
        if value.atlas.state == "preparing" && summary.epoch.is_none() {
            writeln!(
                out,
                "  Atlas file counts: awaiting the first published index."
            )?;
        } else {
            writeln!(
                out,
                "  Atlas files: {} indexed / {} discovered; {} partial, {} deferred, {} failed, {} stale",
                c.indexed_files,
                c.discovered_files,
                c.partial_files,
                c.deferred_files,
                c.failed_files,
                c.stale_files
            )?;
            if !c.discovery_complete {
                writeln!(out, "  Atlas file discovery is still preparing.")?;
            }
            if c.unwatched_directories > 0 || !c.watch_discovery_complete {
                writeln!(
                    out,
                    "  Atlas watching is partial: {} directories unwatched; discovery complete: {}",
                    c.unwatched_directories, c.watch_discovery_complete
                )?;
            }
        }
    }
    Ok(())
}
fn pending_lines(
    value: &StatusOutput,
    healthy_stopped: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    for pending in &value.pending {
        if pending.what == "runtime observation"
            && pending
                .detail
                .starts_with("No runtime connection file was found.")
        {
            if !healthy_stopped {
                writeln!(
                    out,
                    "Background runtime: no connection file found. Running agents have not been checked; use se doctor for this home."
                )?;
            }
        } else {
            writeln!(out, "Pending {}: {}", pending.what, pending.detail)?;
        }
    }
    Ok(())
}
fn next_lines(value: &StatusOutput, out: &mut impl Write) -> io::Result<()> {
    if let Read::Present { value: project } = &value.project
        && let Some(agent) = value.agents.as_ref().and_then(|page| page.items().first())
        && agent.session.state == "never-launched"
        && value.next.argv.iter().any(|word| word == "launch")
    {
        first_launch(
            &value.setup.home,
            &project.root,
            &agent.name,
            &value.next,
            out,
        )
    } else {
        let mut next = value.next.clone();
        let cmd = next.text.starts_with("In cmd.exe, ");
        next.command = named::Names::of(value).command(&next.argv, &next.command, cmd);
        next_step(&next, out)
    }
}

pub(super) fn resume_advice(
    value: &se_core::ops::ResumeCommand,
    indent: &str,
    out: &mut impl Write,
) -> io::Result<()> {
    let reason = value.reason.as_deref().unwrap_or(if value.ready {
        "Ready to reopen the saved conversation."
    } else {
        "Resume readiness has not been established."
    });
    writeln!(out, "{indent}Resume: {reason}")?;
    if let Some(command) = &value.command {
        writeln!(out, "{indent}Next: {command}")
    } else {
        let next = match value.mode.as_str() {
            "running" => {
                "Continue in the current agent, or stop it before reopening its conversation."
            }
            "reconcile" => "Complete the recovery step above before reopening this conversation.",
            _ => "Inspect `se history` or launch without `--resume` to start a fresh conversation.",
        };
        writeln!(out, "{indent}Next: {next}")
    }
}

pub fn messages(value: &MessagePage, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "Unread messages: {}", count(value.unread_total))?;
    for message in value.page.items() {
        writeln!(
            out,
            "{}  {} → {}  {}",
            message.id,
            terminal::line(&message.from.name),
            terminal::line(&message.to.name),
            message.sent_at
        )?;
        notification::message_state(message, out)?;
        notification::render(&message.notification, out)?;
        if let Some(unreadable) = &message.unreadable {
            writeln!(out, "  Message unreadable: {}", unreadable.reason)?;
        } else {
            writeln!(out, "{}", message.body.text)?;
            if let Some(route) = &message.channel_reply {
                writeln!(out, "{}", route.instruction)?;
            }
            if let Some(route) = &message.remote_reply {
                writeln!(out, "{}", route.instruction)?;
            }
        }
        if !message.body.complete {
            if let Some(command) = &message.body.command {
                writeln!(out, "  Body preview; read the full message: {command}")?;
            } else {
                writeln!(out, "  Body preview; more text is available with --full.")?;
            }
        }
    }
    omissions(&value.page, out)
}

pub fn working_state(value: &WorkingStateOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Working state for {}",
        terminal::line(&value.agent.name)
    )?;
    match &value.value {
        Read::Present { value } => {
            writeln!(
                out,
                "Revision {} (saved {})",
                value.revision, value.recorded_at
            )?;
            writeln!(out, "{}", value.text)
        }
        Read::Absent { .. } => writeln!(out, "No saved working state."),
        Read::Unreadable { source, reason, .. } => writeln!(out, "Unreadable: {source}: {reason}"),
        Read::Unknown { what } => writeln!(out, "Unknown: {what}"),
    }
}

pub fn schema(value: &SchemaCatalogue, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "StateEngine API {} — {} registered operations",
        value.api,
        value.ops.len()
    )?;
    for operation in &value.ops {
        writeln!(out, "  {}", operation.name)?;
    }
    writeln!(
        out,
        "Use --json for the complete input, output and error schemas."
    )
}

pub(super) fn first_launch(
    home: &str,
    root: &str,
    agent: &str,
    next: &NextStep,
    out: &mut impl Write,
) -> io::Result<()> {
    let command = se_core::ops::AgentCommand::from_argv(vec![
        "se".into(),
        "--home".into(),
        home.into(),
        "launch".into(),
        agent.into(),
        "--detach".into(),
    ]);
    let Some(command) = command else {
        return next_step(next, out);
    };
    let mut text = next.text.clone();
    let command = if let Some(instruction) = text.strip_prefix("In cmd.exe, ") {
        match command.for_cmd() {
            Some(command) => command,
            None => {
                // The friendly name can require a different shell than the
                // original ID-based command; change its instruction too.
                text = format!("Open PowerShell, then {instruction}");
                command
            }
        }
    } else {
        command
    };
    writeln!(out, "From the project folder {root}:")?;
    writeln!(out, "{text}: {}", command.command)
}

pub fn next_step(value: &NextStep, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "{}: {}", value.text, value.command)
}

fn count(value: Option<u64>) -> String {
    value
        .map(|count| count.to_string())
        .unwrap_or_else(|| "unknown".into())
}

pub(super) fn assignments(
    value: &se_core::ops::AssignmentPage,
    out: &mut impl Write,
) -> io::Result<()> {
    if value.page.items().is_empty() && value.page.window().complete() {
        writeln!(out, "{}", value.status.unwrap_or_default().empty_label())?;
    }
    for row in value.page.items() {
        let assignee = row
            .assignee_name
            .as_deref()
            .unwrap_or(row.assignee.as_str());
        let preview = match &row.preview {
            Some(Read::Present { value }) => format!("  {value}"),
            Some(Read::Absent { checked }) => format!("  ({checked})"),
            Some(Read::Unknown { what }) => format!("  (request text unknown: {what})"),
            Some(Read::Unreadable { reason, .. }) => {
                format!("  (request text unreadable: {reason})")
            }
            None => String::new(),
        };
        writeln!(out, "{}  {assignee}  {}{preview}", row.id, row.state)?;
    }
    omissions(&value.page, out)
}

/// Why items were left out, in plain words.
pub(super) fn omission_reason(reason: Option<OmissionReason>) -> &'static str {
    match reason {
        Some(OmissionReason::Limit) => "page limit",
        Some(OmissionReason::Budget) => "byte budget",
        Some(OmissionReason::Unreadable) => "unreadable source",
        Some(OmissionReason::SourceIncomplete) => "incomplete source",
        None => "reason unavailable",
    }
}

pub(super) fn omissions<T>(page: &Page<T>, out: &mut impl Write) -> io::Result<()> {
    if !page.window().complete() {
        let omitted = page.window().omitted();
        let reason = omission_reason(omitted.reason);
        writeln!(out, "Omitted: {} ({reason})", count(omitted.count))?;
    }
    if let Some(cursor) = page.next() {
        writeln!(out, "Continue with --cursor {cursor}")?;
    }
    Ok(())
}

pub(super) fn repo_line(git: &GitView, out: &mut impl Write) -> io::Result<()> {
    let mut line = match git.commits {
        Some(commits) => format!(
            "Existing repo: {commits} commit{}",
            if commits == 1 { "" } else { "s" }
        ),
        // A history walk that outlived its deadline says so; the facts that
        // did settle are still reported beside it rather than withheld.
        None => "Existing repo: commit count unknown".to_owned(),
    };
    if let Some(branch) = &git.branch {
        line.push_str(" on ");
        line.push_str(&terminal::line(branch));
    }
    if git.uncommitted == Some(true) {
        line.push_str("; uncommitted changes left untouched");
    }
    if let Some(observation) = &git.observation
        && observation.basis == "watched"
    {
        let state = if git.uncommitted == Some(false) {
            "watched clean"
        } else {
            "watched"
        };
        line.push_str(&format!(
            "; {state}, last reconciled {}",
            observation.reconciled_at
        ));
        if let Some(age) = observation.age_seconds.filter(|age| *age > 3) {
            line.push_str(&format!(" ({age}s ago)"));
        }
        if let Some(last) = &observation.last_notification_at {
            line.push_str(&format!("; last notification {last}"));
        } else {
            line.push_str("; no notifications since the watch started");
        }
    }
    writeln!(out, "{line}.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_launch_names_powershell_when_a_friendly_name_cannot_use_cmd() -> io::Result<()> {
        for agent in ["Build!", "Build%TEMP%", "Build\"quoted"] {
            let next = NextStep {
                text: "In cmd.exe, launch your first agent".into(),
                command: "se --home C:\\state launch ag_saved --detach".into(),
                argv: vec![],
            };
            let mut output = Vec::new();
            first_launch("C:\\state", "C:\\repo", agent, &next, &mut output)?;
            let output = String::from_utf8(output).map_err(io::Error::other)?;
            assert!(output.contains("Open PowerShell, then launch your first agent:"));
            assert!(!output.contains("In cmd.exe,"));
            assert!(output.contains(agent));
        }
        Ok(())
    }

    #[test]
    fn first_launch_keeps_cmd_when_every_friendly_argument_is_representable() -> io::Result<()> {
        let next = NextStep {
            text: "In cmd.exe, launch your first agent".into(),
            command: String::new(),
            argv: vec![],
        };
        let mut output = Vec::new();
        first_launch(
            "C:\\state home",
            "C:\\repo",
            "Build agent",
            &next,
            &mut output,
        )?;
        let output = String::from_utf8(output).map_err(io::Error::other)?;
        assert!(output.contains("In cmd.exe, launch your first agent: se --home \"C:\\state home\" launch \"Build agent\" --detach"));
        Ok(())
    }
}
