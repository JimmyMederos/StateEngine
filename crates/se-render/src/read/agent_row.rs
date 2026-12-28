//! Shared agent row ordering, badges, header, external-seat, and crew-state formatting.
use se_core::ops::{AgentRow, AgentStateView, ExternalSeatView};
use se_types::terminal;
use std::io::{self, Write};

pub(crate) fn order_with_children(items: &[AgentRow]) -> Vec<(&'static str, &AgentRow)> {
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

pub(crate) fn agent_badge(agent: &AgentRow) -> &'static str {
    if agent.moved.is_some() {
        return " [moved]";
    }
    match (agent.ephemeral, agent.retired) {
        (true, true) => " [temp, retired]",
        (true, false) => " [temp]",
        (false, true) => " [retired]",
        (false, false) => "",
    }
}

pub(crate) fn render_external_seat(
    indent: &str,
    ext: &ExternalSeatView,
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

pub(crate) fn render_agent_header(
    indent: &str,
    agent: &AgentRow,
    unread_label: &str,
    has_refusal: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    let idle_question = matches!(
        &agent.last_reply,
        Some(se_types::Read::Present { value }) if value.ends_with_question
    );
    let state = match &agent.state {
        Some(state) if agent.session.state != "never-launched" => {
            let approval_label = if agent.pending_approvals.is_empty() {
                "waiting for owner approval"
            } else {
                "needs your approval"
            };
            crew_state_with(state, approval_label, idle_question)
        }
        _ if agent.session.state == "never-launched" => "not started yet".into(),
        _ => agent.session.state.clone(),
    };
    let state = terminal::line(&state);
    let refusal = if has_refusal {
        " — tool request refused"
    } else {
        ""
    };
    writeln!(
        out,
        "  {indent}Agent {}{}: {state} — unread messages {unread_label}{refusal}",
        terminal::line(&agent.name),
        agent_badge(agent),
    )?;
    if let Some(mismatch) = live_profile_mismatch_note(agent) {
        writeln!(
            out,
            "    {indent}Permission profile: {}{mismatch}",
            terminal::line(&agent.profile),
        )?;
    }
    if let Some(ext) = &agent.external_seat {
        render_external_seat(indent, ext, out)?;
    }
    Ok(())
}

/// "working for 4m", "idle for 2h 5m", or the bare state when its start is unknown.
pub(crate) fn peer_crew_state(state: &AgentStateView) -> String {
    crew_state_with(state, "waiting for owner approval", false)
}

fn crew_state_with(state: &AgentStateView, approval_label: &str, idle_question: bool) -> String {
    let label = match state.state.as_str() {
        "approval-needed" => approval_label,
        "attention" => "needs attention",
        "idle" if idle_question => "idle (asked a question)",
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

pub(crate) fn live_profile_mismatch_note(row: &AgentRow) -> Option<String> {
    if !matches!(
        row.session.state.as_str(),
        "running" | "starting" | "stopping"
    ) {
        return None;
    }
    match row.session.permission_profile.as_ref()? {
        se_types::Read::Present { value: live } if live != &row.profile => Some(format!(
            " (applies at next launch; the running session is still {})",
            terminal::line(live)
        )),
        se_types::Read::Unknown { .. } => Some(
            " (launch-time profile unrecorded; the running session keeps its launch-time permissions until restarted)".into(),
        ),
        se_types::Read::Unreadable { .. } => Some(
            " (running session profile unreadable; the running session keeps its launch-time permissions until restarted)".into(),
        ),
        se_types::Read::Present { .. } | se_types::Read::Absent { .. } => None,
    }
}

pub(crate) fn render_idle_last_reply(
    indent: &str,
    agent: &AgentRow,
    out: &mut impl Write,
) -> io::Result<()> {
    let is_idle = agent
        .state
        .as_ref()
        .is_some_and(|state| state.state == "idle");
    if !is_idle {
        return Ok(());
    }
    let Some(se_types::Read::Present { value: reply }) = &agent.last_reply else {
        return Ok(());
    };
    if reply.text.is_empty() {
        return Ok(());
    }
    let text = terminal::line(&reply.text);
    if reply.ends_with_question {
        let prefix = if reply.truncated { "… " } else { "" };
        writeln!(out, "{indent}Last reply (question): {prefix}{text}")
    } else {
        let suffix = if reply.truncated { " …" } else { "" };
        writeln!(out, "{indent}Last reply: {text}{suffix}")
    }
}
