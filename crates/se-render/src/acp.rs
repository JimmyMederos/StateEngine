use se_core::ops::AcpRuntimeView;
use se_types::Read;
use std::io::{self, Write};
pub(super) fn runtime(
    value: &Read<AcpRuntimeView>,
    prefix: &str,
    out: &mut impl Write,
) -> io::Result<()> {
    match value {
        Read::Present { value } => {
            writeln!(out, "{prefix}Agent activity: {}", value.activity)?;
            if let Some(mode) = &value.mode {
                writeln!(
                    out,
                    "{prefix}Provider mode: {mode} (provider's internal mode, not StateEngine preset)"
                )?;
            }
            if let Some(warning) = &value.stderr_warning {
                writeln!(
                    out,
                    "{prefix}Provider warning: {}",
                    se_types::terminal::line(&warning.summary)
                )?;
            }
            if matches!(value.activity.as_str(), "working" | "cancelling")
                && let Some(seconds) = value.silent_seconds.filter(|s| *s >= 30)
            {
                writeln!(
                    out,
                    "{prefix}Silence: no provider events for {}",
                    format_silence(seconds)
                )?;
            }
            if let Some(reason) = &value.last_permission_refusal {
                writeln!(
                    out,
                    "{prefix}Tool request refused: {}",
                    se_types::terminal::line(reason)
                )?;
            }
            if let Some(reply) = &value.provisional_reply
                && !reply.text.is_empty()
            {
                writeln!(
                    out,
                    "{prefix}Provisional reply ({} earlier bytes omitted): {}",
                    reply.omitted_bytes,
                    se_types::terminal::line(&reply.text)
                )?;
            }
            if let Some(failure) = &value.failure {
                writeln!(
                    out,
                    "{prefix}Protocol failed: {}",
                    se_types::terminal::line(&failure.message())
                )?;
                if let Ok(remedy) = failure.remedy(&se_types::RenderCx::default())
                    && !remedy.text.is_empty()
                {
                    writeln!(
                        out,
                        "{prefix}Recovery: {}",
                        se_types::terminal::line(&remedy.text)
                    )?;
                }
            }
        }
        Read::Absent { checked } => {
            writeln!(out, "{prefix}Protocol connection: absent ({checked})")?
        }
        Read::Unknown { what } => writeln!(out, "{prefix}Protocol connection: unknown ({what})")?,
        Read::Unreadable { reason, .. } => {
            writeln!(out, "{prefix}Protocol connection: unreadable ({reason})")?
        }
    }
    Ok(())
}

fn format_silence(seconds: u64) -> String {
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3600 {
        let (mins, rem) = (seconds / 60, seconds % 60);
        if rem == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m {rem}s")
        }
    } else {
        format!("{}h {}m", seconds / 3600, (seconds % 3600) / 60)
    }
}

/// Latest permission refusal for this agent. A live ACP runtime owns its
/// current turn's refusal state (cleared when a new turn starts); saved
/// session transcript refusals are only used when no live runtime is present.
pub(super) fn latest_refusal(agent: &se_core::ops::AgentRow) -> Option<&str> {
    match &agent.acp_runtime {
        Some(Read::Present { value }) => value.last_permission_refusal.as_deref(),
        _ => {
            if let Read::Present { value: events } = &agent.session.transcript.transcript_events {
                return events
                    .iter()
                    .find(|event| event.record.kind == "acp-permission-refusal")
                    .and_then(|event| event.record.message.as_deref());
            }
            None
        }
    }
}

/// Surface a factual note when a launched agent is idle, stopped, or needs
/// attention while unread messages are still sitting in its inbox.
pub(super) fn unread_attention_note(
    agent: &se_core::ops::AgentRow,
    out: &mut impl Write,
) -> io::Result<()> {
    if agent.session.state == "never-launched" {
        return Ok(());
    }
    let Some(unread) = agent.unread.filter(|n| *n > 0) else {
        return Ok(());
    };
    let state = agent.state.as_ref().map(|s| s.state.as_str());
    let label = match state {
        Some("idle") => "idle",
        Some("stopped") => "stopped",
        Some("attention") => "needing attention",
        _ => return Ok(()),
    };
    let noun = if unread == 1 {
        "message remains"
    } else {
        "messages remain"
    };
    writeln!(
        out,
        "    Unread inbox: {unread} {noun} unread while {label}; this agent has not read them yet."
    )
}

/// Render live pending Owner tool-approval requests with sanitized tool/summary
/// text and exact copy-paste approve/deny commands.
pub(super) fn pending_approvals(
    approvals: &[se_core::ops::PendingApprovalView],
    indent: &str,
    out: &mut impl Write,
) -> io::Result<()> {
    for item in approvals {
        writeln!(
            out,
            "    {indent}Needs approval ({}): {} — {}",
            se_types::terminal::line(&item.approval_id),
            se_types::terminal::line(&item.tool),
            se_types::terminal::line(&item.summary)
        )?;
        writeln!(
            out,
            "    {indent}Run: se approve {}  |  se deny {}",
            se_types::terminal::line(&item.approval_id),
            se_types::terminal::line(&item.approval_id)
        )?;
    }
    Ok(())
}

pub(super) fn render_external_seat(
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
