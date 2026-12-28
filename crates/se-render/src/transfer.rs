//! Plain results of carrying an agent between data homes. The names, reasons
//! and labels in them may come from a bundle someone else wrote.
use se_core::ops::{
    AgentExportOutput, AgentImportOutput, AgentMoveOutput,
    agent_transfer::{ImportOutcome, OmittedTurns, argument, bundle},
};
use se_types::terminal;
use std::io::{self, Write};

/// Without a file the bundle itself is the output, ready to redirect: the
/// same bytes a file would hold.
pub(super) fn export(value: &AgentExportOutput, out: &mut impl Write) -> io::Result<()> {
    if let Some(value) = &value.bundle {
        let bytes = bundle::encode(value).map_err(io::Error::other)?;
        return out.write_all(&bytes);
    }
    writeln!(out, "Agent {}: exported", terminal::line(&value.agent.name))?;
    exported(value, out)?;
    if let Some(moved) = &value.moved {
        return writeln!(
            out,
            "This agent was already moved to {} at {}.",
            terminal::line(&moved.to),
            moved.moved_at
        );
    }
    writeln!(
        out,
        "It still runs here too. To close it here, export again with --move-to HOME."
    )
}

pub(super) fn moved(value: &AgentMoveOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Agent {}: moved to {}",
        terminal::line(&value.agent.name),
        terminal::line(&value.to)
    )?;
    match &value.export {
        Some(export) => exported(export, out)?,
        None => writeln!(
            out,
            "Original receipt replayed; the bundle was written then. Run `se agent export` for another copy."
        )?,
    }
    writeln!(
        out,
        "It no longer launches or changes here; its history stays readable with `se history`."
    )?;
    receipt(&value.commit, out)
}

fn exported(value: &AgentExportOutput, out: &mut impl Write) -> io::Result<()> {
    if let Some(path) = &value.path {
        writeln!(
            out,
            "Bundle: {} ({} bytes)",
            terminal::line(path),
            value.bytes
        )?;
    }
    carried(value.sessions, value.turns, value.working_note, out)?;
    if value.redacted > 0 {
        writeln!(out, "Credentials removed from {} texts.", value.redacted)?;
    }
    warnings(&value.warnings, out)?;
    writeln!(
        out,
        "Not in the bundle: messages, assignments, sign-ins, and the provider's own conversations."
    )
}

pub(super) fn imported(value: &AgentImportOutput, out: &mut impl Write) -> io::Result<()> {
    let agent = &value.agent;
    writeln!(
        out,
        "Agent {}: {} into {}",
        terminal::line(&agent.name),
        match value.outcome {
            ImportOutcome::Imported => "imported",
            ImportOutcome::Existing => "already imported",
        },
        terminal::line(&value.project.name)
    )?;
    writeln!(
        out,
        "ID: {}; it was {} in {}",
        agent.id,
        terminal::preview_line(&value.source.agent_id, 64, "…"),
        terminal::preview_line(&value.source.project, 128, "…")
    )?;
    writeln!(
        out,
        "Provider: {}; permission profile: {}",
        super::labels::harness(agent.provider, agent.harness.as_deref()),
        terminal::line(&agent.profile)
    )?;
    if let Some(model) = &agent.model {
        writeln!(out, "Model: {}", terminal::line(model))?;
    }
    if let Some(role) = &agent.role {
        writeln!(out, "Role: {}", terminal::line(role))?;
    }
    if value.external {
        writeln!(
            out,
            "External seat: connect your own client with `se mcp --stdio --as {}`.",
            argument(&agent.name)
        )?;
    }
    carried(value.sessions, value.turns, value.working_note, out)?;
    omitted(&value.omitted, out)?;
    if value.unsupported.is_empty() {
        writeln!(out, "Everything in the bundle was kept.")?;
    } else {
        writeln!(out, "Not kept from the bundle:")?;
        for field in &value.unsupported {
            writeln!(
                out,
                "  {} ({}): {}",
                terminal::line(&field.path),
                field.count,
                terminal::line(&field.reason)
            )?;
        }
    }
    warnings(&value.warnings, out)?;
    writeln!(out, "No process started.")?;
    receipt(&value.commit, out)
}

fn carried(sessions: u64, turns: u64, note: bool, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "History: {turns} turns in {sessions} conversations; working note: {}",
        if note { "yes" } else { "none" }
    )
}

fn omitted(value: &OmittedTurns, out: &mut impl Write) -> io::Result<()> {
    if value.total() == 0 {
        return Ok(());
    }
    writeln!(
        out,
        "Left in the original home: {} turns ({} older, {} too large, {} erased, {} unreadable)",
        value.total(),
        value.older,
        value.oversized,
        value.erased,
        value.unreadable
    )
}

fn warnings(values: &[String], out: &mut impl Write) -> io::Result<()> {
    for value in values {
        writeln!(out, "Note: {}", terminal::line(value))?;
    }
    Ok(())
}

fn receipt(value: &se_types::WriteReceipt, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Event: {}; request key: {}",
        value.event_id, value.idempotency_key
    )
}
