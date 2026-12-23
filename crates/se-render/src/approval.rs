//! The Owner's approval list: each request in one line, and in full whenever
//! that line leaves something out.
use se_core::ops::{ApprovalGrantScope, PendingApprovalView, RedactedToolRequest};
use se_types::terminal;
use serde_json::Value;
use std::io::{self, Write};

const FIELD: &str = "    ";
const TEXT: &str = "      | ";

pub fn pending(
    item: &PendingApprovalView,
    home: &std::path::Path,
    out: &mut impl Write,
) -> io::Result<()> {
    let se = super::se_prefix(Some(home));
    let id = terminal::line(&item.approval_id);
    writeln!(
        out,
        "{id}  {} ({})  {} — {}",
        terminal::line(&item.agent_name),
        item.provider.id(),
        terminal::line(&item.tool),
        terminal::line(&item.summary),
    )?;
    if !item.summary_complete {
        match &item.request {
            Some(request) => {
                writeln!(
                    out,
                    "  The line above leaves something out. Full request (secrets redacted):"
                )?;
                full_request(request, out)?;
            }
            None => writeln!(
                out,
                "  The line above leaves something out, and the full request did not fit in this list. Answer other approvals first, or narrow the list with --project, then run `{se} approve` again."
            )?,
        }
        if item.request.is_some() && !item.request_complete {
            writeln!(
                out,
                "  This request is also incomplete. Deny it if you need to see the missing part."
            )?;
        }
    }
    if item.request.as_ref().is_some_and(|r| r.terminal_escaped) {
        writeln!(
            out,
            "  This request held control or invisible characters. They are shown escaped, as text such as \\u{{1b}}."
        )?;
    }
    match item.grant.map(|grant| grant.scope) {
        Some(ApprovalGrantScope::Turn) => writeln!(
            out,
            "  Approving grants this for the rest of the agent's turn, not for one call."
        )?,
        Some(ApprovalGrantScope::Once) | None => {}
    }
    writeln!(out, "  Approve: {se} approve {id}  |  Deny: {se} deny {id}")
}

fn full_request(request: &RedactedToolRequest, out: &mut impl Write) -> io::Result<()> {
    for (name, text) in [
        ("title", &request.title),
        ("kind", &request.kind),
        ("name", &request.name),
        ("folder", &request.cwd),
        ("reason", &request.policy_reason),
    ] {
        if let Some(text) = text {
            field(name, text, out)?;
        }
    }
    for path in &request.prioritized_targets {
        field("target", path, out)?;
    }
    for (name, value) in [
        ("locations", &request.locations),
        ("input", &request.raw_input),
        ("content", &request.content),
    ] {
        if let Some(value) = value {
            tree(name, value, out)?;
        }
    }
    for (name, value) in &request.metadata {
        tree(name, value, out)?;
    }
    for gap in &request.omitted {
        let at = terminal::line(&gap.field);
        match gap.bytes {
            Some(bytes) => writeln!(out, "{FIELD}Left out: {bytes} bytes at {at}")?,
            None => writeln!(out, "{FIELD}Left out: {at} (the harness did not send it)")?,
        }
    }
    Ok(())
}

fn tree(name: &str, value: &Value, out: &mut impl Write) -> io::Result<()> {
    match value {
        Value::String(text) => field(name, text, out),
        Value::Object(fields) if !fields.is_empty() => fields
            .iter()
            .try_for_each(|(key, value)| tree(&format!("{name}.{key}"), value, out)),
        Value::Array(items) if !items.is_empty() => items
            .iter()
            .enumerate()
            .try_for_each(|(index, value)| tree(&format!("{name}[{index}]"), value, out)),
        other => field(name, &other.to_string(), out),
    }
}

/// Text of several lines keeps them, each behind a mark, so no request can
/// print a line that looks like StateEngine's own.
fn field(name: &str, text: &str, out: &mut impl Write) -> io::Result<()> {
    let name = terminal::line(name);
    if !text.contains('\n') {
        return writeln!(out, "{FIELD}{name}: {}", terminal::line(text));
    }
    writeln!(out, "{FIELD}{name}:")?;
    text.split('\n')
        .try_for_each(|line| writeln!(out, "{TEXT}{}", terminal::text(line)))
}
