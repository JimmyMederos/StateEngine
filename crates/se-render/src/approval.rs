//! The Owner's approval list: each request in one line, and in full whenever
//! that line leaves something out.
use se_core::ops::{
    ApprovalGrantScope, ApprovalOptionKind, OmissionReason, PendingApprovalView,
    RedactedToolRequest,
};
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
                "  This request is also incomplete or disputed. Deny it if you need to see all of it."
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
    if let Some(request) = &item.request {
        offered(request, &format!("{se} approve {id}"), out)?;
    }
    writeln!(out, "  Approve: {se} approve {id}  |  Deny: {se} deny {id}")
}

fn offered(request: &RedactedToolRequest, approve: &str, out: &mut impl Write) -> io::Result<()> {
    if request.options.is_empty() {
        return Ok(());
    }
    writeln!(out, "  The harness offers these answers:")?;
    for option in &request.options {
        let does = match option.kind {
            ApprovalOptionKind::AllowOnce => "allows this call",
            ApprovalOptionKind::AllowAlways => "also allows later calls, never sent",
            ApprovalOptionKind::RejectOnce => "rejects this call",
            ApprovalOptionKind::RejectAlways => "also rejects later calls, never sent",
        };
        let (id, name) = (terminal::line(&option.id), terminal::line(&option.name));
        writeln!(out, "{FIELD}{id}: {name} ({does})")?;
    }
    let approvals = request
        .options
        .iter()
        .filter(|option| option.kind == ApprovalOptionKind::AllowOnce);
    if approvals.count() > 1 {
        writeln!(
            out,
            "  Several of them allow this call. Name one: {approve} --option ID"
        )?;
    }
    Ok(())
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
    if !request.from_earlier_update.is_empty() {
        let places = request.from_earlier_update.join(", ");
        field("taken from an earlier update", &places, out)?;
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
        match (gap.reason, gap.bytes) {
            (Some(OmissionReason::EarlierUpdateDiffers), _) => writeln!(
                out,
                "{FIELD}Disputed: {at} (an earlier update for this call says something else, shown as earlier.*)"
            )?,
            (None, Some(bytes)) => writeln!(out, "{FIELD}Left out: {bytes} bytes at {at}")?,
            (None, None) => writeln!(out, "{FIELD}Left out: {at} (the harness did not send it)")?,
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
