use se_core::ops::{EventOutput, HistoryEvent};
use se_types::{Read, terminal};
use std::io::{self, Write};
#[path = "event/tool.rs"]
mod tool;
pub(super) fn output(
    value: &EventOutput,
    hints: super::CommandHints<'_>,
    out: &mut impl Write,
) -> io::Result<()> {
    match value {
        EventOutput::Present(value) | EventOutput::Other(Read::Present { value }) => {
            present(value, false, out)?;
            continuation(value, hints, out)?;
            writeln!(out, "Use --json for full event details.")
        }
        EventOutput::Other(Read::Absent { checked }) => {
            writeln!(out, "Event not found. Checked: {}", terminal::line(checked))
        }
        EventOutput::Other(Read::Unreadable { source, reason, .. }) => {
            writeln!(
                out,
                "Event unreadable from {}: {}",
                terminal::line(source),
                terminal::line(reason)
            )
        }
        EventOutput::Other(Read::Unknown { what }) => {
            writeln!(out, "Event observation unknown: {}", terminal::line(what))
        }
    }
}
fn present(value: &HistoryEvent, conversation_page: bool, out: &mut impl Write) -> io::Result<()> {
    let meta_kind = (value.kind == "transcript.event")
        .then(|| {
            value
                .payload
                .pointer("/metadata/kind")
                .and_then(serde_json::Value::as_str)
        })
        .flatten();
    let heading = meta_kind
        .and_then(transcript_event_heading)
        .unwrap_or_else(|| title(&value.kind));
    writeln!(
        out,
        "{} — {}",
        terminal::line(heading),
        terminal::line(&value.project.name)
    )?;
    writeln!(out, "  Event: {}", value.event_id)?;
    writeln!(out, "  By: {}", terminal::line(&value.actor.name))?;
    writeln!(out, "  At: {}", value.recorded_at)?;
    if meta_kind == Some("captured-tool") {
        return tool::render(value.payload.pointer("/metadata/captured_tool"), out);
    }
    if matches!(
        meta_kind,
        Some("acp-permission-refusal" | "acp-permission-approval")
    ) {
        if let Some(detail) = value
            .payload
            .pointer("/metadata/message")
            .and_then(serde_json::Value::as_str)
        {
            let label = if meta_kind == Some("acp-permission-approval") {
                "Action"
            } else {
                "Reason"
            };
            fact(label, &terminal::line(detail), out)?;
        }
        return Ok(());
    }
    let notice = (conversation_page
        && value.kind == "session.turn"
        && value
            .payload
            .pointer("/role")
            .and_then(serde_json::Value::as_str)
            == Some("user"))
    .then(|| value.payload.pointer("/body/text"))
    .flatten()
    .and_then(serde_json::Value::as_str)
    .and_then(se_core::mail_notice::parse);
    if let Some(notice) = notice {
        writeln!(
            out,
            "  Mail-notice text abbreviated; use --json or read this event by ID for the complete text."
        )?;
        // Anything appended after the notice is the user's own text: keep it.
        if !notice.trailing.is_empty() {
            fact("Text after the notice", notice.trailing, out)?;
        }
        return Ok(());
    }
    // Select the useful facts from the public projection. Never recursively
    // dump its storage/provenance envelope into a person's conversation view.
    for (label, path) in summary_fields(&value.kind) {
        if let Some(field) = value.payload.pointer(path) {
            match field {
                serde_json::Value::String(text) => {
                    let text = match (value.kind.as_str(), *path) {
                        ("profile.saved", "/profile/permission") => {
                            super::labels::stored_permission(text)
                        }
                        ("profile.saved", "/profile/provider") => {
                            super::labels::stored_provider(text)
                        }
                        _ => text,
                    };
                    fact(label, text, out)?;
                }
                serde_json::Value::Null if erased(&value.payload, path) => {
                    fact(label, "(forgotten by the owner; the text was erased)", out)?
                }
                serde_json::Value::Bool(value) => fact(label, &value.to_string(), out)?,
                serde_json::Value::Number(value) => fact(label, &value.to_string(), out)?,
                serde_json::Value::Array(items) => {
                    let joined = items
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    if !joined.is_empty() {
                        fact(label, &joined, out)?;
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn transcript_event_heading(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "captured-tool" => "Tool action",
        "acp-permission-refusal" => "Permission refused",
        "acp-permission-approval" => "Permission approved",
        "acp-autonomous-update" => "Agent continued on its own",
        "acp-helper-update" => "Helper session update",
        "acp-helper-truncated" => "Helper output truncated",
        "acp-echo-divergence" => "Prompt echo differed",
        "acp-autonomous-truncated" => "Autonomous output truncated",
        "acp-prompt-error" => "Prompt failed",
        _ => return None,
    })
}

fn title(kind: &str) -> &str {
    match kind {
        "session.turn" => "Conversation message",
        "session.turn_published" => "Published turn",
        "message.sent" => "Message sent",
        "message.work_sent" => "Project message sent",
        "working_state.set" => "Working notes saved",
        "principal.registered" => "Identity registered",
        "principal.renamed" => "Identity renamed",
        "principal.role_updated" => "Identity role updated",
        "agent.retired" => "Temporary agent retired",
        "agent.moved" => "Agent moved to another home",
        "profile.saved" => "Agent settings saved",
        "grant.recorded" => "Agent creation permission changed",
        "decision.proposed" => "Decision proposed",
        "decision.rejected" => "Decision rejected",
        "decision.retracted" => "Decision withdrawn",
        "decision.ratified" => "Decision approved",
        "decision.superseded" => "Decision replaced",
        "message.read" => "Message read",
        "message.dismissed" => "Message dismissed",
        "message.delivered" => "Message delivered",
        "message.superseded" => "Message replaced",
        "transcript.event" => "Provider activity",
        "capture.suppressed" => "Conversation recording limited",
        "alias.imported" => "Imported name linked",
        "legacy.retained" => "Original imported data retained",
        "import.started" => "Import started",
        "import.progress" => "Import progress",
        "import.finished" => "Import finished",
        "import.unreadable" => "Import source unreadable",
        other => other,
    }
}

/// A text field whose sibling `erased` flag says the owner forgot it.
fn erased(payload: &serde_json::Value, path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(parent, _)| {
        payload.pointer(&format!("{parent}/erased")) == Some(&serde_json::Value::Bool(true))
    })
}
/// A sliced event read whose text [`present`] printed names the bytes it
/// showed and the exact command, as the same caller, that reads the rest.
fn continuation(
    value: &HistoryEvent,
    hints: super::CommandHints<'_>,
    out: &mut impl Write,
) -> io::Result<()> {
    let shown = summary_fields(&value.kind);
    let Some(slice) = ["/body", "/prose"]
        .into_iter()
        .filter(|path| {
            shown
                .iter()
                .any(|(_, field)| field.strip_suffix("/text") == Some(*path))
        })
        .filter_map(|path| value.payload.pointer(path))
        .find(|slice| slice.get("complete") == Some(&serde_json::Value::Bool(false)))
    else {
        return Ok(());
    };
    let number = |key| slice.get(key).and_then(serde_json::Value::as_u64);
    let (Some(offset), Some(total)) = (number("offset"), number("bytes")) else {
        return Ok(());
    };
    let next = number("next_offset");
    writeln!(
        out,
        "  Text shown: bytes {offset}..{} of {total}.",
        next.unwrap_or(total)
    )?;
    let Some(next) = next else {
        return Ok(());
    };
    let seat = match hints.act_as {
        None => String::new(),
        Some(seat) => match se_core::ops::AgentCommand::quoted_word(seat) {
            Some(quoted) => format!(" --as {quoted}"),
            // No portable command names this seat; the offset still does.
            None => return writeln!(out, "  Continue from --offset {next}."),
        },
    };
    writeln!(
        out,
        "  Read the rest with: {}{seat} --project {} history --event {} --offset {next}",
        super::se_prefix(hints.home),
        value.project.id,
        value.event_id
    )
}

fn fact(label: &str, text: &str, out: &mut impl Write) -> io::Result<()> {
    let mut lines = text.split('\n');
    writeln!(out, "  {label}: {}", lines.next().unwrap_or_default())?;
    for line in lines {
        writeln!(out, "    {line}")?;
    }
    Ok(())
}

fn summary_fields(kind: &str) -> &'static [(&'static str, &'static str)] {
    match kind {
        "session.turn" => &[("Role", "/role"), ("Text", "/body/text")],
        "session.turn_published" => &[
            ("Agent", "/agent/name"),
            ("Role", "/role"),
            ("Harness", "/harness"),
            ("Model", "/model/model"),
            ("Text", "/prose/text"),
            ("Decision", "/prose/decision/title"),
            ("Input tokens", "/usage/input_tokens"),
            ("Output tokens", "/usage/output_tokens"),
            ("Files changed", "/diff/files_changed"),
        ],
        "message.sent" | "message.work_sent" => &[
            ("To", "/to/name"),
            ("Kind", "/kind"),
            ("Text", "/body/text"),
        ],
        "working_state.set" => &[("Agent", "/agent/name"), ("Text", "/body/text")],
        "principal.registered" | "principal.renamed" | "principal.role_updated" => {
            &[("Name", "/name"), ("Role", "/role")]
        }
        "agent.retired" => &[
            ("Agent", "/agent/name"),
            ("Reason", "/reason"),
            ("Final session", "/final_session"),
        ],
        "agent.moved" => &[("Agent", "/agent/name"), ("Moved to", "/to")],
        "profile.saved" => &[
            ("Agent", "/agent/name"),
            ("Profile", "/profile/named_profile"),
            ("Provider", "/profile/provider"),
            ("Permissions", "/profile/permission"),
            ("Model", "/profile/model"),
            ("Effort", "/profile/effort"),
        ],
        "grant.recorded" => &[
            ("Principal", "/principal/name"),
            ("Can create agents for", "/key/AgentCanCreate"),
            ("Active", "/active"),
        ],
        "decision.proposed" => &[
            ("Key", "/key"),
            ("Statement", "/statement/text"),
            ("Rationale", "/rationale/text"),
        ],
        "decision.rejected" | "decision.retracted" => {
            &[("Decision", "/decision_id"), ("Reason", "/reason/text")]
        }
        "decision.ratified" => &[("Decision", "/decision_id")],
        "decision.superseded" => &[
            ("Previous decision", "/prior"),
            ("Replacement", "/replacement"),
        ],
        "message.read" | "message.dismissed" | "message.delivered" => {
            &[("Message", "/message_id"), ("Recipient", "/recipient/name")]
        }
        "message.superseded" => &[("Message", "/message_id"), ("Replacement", "/replacement")],
        "transcript.event" => &[
            ("Provider event", "/metadata/kind"),
            ("Type", "/metadata/subtype"),
            ("Message", "/metadata/message"),
            ("Count", "/metadata/count"),
        ],
        "capture.suppressed" => &[("Count", "/count"), ("Reason", "/reason")],
        "alias.imported" => &[("Alias", "/alias"), ("Principal", "/principal/name")],
        "legacy.retained" => &[("Family", "/family")],
        "import.started" => &[("Format", "/format")],
        "import.progress" => &[("Family", "/family"), ("Source rows", "/source_rows")],
        "import.finished" => &[("Complete", "/complete")],
        "import.unreadable" => &[("Family", "/family"), ("Reason", "/reason")],
        "project.moved" => &[("From", "/from"), ("To", "/to"), ("Head", "/head")],
        _ => &[],
    }
}

pub(super) fn page(
    value: &se_core::ops::HistoryPage,
    hints: super::CommandHints<'_>,
    out: &mut impl Write,
) -> io::Result<()> {
    for event in value.page.items() {
        present(event, true, out)?;
        continuation(event, hints, out)?;
    }
    if value.page.items().is_empty() {
        writeln!(
            out,
            "No events in this history page. Pass --all to include lifecycle and raw provider events."
        )?;
    }
    if let Some(cursor) = value.page.next() {
        writeln!(out, "Continue the same command with --cursor {cursor}")?;
    }
    if !value.page.window().complete() {
        writeln!(
            out,
            "This history page is incomplete; its JSON window describes the remaining omissions."
        )?;
    }
    writeln!(out, "Use --json for full event details.")?;
    Ok(())
}

pub(super) fn search_page_at(
    value: &se_core::ops::SearchPage,
    home: Option<&std::path::Path>,
    out: &mut impl Write,
) -> io::Result<()> {
    for hit in value.page.items() {
        let suffix = if hit.body_complete { "" } else { " (snippet)" };
        writeln!(out, "{} rev {}{suffix}", hit.event_id, hit.revision)?;
        writeln!(out, "  {}", hit.snippet)?;
    }
    if value.page.items().is_empty() {
        writeln!(out, "No matches in this search page.")?;
    }
    if value.erased > 0 {
        writeln!(out, "Omitted {} erased candidate(s).", value.erased)?;
    }
    if let Some(cursor) = value.page.next() {
        writeln!(out, "Continue the same search with --cursor {cursor}")?;
    }
    if !value.page.window().complete() {
        writeln!(
            out,
            "This search page is incomplete; its JSON window describes the remaining omissions."
        )?;
    }
    let se = super::se_prefix(home);
    writeln!(
        out,
        "Use {se} history --event ID to read a full event, or --json for structured hits."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use se_core::ops::HistoryEvent;
    use serde_json::json;
    type Check = Result<(), Box<dyn std::error::Error>>;

    fn event(kind: &str, payload: serde_json::Value) -> Result<HistoryEvent, se_types::SeError> {
        Ok(HistoryEvent {
            event_id: se_types::EventId::from_parts(1_700_000_000_000, [8; 10])?,
            position: se_types::Cursor::new("1")?,
            recorded_at: "2026-12-21T00:00:00Z".into(),
            project: se_core::ops::Named {
                id: se_types::ProjectId::from_parts(1, [10; 10])?,
                name: "demo".into(),
            },
            actor: se_types::ActorRef {
                kind: "agent".into(),
                id: "ag_test".into(),
                name: "writer".into(),
            },
            writer: se_types::Writer::Direct,
            read_at: se_types::Cursor::new("1")?,
            kind: kind.into(),
            payload,
        })
    }

    fn hint(
        value: &HistoryEvent,
        act_as: Option<&str>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let mut out = Vec::new();
        let hints = super::super::CommandHints { home: None, act_as };
        super::continuation(value, hints, &mut out)?;
        Ok(String::from_utf8(out)?)
    }

    /// Protects: only a sliced text the event renderer printed claims bytes
    /// shown, and its continuation runs as the same `--as` seat.
    #[test]
    fn continuation_names_only_printed_text_as_the_same_caller() -> Check {
        let sliced =
            json!({"text": "abc", "offset": 0, "bytes": 10, "next_offset": 3, "complete": false});
        let turn = event("session.turn", json!({"role": "assistant", "body": sliced}))?;
        let owner = hint(&turn, None)?;
        assert!(owner.contains("Text shown: bytes 0..3 of 10."), "{owner}");
        assert!(
            owner.contains("Read the rest with: se --project prj_"),
            "{owner}"
        );
        assert!(
            owner.ends_with("--offset 3\n") && !owner.contains("--as"),
            "{owner}"
        );
        let seat = hint(&turn, Some("Review Seat"))?;
        assert!(
            seat.contains("se --as 'Review Seat' --project prj_"),
            "{seat}"
        );
        let published = event("session.turn_published", json!({"prose": sliced}))?;
        assert!(hint(&published, None)?.contains("--offset 3"));
        for kind in ["legacy.retained", "import.unreadable", "transcript.event"] {
            let unprinted = event(kind, json!({"body": sliced, "prose": sliced}))?;
            assert_eq!(hint(&unprinted, Some("Review Seat"))?, "", "{kind}");
        }
        Ok(())
    }
}
