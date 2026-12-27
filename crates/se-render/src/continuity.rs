use super::read::named::Names;
use se_core::ops::continuity::{HandoffOutput, Omission, ResumeOutput};
use se_types::{Read, code::EditedFile};
use std::io::{self, Write};
pub fn handoff(value: &HandoffOutput, out: &mut impl Write) -> io::Result<()> {
    write!(out, "{}", value.text)?;
    if !value.text.ends_with('\n') {
        writeln!(out)?;
    }
    Ok(())
}
pub(super) fn resume_at(
    value: &ResumeOutput,
    home: Option<&std::path::Path>,
    out: &mut impl Write,
) -> io::Result<()> {
    if !value.summary.is_empty() {
        writeln!(out, "{}", value.summary)?;
    }
    let (p, a) = (&value.principal.project, &value.principal.agent);
    let names = Names::from_pairs([
        (p.id.to_string(), p.name.clone()),
        (a.id.to_string(), a.name.clone()),
    ]);
    status_header(value, out)?;
    working_state_section(value, &names, out)?;
    summary_section(value, &names, out)?;
    waiting_section(value, &names, out)?;
    work_section(value, out)?;
    changed_section(value, out)?;
    assignments_section(value, home, out)?;
    orientation_section(value, out)?;
    followup_sections(value, &names, out)?;
    continue_command(value, home, out)
}
fn status_header(value: &ResumeOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "{}",
        if value.principal.preview {
            "Saved agent context"
        } else {
            "Who am I?"
        }
    )?;
    let status = if value.principal.preview {
        match value.resume_status.as_str() {
            "ready" => "saved context available",
            "needs_read"
                if !value.unread.items().is_empty() || !value.required_reads.is_empty() =>
            {
                "saved context; unread messages below"
            }
            "needs_read" => "partial saved context; more available below",
            "integrity_blocked" => "some saved context could not be read",
            other => other,
        }
    } else {
        &value.resume_status
    };
    writeln!(
        out,
        "{} in {} — context read: {}{}",
        value.principal.agent.name,
        value.principal.project.name,
        status,
        if value.principal.preview {
            " (owner preview; no messages marked read)"
        } else {
            ""
        }
    )?;
    if let Some(captain) = &value.captain {
        writeln!(out, "Captain: {}", captain.name)?;
    }
    if let Some(peers) = value.active_peers {
        writeln!(out, "Other active sessions: {peers}")?;
    }
    if let Some(session) = &value.principal.session_id {
        writeln!(out, "Session: {session}")?;
    }
    writeln!(
        out,
        "This reads saved context only; provider sign-in and task completion are not checked."
    )
}
/// What the working tree holds that no commit has yet, when Atlas attached it.
fn work_section(value: &ResumeOutput, out: &mut impl Write) -> io::Result<()> {
    let Some(found) = &value.orientation else {
        return Ok(());
    };
    let work = match (&found.work, &found.work_note) {
        (Some(work), _) => work,
        (None, Some(note)) => {
            return writeln!(
                out,
                "\nWhat is unfinished?\n  {}",
                se_types::terminal::line(note)
            );
        }
        (None, None) => return Ok(()),
    };
    writeln!(out, "\nWhat is unfinished?")?;
    if work.changed == Some(0) {
        writeln!(out, "  Every change is committed.")?;
    }
    let whose = |file: &EditedFile| {
        let by = file
            .by
            .as_ref()
            .map(|by| format!(" by {}", se_types::terminal::line(by)));
        let ago = file.minutes_ago.map(|m| match m {
            0..60 => format!(", {m} min ago"),
            60..2880 => format!(", {} h ago", m / 60),
            _ => format!(", {} days ago", m / 1440),
        });
        format!("{}{}", by.unwrap_or_default(), ago.unwrap_or_default())
    };
    for file in &work.uncommitted {
        writeln!(
            out,
            "  not committed: {}{}",
            se_types::terminal::line(&file.path),
            whose(file)
        )?;
    }
    for left in &work.leftovers {
        let now = left
            .now
            .as_ref()
            .map(|now| format!(", now {}", se_types::terminal::line(now)));
        writeln!(
            out,
            "  still says {}{}: {}:{}",
            se_types::terminal::line(&left.name),
            now.unwrap_or_default(),
            se_types::terminal::line(&left.path),
            left.line
        )?;
    }
    for file in &work.also_edited {
        writeln!(
            out,
            "  also edited: {}{}",
            se_types::terminal::line(&file.path),
            whose(file)
        )?;
    }
    match work.more {
        Some(0) => Ok(()),
        Some(more) => writeln!(out, "  {more} more: se atlas impact --diff"),
        None => writeln!(out, "  There may be more: se atlas impact --diff"),
    }
}
/// The Atlas map, when attached.
fn orientation_section(value: &ResumeOutput, out: &mut impl Write) -> io::Result<()> {
    let Some(orientation) = &value.orientation else {
        return Ok(());
    };
    writeln!(out, "\nWhere are things?")?;
    match (&orientation.map, &orientation.map_note) {
        (Some(map), _) => {
            writeln!(
                out,
                "Atlas map of {} indexed files{}{}:",
                map.files,
                if map.current { "" } else { ", not yet current" },
                if map.complete { "" } else { ", shortened" }
            )?;
            let areas: Vec<_> = map
                .areas
                .iter()
                .map(|(area, files)| format!("{} {files}", se_types::terminal::line(area)))
                .collect();
            if !areas.is_empty() {
                writeln!(out, "  areas: {}", areas.join(" · "))?;
            }
            for hub in &map.hubs {
                let decls: Vec<_> = hub
                    .declarations
                    .iter()
                    .map(|d| se_types::terminal::line(d).into_owned())
                    .collect();
                writeln!(
                    out,
                    "  {} ({} importers): {}",
                    se_types::terminal::line(&hub.path),
                    hub.importers,
                    decls.join(", ")
                )?;
            }
        }
        (None, Some(note)) => {
            writeln!(out, "No Atlas map: {}.", se_types::terminal::line(note))?;
        }
        (None, None) => (),
    }
    Ok(())
}

fn assignments_section(
    value: &ResumeOutput,
    home: Option<&std::path::Path>,
    out: &mut impl Write,
) -> io::Result<()> {
    let (links, more) = match &value.orientation {
        Some(legacy) if value.summary.is_empty() => (&legacy.assignments, legacy.more_assignments),
        _ => (&value.assignments, value.more_assignments),
    };
    if !links.is_empty() || more {
        writeln!(out, "Your open assignments:")?;
        for link in links {
            writeln!(
                out,
                "  {} {}{}",
                link.id,
                link.state,
                link.preview
                    .as_deref()
                    .map(|text| format!(" — {text}"))
                    .unwrap_or_default()
            )?;
        }
        if more {
            writeln!(
                out,
                "  More may exist: {} --project {} assignment list",
                super::se_prefix(home),
                plain_label(
                    &value.principal.project.name,
                    value.principal.project.id.as_str()
                )
            )?;
        }
    }
    Ok(())
}
fn working_state_section(
    value: &ResumeOutput,
    names: &Names,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(out, "\nWhat was I doing?")?;
    match &value.working_state {
        Read::Present { value } => {
            writeln!(out, "Working state (revision {}):", value.value.revision)?;
            // A delta caller holds only its cursor, so say plainly whether this
            // text arrived after that cursor. Never imply a comparison nobody made.
            match (value.changed, value.changed_why.as_deref()) {
                (Some(true), _) => writeln!(out, "Changed since your cursor.")?,
                (Some(false), _) => writeln!(out, "Unchanged since your cursor.")?,
                (None, Some(why)) => writeln!(out, "Change since your cursor unknown: {why}.")?,
                (None, None) => (),
            }
            writeln!(out, "{}", value.value.text)?;
            if let Some(command) = &value.command {
                writeln!(out, "Full working state: {}", names.rewrite_text(command))?;
            }
        }
        Read::Absent { .. } if value.principal.preview => {
            writeln!(out, "No separate progress notes were saved.")?;
            if !value.recent_turns.is_empty() {
                writeln!(
                    out,
                    "Saved conversation messages follow under What changed?."
                )?;
            } else if value
                .omissions
                .iter()
                .any(|item| item.section == "recent_turns")
            {
                writeln!(
                    out,
                    "Saved conversation messages are outside this context window; use the continuation below."
                )?;
            }
        }
        Read::Absent { .. } => writeln!(out, "No saved working state.")?,
        Read::Unknown { what } => writeln!(out, "Working state unknown: {what}")?,
        Read::Unreadable { source, reason, .. } => {
            writeln!(out, "Working state unreadable at {source}: {reason}")?
        }
    }
    Ok(())
}
/// What the provider wrote down when it last shortened the conversation.
fn summary_section(value: &ResumeOutput, names: &Names, out: &mut impl Write) -> io::Result<()> {
    let Some(summary) = &value.provider_summary else {
        return Ok(());
    };
    writeln!(
        out,
        "\nThe provider's summary at {} [{}]:\n{}",
        summary.at, summary.event_id, summary.preview
    )?;
    if !summary.tail.is_empty() {
        writeln!(out, "[...]\n{}", summary.tail)?;
    }
    if let Some(omitted) = summary.omitted_bytes
        && !summary.command.is_empty()
    {
        let command = names.rewrite_text(&summary.command);
        writeln!(out, "{omitted} bytes left out; full summary: {command}")?;
    }
    Ok(())
}
fn waiting_section(value: &ResumeOutput, names: &Names, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "\nWhat's waiting?")?;
    for message in value.unread.items() {
        writeln!(
            out,
            "Unread from {} [{}]: {}",
            message.from.name, message.id, message.body.text
        )?;
        if let Some(command) = &message.body.command {
            writeln!(out, "Read in full: {}", names.rewrite_text(command))?;
        }
    }
    if value.unread.items().is_empty() && value.unread.window().complete() {
        writeln!(out, "No unread messages in this snapshot.")?;
    }
    Ok(())
}
fn changed_section(value: &ResumeOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "\nWhat changed?")?;
    if value.since.is_none() {
        writeln!(
            out,
            "Recent context; use --since with the returned cursor for later changes."
        )?;
    } else if value.since.as_ref() == Some(&value.cursor)
        && value.resume_status != "integrity_blocked"
    {
        writeln!(out, "Nothing changed since that cursor.")?;
    } else if value.recent_turns.is_empty()
        && !value
            .omissions
            .iter()
            .any(|item| item.section == "recent_turns")
    {
        writeln!(
            out,
            "No new captured turns since that cursor; pending work and omissions follow."
        )?;
    }
    super::transcript::render(&value.transcript, out)
}
fn followup_sections(value: &ResumeOutput, names: &Names, out: &mut impl Write) -> io::Result<()> {
    for turn in &value.recent_turns {
        writeln!(
            out,
            "Recent {} turn at {} [{}]: {}",
            turn.role, turn.at, turn.event_id, turn.preview
        )?;
        if let Some(omitted) = turn.omitted_bytes {
            writeln!(out, "[{omitted} bytes omitted] {}", turn.tail)?;
        }
        if !turn.complete && !turn.command.is_empty() {
            writeln!(out, "Full turn: {}", names.rewrite_text(&turn.command))?;
        }
    }
    for required in &value.required_reads {
        writeln!(
            out,
            "Required {} read {}: {}",
            required.kind, required.id, required.why
        )?;
    }
    // A provider's summary saved as metadata is in no listing of turns, and
    // the command that reads it reads nothing else.
    let alone = |omitted: &Omission| omitted.section == "provider_summary";
    for omitted in &value.omissions {
        let raw_command = if !omitted.command.is_empty() {
            &omitted.command
        } else if alone(omitted) {
            &omitted.tool
        } else {
            let lends = |other: &&Omission| !alone(other) && !other.command.is_empty();
            let mut others = value.omissions.iter().filter(lends);
            others
                .clone()
                .find(|other| other.tool == omitted.tool)
                .or_else(|| others.find(|other| other.section == "recovery_commands"))
                .map_or(&omitted.tool, |other| &other.command)
        };
        writeln!(
            out,
            "Omitted {} ({}; {}): {}",
            omitted.section,
            omitted
                .count
                .map(|count| format!("{count} {}", omitted.unit.as_deref().unwrap_or("item(s)")))
                .unwrap_or_else(|| "count unavailable".into()),
            omitted.reason,
            names.rewrite_text(raw_command)
        )?;
    }
    for attention in &value.attention {
        writeln!(out, "Attention: {attention}")?;
    }
    writeln!(
        out,
        "Context bytes: {} of {}; context complete: {}",
        value.budget.used_bytes, value.budget.limit_bytes, value.complete
    )
}
fn plain_label<'a>(name: &'a str, id: &'a str) -> &'a str {
    if super::read::named::plain(name) {
        name
    } else {
        id
    }
}
fn continue_command(
    value: &ResumeOutput,
    home: Option<&std::path::Path>,
    out: &mut impl Write,
) -> io::Result<()> {
    let project_label = plain_label(
        &value.principal.project.name,
        value.principal.project.id.as_str(),
    );
    let agent_label = plain_label(
        &value.principal.agent.name,
        value.principal.agent.id.as_str(),
    );
    write!(
        out,
        "Continue: {} --project {project_label} resume --since {}",
        super::se_prefix(home),
        value.cursor
    )?;
    if value.principal.preview {
        write!(out, " --preview {agent_label}")?;
    }
    writeln!(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_core::ops::continuity::{Budget, ContinuityPrincipal};
    use se_types::{AgentId, Cursor, Named, Page, ProjectId, Read, Window, code::*};

    fn sample_resume(since: Option<Cursor>) -> io::Result<ResumeOutput> {
        let project =
            ProjectId::from_parts(1_700_000_000_000, [1; 10]).map_err(io::Error::other)?;
        let agent = AgentId::from_parts(1_700_000_000_000, [2; 10]).map_err(io::Error::other)?;
        let cursor = Cursor::new("c1").map_err(io::Error::other)?;
        let window: Window = serde_json::from_value(serde_json::json!({
            "limit": 1,
            "complete": true,
            "omitted": {"count": 0, "reason": null}
        }))
        .map_err(io::Error::other)?;
        let unread = Page::new(Vec::new(), window, None).map_err(io::Error::other)?;
        Ok(ResumeOutput {
            schema_version: 1,
            resume_status: "ready".into(),
            summary: String::new(),
            assignments: Vec::new(),
            more_assignments: false,
            captain: None,
            active_peers: None,
            principal: ContinuityPrincipal {
                project: Named {
                    id: project,
                    name: "demo".into(),
                },
                agent: Named {
                    id: agent,
                    name: "alice".into(),
                },
                session_id: None,
                preview: true,
            },
            generated_at: "2026-01-01T00:00:00Z".into(),
            since,
            complete: true,
            budget: Budget {
                limit_bytes: 8192,
                used_bytes: 512,
            },
            working_state: Read::Absent {
                checked: "none".into(),
            },
            unread,
            required_reads: Vec::new(),
            recent_turns: Vec::new(),
            provider_summary: None,
            transcript: se_core::ops::transcript::View::default(),
            code_changes: None,
            code_status: None,
            orientation: None,
            omissions: Vec::new(),
            attention: Vec::new(),
            cursor,
        })
    }

    #[test]
    fn open_work_sanitizes_newlines_in_paths_and_names() -> io::Result<()> {
        let mut output = sample_resume(None)?;
        output.orientation = Some(Orientation {
            map: None,
            map_note: Some("note\nFORGED_MAP_LINE".into()),
            work: Some(OpenWork {
                changed: Some(1),
                uncommitted: vec![EditedFile {
                    path: "src/ok.rs\n  FORGED: malicious".into(),
                    by: Some("bob\nFORGED_BY".into()),
                    minutes_ago: Some(2),
                }],
                leftovers: vec![LeftoverLine {
                    name: "sym\nFORGED_SYM".into(),
                    now: Some("new\nFORGED_NOW".into()),
                    path: "src/a.rs\nFORGED_LEFT".into(),
                    line: 4,
                }],
                also_edited: Vec::new(),
                more: Some(0),
            }),
            work_note: None,
            assignments: Vec::new(),
            more_assignments: false,
        });
        let mut buf = Vec::new();
        work_section(&output, &mut buf)?;
        orientation_section(&output, &mut buf)?;
        let rendered = String::from_utf8_lossy(&buf);
        assert!(
            !rendered
                .lines()
                .any(|line| line.trim_start().starts_with("FORGED")),
            "newline injection forged a line:\n{rendered}"
        );
        Ok(())
    }

    /// Bug: a cut summary without its command was given one that lists turns,
    /// where a summary saved as metadata never is.
    #[test]
    fn a_cut_summary_and_other_omissions_never_borrow_each_others_command() -> io::Result<()> {
        let left = |section: &str, command: &str| Omission {
            section: section.into(),
            count: Some(1),
            unit: None,
            reason: "byte budget".into(),
            tool: "stateengine_event_read".into(),
            command: command.into(),
            argv: Vec::new(),
        };
        let listing = "se history --kind session.turn";
        let shown = |omissions| -> io::Result<String> {
            let mut value = sample_resume(None)?;
            value.omissions = omissions;
            let mut out = Vec::new();
            resume_at(&value, None, &mut out)?;
            Ok(String::from_utf8_lossy(&out).into_owned())
        };
        let turns = left("recent_turns", listing);
        let text = shown(vec![turns.clone(), left("provider_summary", "")])?;
        assert_eq!(text.matches(listing).count(), 1, "{text}");
        let own = left("provider_summary", "se history --event ev_1");
        let text = shown(vec![own, left("recent_turns", ""), turns])?;
        assert_eq!(text.matches("--event ev_1").count(), 1, "{text}");
        assert_eq!(text.matches(listing).count(), 2, "{text}");
        // Nor does the read that restores the other commands stand in for it.
        let mut shared = left("recovery_commands", "se resume --budget 65536");
        shared.tool = "stateengine_resume".into();
        let (summary, turns) = (left("provider_summary", ""), left("recent_turns", ""));
        let text = shown(vec![summary, turns, shared])?;
        let restored = "(1 item(s); byte budget): se resume --budget 65536";
        assert!(
            text.contains(&format!("Omitted recent_turns {restored}")),
            "{text}"
        );
        assert!(
            !text.contains(&format!("Omitted provider_summary {restored}")),
            "{text}"
        );
        Ok(())
    }

    #[test]
    fn resume_with_recent_turns_omission_never_claims_no_new_captured_turns()
    -> Result<(), Box<dyn std::error::Error>> {
        let event_id = se_types::EventId::from_parts(1_700_000_000_000, [3; 10])?;
        let mut output = sample_resume(Some(Cursor::new("c0")?))?;
        output
            .recent_turns
            .push(se_core::ops::continuity::RecentTurn {
                event_id,
                role: "user".into(),
                at: "2026-01-01T00:00:00Z".into(),
                preview: "finish the export and verify all checks".into(),
                tail: String::new(),
                omitted_bytes: None,
                complete: true,
                bytes: 39,
                command: "se event read ev1".into(),
                argv: vec!["event".into(), "read".into(), "ev1".into()],
            });
        let mut wire = serde_json::to_value(&output)?;
        wire.as_object_mut()
            .ok_or_else(|| io::Error::other("resume json object"))?
            .insert("schema".into(), "se.resume/v1".into());
        let mut encoded = Vec::new();
        se_types::terminal::write_json(&mut encoded, &wire)?;
        let base = encoded.len();
        output.budget.limit_bytes = base as u32;
        output.budget.used_bytes = base as u64;
        let orientation = Orientation {
            map: None,
            map_note: None,
            work: Some(OpenWork {
                changed: Some(1),
                uncommitted: vec![EditedFile {
                    path: "src/lib.rs".into(),
                    by: None,
                    minutes_ago: Some(1),
                }],
                leftovers: Vec::new(),
                also_edited: Vec::new(),
                more: Some(0),
            }),
            work_note: None,
            assignments: Vec::new(),
            more_assignments: false,
        };
        se_core::orientation::attach_resume(&mut output, orientation)?;
        let mut buf = Vec::new();
        resume_at(&output, None, &mut buf)?;
        let rendered = String::from_utf8_lossy(&buf);
        assert!(
            !rendered.contains("No new captured turns"),
            "omitted recent turns must not render as no new captured turns:\n{rendered}"
        );
        assert!(
            rendered.contains("recent_turns"),
            "rendered resume should mention recent_turns omission:\n{rendered}"
        );
        Ok(())
    }
}
