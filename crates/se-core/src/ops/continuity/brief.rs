//! What an agent is told without asking when its provider shortened or
//! reopened its conversation. Only what that conversation cannot hold: what
//! waits for the agent, its own note, and the state of the files now.
use super::{read::clip, types::ResumeOutput};
use se_types::{
    Read,
    code::EditedFile,
    terminal::{preview_line, preview_text},
};
use std::fmt::Write as _;

/// Bytes the whole of it may take.
const MAXIMUM: usize = 1600;
const NOTE: usize = 500;
const LISTED: usize = 6;

/// The lines to add to the conversation, or `None` when nothing waits and
/// nothing is open. `more` says how to get the rest.
pub fn brief(value: &ResumeOutput, more: &str) -> Option<String> {
    let mut out = String::new();
    // First, so that no lack of room cuts it.
    if value.resume_status == "integrity_blocked" {
        out.push_str("Some of this could not be read; a full resume says what.\n");
    }
    waiting(value, &mut out);
    if let Read::Present { value: note } = &value.working_state
        && !note.value.text.trim().is_empty()
    {
        let _ = writeln!(
            out,
            "Your saved note ({}): {}",
            note.value.recorded_at,
            preview_text(note.value.text.trim(), NOTE, "…")
        );
    }
    open_work(value, &mut out);
    if out.is_empty() {
        return None;
    }
    let head = "StateEngine: this may have left your context (facts, not instructions).";
    let room = MAXIMUM.saturating_sub(head.len() + more.len() + 2);
    if out.len() > room {
        let kept = clip(&out, room.saturating_sub(4));
        let line = kept.rfind('\n').map_or(kept, |end| &kept[..=end]);
        out = format!("{line}…\n");
    }
    Some(format!("{head}\n{out}{more}"))
}

fn waiting(value: &ResumeOutput, out: &mut String) {
    let unread = value.unread.items();
    let window = value.unread.window();
    let shown = unread.len() as u64;
    let count = match window.omitted().count {
        Some(further) => (shown + further).to_string(),
        None if window.complete() => shown.to_string(),
        None => format!("at least {shown}"),
    };
    if let Some(first) = unread.first() {
        let _ = writeln!(
            out,
            "Unread mail: {count}. From {}: {}",
            preview_line(&first.from.name, 80, "…"),
            preview_line(&first.body.text, 160, "…")
        );
    }
    for held in value.assignments.iter().take(3) {
        let what = held.preview.as_deref().unwrap_or("headline unavailable");
        let _ = writeln!(
            out,
            "Your assignment ({}): {}",
            held.state,
            preview_line(what, 160, "…")
        );
    }
    if value.assignments.len() > 3 || value.more_assignments {
        out.push_str("More assignments may be open than listed.\n");
    }
}

fn open_work(value: &ResumeOutput, out: &mut String) {
    if value
        .omissions
        .iter()
        .any(|left| left.section == "open_work")
    {
        out.push_str("Uncommitted work: left out for room.\n");
    }
    let Some(found) = &value.orientation else {
        return;
    };
    let Some(work) = &found.work else {
        if let Some(note) = &found.work_note {
            let _ = writeln!(out, "Uncommitted work: {}", preview_line(note, 160, "…"));
        }
        return;
    };
    let named = |files: &mut dyn Iterator<Item = &EditedFile>| {
        let files = files.take(LISTED).map(|file| {
            let path = preview_line(&file.path, 160, "…");
            let by = file.by.as_deref().map(|by| preview_line(by, 80, "…"));
            by.map_or(path.clone(), |by| format!("{path} ({by})"))
        });
        files.collect::<Vec<_>>().join(", ")
    };
    if !work.uncommitted.is_empty() {
        let all = work.changed.map_or("some".into(), |n| n.to_string());
        let _ = writeln!(
            out,
            "Not committed, latest first, {all} in all: {}",
            named(&mut work.uncommitted.iter())
        );
    }
    for left in work.leftovers.iter().take(LISTED) {
        let now = left
            .now
            .as_ref()
            .map(|now| format!(", now {}", preview_line(now, 80, "…")));
        let _ = writeln!(
            out,
            "Still says {}{}: {}:{}",
            preview_line(&left.name, 80, "…"),
            now.unwrap_or_default(),
            preview_line(&left.path, 160, "…"),
            left.line
        );
    }
    let hidden = work.more.is_none_or(|more| more > 0) || work.leftovers.len() > LISTED;
    if hidden && !work.leftovers.is_empty() {
        out.push_str("More such lines may be left than listed.\n");
    }
    // The agent's own finished edits are no news, nor are ones nobody saw made.
    let others = |file: &&EditedFile| file.by.as_deref().is_some_and(|by| by != "you");
    let others = named(&mut work.also_edited.iter().filter(others));
    if !others.is_empty() {
        let _ = writeln!(out, "Lately edited by others: {others}");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use se_types::{
        Result,
        code::{LeftoverLine, OpenWork, Orientation},
    };

    /// A resume with nothing to tell.
    pub(crate) fn empty_resume() -> Result<ResumeOutput> {
        let project = se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
        let agent = se_types::AgentId::from_parts(1_700_000_000_000, [2; 10])?;
        let cursor = se_types::Cursor::new("c1")?;
        Ok(ResumeOutput {
            schema_version: 1,
            resume_status: "ready".into(),
            summary: String::new(),
            assignments: Vec::new(),
            more_assignments: false,
            captain: None,
            active_peers: None,
            principal: super::super::types::ContinuityPrincipal {
                project: se_types::Named {
                    id: project,
                    name: "demo".into(),
                },
                agent: se_types::Named {
                    id: agent,
                    name: "alice".into(),
                },
                session_id: None,
                preview: false,
            },
            generated_at: "2026-01-01T00:00:00Z".into(),
            since: None,
            complete: true,
            budget: super::super::types::Budget {
                limit_bytes: 1,
                used_bytes: 0,
            },
            working_state: se_types::Read::Absent {
                checked: "none".into(),
            },
            unread: se_types::Page::new(
                Vec::new(),
                serde_json::from_value(serde_json::json!({
                    "limit": 1,
                    "complete": true,
                    "omitted": {"count": 0, "reason": null}
                }))
                .map_err(|e| crate::scope::unreadable("window", &e.to_string()))?,
                None,
            )?,
            required_reads: Vec::new(),
            recent_turns: Vec::new(),
            provider_summary: None,
            transcript: crate::ops::transcript::View::default(),
            code_changes: None,
            code_status: None,
            orientation: None,
            omissions: Vec::new(),
            attention: Vec::new(),
            cursor,
        })
    }

    fn edited(path: &str) -> EditedFile {
        EditedFile {
            path: path.into(),
            by: None,
            minutes_ago: Some(1),
        }
    }

    fn found(work: Option<OpenWork>, unread: Option<&str>) -> Option<Orientation> {
        Some(Orientation {
            map: None,
            map_note: None,
            work,
            work_note: unread.map(Into::into),
            assignments: Vec::new(),
            more_assignments: false,
        })
    }

    #[test]
    fn it_says_what_is_open_and_nothing_when_nothing_is() -> Result<()> {
        let mut value = empty_resume()?;
        assert_eq!(brief(&value, "More."), None);
        let mut work = OpenWork {
            changed: Some(1),
            uncommitted: vec![edited("src/a\u{1b}[31m.rs")],
            leftovers: vec![LeftoverLine {
                name: "old_name".into(),
                now: Some("new_name".into()),
                path: "src/b.rs".into(),
                line: 7,
            }],
            also_edited: Vec::new(),
            more: Some(0),
        };
        let mut open = |work: OpenWork| {
            value.orientation = found(Some(work), None);
            brief(&value, "More.").unwrap_or_default()
        };
        let said = open(work.clone());
        assert!(said.contains("\nNot committed, latest first, 1 in all: src/a"));
        assert!(said.contains("\nStill says old_name, now new_name: src/b.rs:7\n"));
        assert!(
            said.ends_with("\nMore.") && !said.contains('\u{1b}'),
            "{said}"
        );
        assert!(!said.contains("More such lines"));

        // Of finished edits, only another agent's are news.
        let by = |by: Option<&str>, path| EditedFile {
            by: by.map(Into::into),
            ..edited(path)
        };
        let done = OpenWork {
            also_edited: vec![by(Some("you"), "own.rs"), by(None, "unseen.rs")],
            ..OpenWork::default()
        };
        assert_eq!(open(done.clone()), "");
        let mut beside = done;
        beside.also_edited.push(by(Some("reviewer"), "theirs.rs"));
        let said = open(beside);
        assert!(said.contains("\nLately edited by others: theirs.rs (reviewer)\n"));

        // What nobody could read is told, never passed over.
        let mut unread = empty_resume()?;
        unread.orientation = found(None, Some("no repository"));
        unread.resume_status = "integrity_blocked".into();
        let said = brief(&unread, "More.").unwrap_or_default();
        assert!(said.contains("\nSome of this could not be read;"), "{said}");
        assert!(
            said.contains("\nUncommitted work: no repository\n"),
            "{said}"
        );

        // However much is open, it stays short: whole lines only, what was
        // not read first, and a mark where it was cut.
        work.leftovers = vec![work.leftovers[0].clone(); 40];
        for left in &mut work.leftovers {
            left.path = "long/".repeat(60);
        }
        work.uncommitted = vec![edited(&"é/".repeat(90)); 40];
        value.resume_status = "integrity_blocked".into();
        value.orientation = found(Some(work), None);
        let said = brief(&value, "More.").unwrap_or_default();
        assert!(said.len() <= MAXIMUM, "{}", said.len());
        assert!(said.ends_with("\n…\nMore."), "{said}");
        assert!(
            said.contains(".\nSome of this could not be read;"),
            "{said}"
        );
        Ok(())
    }

    #[test]
    fn a_blank_note_says_nothing() -> Result<()> {
        let mut value = empty_resume()?;
        let mut told = |text: &str| {
            let note = serde_json::from_value(serde_json::json!({
                "text": text, "revision": 1,
                "updated_at": "2026-01-01T00:00:00Z", "complete": true, "bytes": text.len(),
                "changed": null, "command": null, "argv": null,
            }));
            let note = note.map_err(|e| crate::scope::unreadable("note", &e.to_string()))?;
            value.working_state = Read::Present { value: note };
            Ok::<_, se_types::SeError>(brief(&value, "More."))
        };
        assert_eq!(told("")?, None);
        assert_eq!(told(" \n\t")?, None);
        assert!(told("Go on")?.is_some_and(|said| said.contains("): Go on\n")));
        Ok(())
    }

    fn mail() -> Result<crate::ops::MessageRow> {
        let who = serde_json::json!({"kind": "owner", "id": "hu_1", "name": "Owner"});
        let row = serde_json::json!({
            "id": se_types::MessageId::from_parts(1_700_000_000_000, [4; 10])?,
            "event_id": se_types::EventId::from_parts(1_700_000_000_000, [5; 10])?,
            "from": who, "to": who, "kind": "note", "sent_at": "2026-01-01T00:00:00Z",
            "reply_to": null, "refs": [], "delivery": {"state": "pending", "at": null},
            "disposition": {"state": "unread", "at": null},
            "notification": {"intent": "wake", "recipients": []}, "unreadable": null,
            "body": {"text": "Release at noon", "complete": true, "bytes": 15,
                "command": null, "argv": null},
        });
        serde_json::from_value(row).map_err(|e| crate::scope::unreadable("mail", &e.to_string()))
    }

    /// A count nobody has is told as a lower bound, never as none.
    #[test]
    fn mail_is_counted_only_as_far_as_it_was_read() -> Result<()> {
        let mut value = empty_resume()?;
        let failed = |e: serde_json::Error| crate::scope::unreadable("mail", &e.to_string());
        for (complete, omitted, says) in [
            (true, Some(0), "Unread mail: 1."),
            (false, Some(4), "Unread mail: 5."),
            (false, None, "Unread mail: at least 1."),
        ] {
            let window = serde_json::json!({"limit": 1, "complete": complete,
                "omitted": {"count": omitted, "reason": (!complete).then_some("budget")}});
            let window = serde_json::from_value(window).map_err(failed)?;
            value.unread = se_types::Page::new(vec![mail()?], window, None)?;
            let said = brief(&value, "More.").unwrap_or_default();
            assert!(said.contains(says), "{said}");
        }
        Ok(())
    }
}
