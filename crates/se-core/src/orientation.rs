//! First-turn orientation, fitted into the space the assembled packet left.
//! It is stateless context: nothing is acknowledged or advanced by showing it.
use crate::{
    ops::continuity::{ResumeOutput, SessionContextOutput, packet::wire_bytes},
    scope,
};
use se_types::{Result, code::Orientation};
use sha2::{Digest, Sha256};

/// Bytes an orientation may take, at most, in any packet.
pub const ALLOCATION: usize = 1536;

fn encoded(value: &Orientation) -> Result<usize> {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .map_err(|e| scope::unreadable("orientation encoding", &e.to_string()))
}

/// Drop whole entries until the orientation fits `limit`: assignments past
/// the first, then hubs, areas and open work. `None` when even the smallest
/// form does not fit; the caller then attaches nothing.
fn fit(mut value: Orientation, limit: usize) -> Result<Option<Orientation>> {
    let limit = limit.min(ALLOCATION);
    loop {
        if encoded(&value)? <= limit {
            return Ok(Some(value));
        }
        let map = value.map.as_mut();
        if value.assignments.len() > 1 {
            value.assignments.pop();
            value.more_assignments = true;
        } else if let Some(map) = map.filter(|map| !map.hubs.is_empty() || !map.areas.is_empty()) {
            if map.hubs.pop().is_none() {
                map.areas.pop();
            }
            map.complete = false;
        } else if value.map.take().is_some() {
            value.map_note = Some("left out by the packet byte budget".into());
        } else if let Some(work) = value.work.as_mut() {
            if !work.shorten() {
                value.work = None;
                value.work_note = Some("left out by the packet byte budget".into());
            }
        } else if value.assignments.pop().is_some() {
            value.more_assignments = true;
        } else if value.map_note.take().is_some() {
            // Keep `work_note` ahead of `map_note` under tight budgets.
        } else if value.work_note.as_deref() == Some("left out by the packet byte budget") {
            value.work_note = Some("omitted (budget)".into());
        } else {
            return Ok(None);
        }
    }
}

/// Attach to a resume packet without exceeding its byte budget.
pub fn attach_resume(output: &mut ResumeOutput, value: Orientation) -> Result<()> {
    if output.orientation.is_some() {
        return Ok(());
    }
    let had_work = value.work.is_some() || value.work_note.is_some();
    let base = wire_bytes("se.resume/v1", output)?;
    let mut limit = (output.budget.limit_bytes as usize).saturating_sub(base);
    let mut value = Some(value);
    while let Some(candidate) = value.take() {
        let Some(fitted) = fit(candidate, limit)? else {
            if had_work {
                note_omitted_work(output, base)?;
            }
            return Ok(());
        };
        output.orientation = Some(fitted.clone());
        for _ in 0..8 {
            let bytes = wire_bytes("se.resume/v1", output)? as u64;
            if bytes == output.budget.used_bytes {
                break;
            }
            output.budget.used_bytes = bytes;
        }
        let bytes = wire_bytes("se.resume/v1", output)?;
        if bytes <= output.budget.limit_bytes as usize {
            return Ok(());
        }
        output.orientation = None;
        output.budget.used_bytes = base as u64;
        limit = limit.saturating_sub(bytes - output.budget.limit_bytes as usize + 1);
        value = Some(fitted);
    }
    if had_work && output.orientation.is_none() {
        note_omitted_work(output, base)?;
    }
    Ok(())
}

/// Never silently drop `OpenWork` when the packet budget cannot hold even the
/// minimal `work_note`: record an explicit omission or attention notice if it
/// fits, and mark `complete = false`.
fn note_omitted_work(output: &mut ResumeOutput, base: usize) -> Result<()> {
    output.complete = false;
    let limit = output.budget.limit_bytes as usize;
    let omission = crate::ops::continuity::Omission {
        section: "open_work".into(),
        count: None,
        unit: None,
        reason: "byte_budget".into(),
        tool: "stateengine_atlas".into(),
        command: "se atlas impact --diff".into(),
        argv: vec!["atlas".into(), "impact".into(), "--diff".into()],
    };
    if !output.omissions.iter().any(|o| o.section == "open_work") {
        output.omissions.push(omission);
        if converge_resume_budget(output, limit)? {
            return Ok(());
        }
        output.omissions.pop();
        output.budget.used_bytes = base as u64;
    }
    let note = "open work omitted by byte budget".to_owned();
    if !output.attention.contains(&note) {
        output.attention.push(note);
        if converge_resume_budget(output, limit)? {
            return Ok(());
        }
        output.attention.pop();
        output.budget.used_bytes = base as u64;
    }
    if converge_resume_budget(output, limit)? {
        return Ok(());
    }
    while trim_for_budget(output) {
        if converge_resume_budget(output, limit)? {
            return Ok(());
        }
    }
    let bytes = wire_bytes("se.resume/v1", output)?;
    Err(se_types::SeError::too_large("resume packet", limit, bytes))
}

fn trim_for_budget(output: &mut ResumeOutput) -> bool {
    if let se_types::Read::Present { value } = &mut output.transcript.transcript_events
        && value.pop().is_some()
    {
        if let se_types::Read::Present { value: omitted } =
            &mut output.transcript.transcript_events_omitted
        {
            *omitted = omitted.saturating_add(1);
        }
        return true;
    }
    if output.summary.pop().is_some() {
        return true;
    }
    if output.attention.pop().is_some() {
        return true;
    }
    if let se_types::Read::Present { value } = &mut output.working_state
        && value.value.text.pop().is_some()
    {
        value.complete = false;
        return true;
    }
    if !output.recent_turns.is_empty() {
        let omitted = output.recent_turns.remove(0);
        crate::ops::continuity::packet::add_omission(
            output,
            "recent_turns",
            Some(1),
            crate::ops::AgentCommand {
                command: omitted.command,
                argv: omitted.argv,
            },
            "stateengine_event_read",
        );
        return true;
    }
    if let Some(omission) = output.omissions.iter_mut().find(|item| {
        item.section == "recent_turns" && (!item.command.is_empty() || !item.argv.is_empty())
    }) {
        omission.command.clear();
        omission.argv.clear();
        return true;
    }
    false
}

fn converge_resume_budget(output: &mut ResumeOutput, limit: usize) -> Result<bool> {
    for _ in 0..8 {
        let bytes = wire_bytes("se.resume/v1", output)? as u64;
        if bytes == output.budget.used_bytes {
            break;
        }
        output.budget.used_bytes = bytes;
    }
    Ok(wire_bytes("se.resume/v1", output)? <= limit)
}

/// Add the orientation to a JSON model input object, if it fits `byte_budget`.
fn insert(text: &str, value: Orientation, byte_budget: usize) -> Result<Option<String>> {
    let mut model: serde_json::Value =
        serde_json::from_str(text).map_err(|e| scope::unreadable("model input", &e.to_string()))?;
    let object = model
        .as_object_mut()
        .ok_or_else(|| scope::unreadable("model input", "object required"))?;
    if object.contains_key("orientation") {
        return Ok(None);
    }
    let mut limit = byte_budget.saturating_sub(text.len());
    let mut value = Some(value);
    while let Some(candidate) = value.take() {
        let Some(fitted) = fit(candidate, limit)? else {
            return Ok(None);
        };
        object.insert(
            "orientation".into(),
            serde_json::to_value(&fitted)
                .map_err(|e| scope::unreadable("orientation", &e.to_string()))?,
        );
        let encoded = serde_json::to_string(&object)
            .map_err(|e| scope::unreadable("model input", &e.to_string()))?;
        if encoded.len() <= byte_budget {
            return Ok(Some(encoded));
        }
        object.remove("orientation");
        limit = limit.saturating_sub(encoded.len() - byte_budget + 1);
        value = Some(fitted);
    }
    Ok(None)
}

/// The linked session consumer's model input gets the same orientation.
pub fn attach_context(
    output: &mut SessionContextOutput,
    value: Orientation,
    byte_budget: u32,
) -> Result<()> {
    let base = wire_bytes("secode.session-context-v1", output)?;
    let room = (byte_budget as usize).saturating_sub(base) + output.assembled_model_input.len();
    let Some(text) = insert(&output.assembled_model_input, value, room)? else {
        return Ok(());
    };
    let old_text = std::mem::replace(&mut output.assembled_model_input, text);
    let old_id = std::mem::replace(
        &mut output.packet_id,
        se_types::hex_lower(&Sha256::digest(output.assembled_model_input.as_bytes())),
    );
    let old_size = std::mem::replace(
        &mut output.byte_size,
        output.assembled_model_input.len() as u64,
    );
    if wire_bytes("secode.session-context-v1", output)? > byte_budget as usize {
        output.assembled_model_input = old_text;
        output.packet_id = old_id;
        output.byte_size = old_size;
    }
    Ok(())
}

/// Native consumers budget their raw model input directly.
pub fn attach_model_input(text: &mut String, value: Orientation, byte_budget: u32) -> Result<()> {
    if let Some(updated) = insert(text, value, byte_budget as usize)? {
        *text = updated;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_types::code::{EditedFile, LeftoverLine, OpenWork};

    /// Bug: with every uncommitted file trimmed away, the rest read as a
    /// checkout whose every change is committed.
    #[test]
    fn trimmed_open_work_still_counts_what_it_leaves_out() -> Result<()> {
        let file = |n: u8| EditedFile {
            path: format!("src/file{n}.rs"),
            by: None,
            minutes_ago: Some(u64::from(n)),
        };
        let left = LeftoverLine {
            name: "old".into(),
            now: Some("new".into()),
            path: "src/user.rs".into(),
            line: 7,
        };
        let whole = Orientation {
            map: None,
            map_note: None,
            work: Some(OpenWork {
                changed: Some(5),
                uncommitted: (0..5).map(file).collect(),
                leftovers: vec![left; 3],
                also_edited: (5..8).map(file).collect(),
                more: Some(0),
            }),
            work_note: None,
            assignments: Vec::new(),
            more_assignments: false,
        };
        for limit in 0..=ALLOCATION {
            let Some(fitted) = fit(whole.clone(), limit)? else {
                continue;
            };
            assert!(encoded(&fitted)? <= limit);
            let Some(work) = fitted.work else {
                assert!(fitted.work_note.is_some(), "silent at {limit} bytes");
                continue;
            };
            let shown = work.uncommitted.len() + work.leftovers.len() + work.also_edited.len();
            assert_eq!(work.more, Some(11 - shown as u64));
            assert_eq!(work.changed, Some(5));
        }
        Ok(())
    }

    fn sample_resume(summary: &str, since: Option<se_types::Cursor>) -> Result<ResumeOutput> {
        let project = se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
        let agent = se_types::AgentId::from_parts(1_700_000_000_000, [2; 10])?;
        let cursor = se_types::Cursor::new("c1")?;
        Ok(ResumeOutput {
            schema_version: 1,
            resume_status: "ready".into(),
            summary: summary.into(),
            assignments: Vec::new(),
            more_assignments: false,
            captain: None,
            active_peers: None,
            principal: crate::ops::continuity::ContinuityPrincipal {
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
            since,
            complete: true,
            budget: crate::ops::continuity::Budget {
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
            transcript: crate::ops::transcript::View::default(),
            code_changes: None,
            code_status: None,
            orientation: None,
            omissions: Vec::new(),
            attention: Vec::new(),
            cursor,
        })
    }

    fn sample_open_work() -> Orientation {
        Orientation {
            map: None,
            map_note: None,
            work: Some(OpenWork {
                changed: Some(2),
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
        }
    }

    #[test]
    fn attach_resume_never_silently_discards_open_work_on_tight_budget() -> Result<()> {
        let mut output = sample_resume(
            "alice in demo. No open assignments. 0 unread messages.",
            None,
        )?;
        let base = wire_bytes("se.resume/v1", &output)?;
        output.budget.limit_bytes = base as u32;
        output.budget.used_bytes = base as u64;
        attach_resume(&mut output, sample_open_work())?;
        assert!(
            !output.complete,
            "OpenWork omitted on exact-fit packet must mark complete = false"
        );
        let final_bytes = wire_bytes("se.resume/v1", &output)?;
        assert!(
            final_bytes <= output.budget.limit_bytes as usize,
            "final packet ({final_bytes}) must stay within budget ({})",
            output.budget.limit_bytes
        );
        assert_eq!(output.budget.used_bytes, final_bytes as u64);
        Ok(())
    }

    #[test]
    fn trim_for_budget_records_recent_turns_omission_when_dropping_turn() -> Result<()> {
        let event_id = se_types::EventId::from_parts(1_700_000_000_000, [3; 10])?;
        let mut output = sample_resume("", Some(se_types::Cursor::new("c0")?))?;
        output
            .recent_turns
            .push(crate::ops::continuity::RecentTurn {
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
        let base = wire_bytes("se.resume/v1", &output)?;
        output.budget.limit_bytes = base as u32;
        output.budget.used_bytes = base as u64;
        attach_resume(&mut output, sample_open_work())?;
        assert!(!output.complete);
        assert!(output.recent_turns.is_empty());
        assert!(
            output
                .omissions
                .iter()
                .any(|o| o.section == "recent_turns" && o.count == Some(1)),
            "dropped recent turn must record recent_turns omission: {:?}",
            output.omissions
        );
        let final_bytes = wire_bytes("se.resume/v1", &output)?;
        assert!(final_bytes <= output.budget.limit_bytes as usize);
        Ok(())
    }
}
