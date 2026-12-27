use super::{
    conversation,
    identity::Identity,
    read::{self, Gathered},
    types::*,
};
use crate::{commit::Cx, ops::receipt, scope};
use se_store::Snapshot;
use se_types::{
    Omission as WindowOmission, OmissionReason, Read, Result, SeError, UnixMicros, Window,
};
use sha2::{Digest, Sha256};

/// What the Atlas host may add to an assembled packet.
const CODE_ROOM: usize = crate::atlas_resume::ALLOCATION + crate::orientation::ALLOCATION;

pub(super) fn fit_handoff<T>(
    state: &mut T,
    budget: usize,
    max_budget: usize,
    render: impl Fn(&T) -> String,
    reduce: impl Fn(&mut T, usize) -> bool,
) -> Result<String> {
    for _ in 0..256 {
        let text = render(state);
        if text.len() <= budget {
            return Ok(text);
        }
        let excess = text.len() - budget;
        if !reduce(state, excess) {
            let needed = text.len();
            let mut error = SeError::too_large("handoff packet header", budget, needed);
            if needed <= max_budget {
                error.body = error.body.with_remedy(se_types::Remedy {
                    text: format!("Retry with --budget {needed} (or omit --budget to use 8192)."),
                    command: Some(se_types::Cmd::Manual),
                });
            }
            return Err(error);
        }
    }
    Err(scope::unreadable(
        "handoff budget",
        "finite handoff reduction did not converge",
    ))
}

pub(super) fn resume<R: Snapshot>(
    input: Resume,
    at: UnixMicros,
    identity: Identity,
    cx: &mut Cx<'_, R>,
) -> Result<ResumeOutput> {
    let mut data = read::gather(&input, &identity, input.limit, true, cx)?;
    if let Some(failure) = input.source_failure.clone() {
        data.failures.push(failure);
    }
    let mut result = initial(&input, at, &identity, &data)?;
    if input.byte_budget <= DEFAULT_BYTES && input.limit <= DEFAULT_RESUME_LIMIT {
        preview_working_state(&mut result, &identity)?;
        super::compact::recovery(&mut result);
    }
    if input.byte_budget <= DEFAULT_BYTES
        && result
            .omissions
            .iter()
            .any(|item| item.section == "recent_turns")
        && let Some(content) = result
            .omissions
            .iter_mut()
            .find(|item| item.section == "recent_turn_content")
    {
        content.command.clear();
        content.argv.clear();
    }
    // The provider's own bookkeeping gives way first, then the length of its
    // summary, so what the code index attaches after this finds room.
    while wire_bytes("se.resume/v1", &result)? + CODE_ROOM > input.byte_budget as usize
        && (drop_last_transcript_event(&mut result) || shorten_summary(&mut result, 128, 1024))
    {
    }
    let compact_recovery = input.byte_budget <= 4096;
    fit(
        &input,
        &identity,
        &mut data,
        &mut result,
        cx,
        compact_recovery,
        |value, _| wire_bytes("se.resume/v1", value),
    )?;
    // used_bytes includes its own decimal digits and the final family envelope.
    for _ in 0..8 {
        let bytes = wire_bytes("se.resume/v1", &result)?;
        if result.budget.used_bytes == bytes as u64 {
            return Ok(result);
        }
        result.budget.used_bytes = bytes as u64;
    }
    Err(scope::unreadable(
        "continuity byte accounting",
        "serialized budget did not converge",
    ))
}
pub(super) fn context<R: Snapshot>(
    input: Resume,
    at: UnixMicros,
    identity: Identity,
    cx: &mut Cx<'_, R>,
) -> Result<SessionContextOutput> {
    let mut data = read::gather(&input, &identity, input.limit, false, cx)?;
    if let Some(failure) = input.source_failure.clone() {
        data.failures.push(failure);
    }
    let mut result = initial(&input, at, &identity, &data)?;
    fit(
        &input,
        &identity,
        &mut data,
        &mut result,
        cx,
        false,
        |value, data| {
            wire_bytes(
                "secode.session-context-v1",
                &as_context(value, &identity, &data.window, &data.failures)?,
            )
        },
    )?;
    as_context(&result, &identity, &data.window, &data.failures)
}
fn initial(
    input: &Resume,
    at: UnixMicros,
    identity: &Identity,
    data: &Gathered,
) -> Result<ResumeOutput> {
    let required_reads = data.unread.items().iter().map(|message| RequiredRead {
        kind: "message".into(),
        id: message.id.to_string(),
        why: "Unread message addressed to you; a context preview is not a committed read acknowledgment.".into(),
    }).collect();
    let mut result = ResumeOutput {
        schema_version: 1,
        resume_status: "ready".into(),
        summary: summary(identity, data, input.byte_budget),
        assignments: data.seat.assignments.clone(),
        more_assignments: data.seat.more_assignments,
        captain: data.seat.captain.clone(),
        active_peers: data.seat.active_peers,
        principal: identity.principal.clone(),
        generated_at: receipt::timestamp(i64::try_from(at.get()).map_err(|_| {
            SeError::invalid("continuity clock", "representable Unix microseconds")
        })?)?,
        since: input.since.clone(),
        complete: false,
        budget: Budget {
            limit_bytes: input.byte_budget,
            used_bytes: u64::MAX,
        },
        working_state: data.working.clone(),
        unread: data.unread.clone(),
        required_reads,
        recent_turns: data.turns.clone(),
        provider_summary: data.summary.clone(),
        transcript: data.transcript.clone(),
        code_changes: None,
        code_status: None,
        orientation: None,
        omissions: data.omissions.clone(),
        attention: data
            .attention
            .iter()
            .cloned()
            .chain(
                data.failures
                    .iter()
                    .map(|failure| format!("Continuity source error: {}", failure.message())),
            )
            .collect(),
        cursor: data.cursor.clone(),
    };
    if let Some(summary) = &data.summary {
        super::summary::note_cut(&mut result, summary, summary.shown());
    }
    Ok(result)
}
fn summary(identity: &Identity, data: &Gathered, byte_budget: u32) -> String {
    let count = data.seat.assignments.len();
    let assignments = match data.seat.assignments.first() {
        Some(first) => format!(
            "{}{count} open {}. First is {} ({})",
            if data.seat.more_assignments {
                "At least "
            } else {
                ""
            },
            if count == 1 {
                "assignment"
            } else {
                "assignments"
            },
            first.preview.as_deref().unwrap_or("headline unavailable"),
            first.state,
        ),
        None if data.seat.more_assignments => "Open assignments unavailable".into(),
        None => "No open assignments".into(),
    };
    let latest_turn = data.turns.last();
    let activity = match &data.working {
        Read::Present { value }
            if latest_turn.is_none_or(|turn| value.value.recorded_at >= turn.at) =>
        {
            Some(("Saved note", value.value.text.as_str(), false))
        }
        _ => latest_turn.map(|turn| ("Recent activity", turn.preview.as_str(), !turn.complete)),
    };
    let snippet = activity.map_or_else(String::new, |(label, text, incomplete)| {
        let line = text
            .lines()
            .find(|line| !line.trim().is_empty())
            .unwrap_or("")
            .trim();
        let preview = read::clip(line, if byte_budget <= 4096 { 32 } else { 120 });
        let tail = if incomplete || preview.len() < text.trim().len() {
            "…"
        } else {
            ""
        };
        format!(" {label} — {preview}{tail}")
    });
    let unread = data.unread_total;
    let mail = if unread == 1 { "message" } else { "messages" };
    format!(
        "{} in {}. {assignments}. {unread} unread {mail}.{snippet}",
        identity.principal.agent.name, identity.principal.project.name,
    )
}

pub(crate) fn wire_bytes<T: serde::Serialize>(schema: &str, value: &T) -> Result<usize> {
    let mut value = serde_json::to_value(value)
        .map_err(|e| scope::unreadable("continuity encoding", &e.to_string()))?;
    value
        .as_object_mut()
        .ok_or_else(|| scope::unreadable("continuity encoding", "object output required"))?
        .insert("schema".into(), schema.into());
    let mut encoded = Vec::new();
    se_types::terminal::write_json(&mut encoded, &value)
        .map_err(|e| scope::unreadable("continuity encoding", &e.to_string()))?;
    Ok(encoded.len())
}
fn refresh(result: &mut ResumeOutput, data: &Gathered) {
    let unreadable = matches!(
        result.transcript.transcript_events,
        Read::Unreadable { .. } | Read::Unknown { .. }
    ) || matches!(
        result.transcript.last_compaction,
        Read::Unreadable { .. } | Read::Unknown { .. }
    ) || !data.failures.is_empty()
        || matches!(
            result.working_state,
            Read::Unreadable { .. } | Read::Unknown { .. }
        );
    result.resume_status = if unreadable {
        "integrity_blocked"
    } else if !result.required_reads.is_empty()
        || data.unread_total > 0
        || result.more_assignments
        || !result.omissions.is_empty()
    {
        "needs_read"
    } else {
        "ready"
    }
    .into();
    result.complete = !unreadable
        && result.omissions.is_empty()
        && !result.more_assignments
        && result.unread.window().complete()
        && data.window.complete();
}
pub(crate) fn add_omission(
    result: &mut ResumeOutput,
    section: &str,
    count: Option<u64>,
    command: crate::ops::AgentCommand,
    tool: &str,
) {
    if let Some(old) = result.omissions.iter_mut().find(|v| {
        v.section == section && matches!(v.reason.as_str(), "packet byte budget" | "byte budget")
    }) {
        old.count = old.count.zip(count).and_then(|(a, b)| a.checked_add(b));
    } else {
        result.omissions.push(read::omission(
            section,
            count,
            "packet byte budget",
            command,
            tool,
        ));
    }
}
fn fit<R: Snapshot, F: Fn(&ResumeOutput, &Gathered) -> Result<usize>>(
    input: &Resume,
    identity: &Identity,
    data: &mut Gathered,
    result: &mut ResumeOutput,
    cx: &mut Cx<'_, R>,
    compact_recovery: bool,
    measure: F,
) -> Result<()> {
    for _ in 0..256 {
        refresh(result, data);
        let needed = measure(result, data)?;
        if needed <= input.byte_budget as usize {
            return Ok(());
        }
        if drop_last_transcript_event(result) {
            continue;
        }
        // Reduce repeated recovery and older saved context before dropping turns.
        if super::compact::recovery(result) {
            continue;
        }
        let excess = needed - input.byte_budget as usize;
        if shorten_summary(result, excess + 8, read::SUMMARY_MIN) {
            continue;
        }
        if halve_unread(result, identity, data, input, cx)? {
            continue;
        }
        // The agent's own note outlasts it.
        if super::summary::drop_from(result) {
            continue;
        }
        if clip_working_state(result, identity, input, needed)? {
            continue;
        }
        if compact_recovery && super::compact::tool_hints(result) {
            continue;
        }
        if !compact_recovery
            && input.byte_budget <= DEFAULT_BYTES
            && super::compact::expanded(
                result,
                read::resume_command(identity, input.since.as_ref(), 100, MAX_BYTES as usize)?,
            )
        {
            continue;
        }
        if trim_turn(result, data, input, needed)? {
            continue;
        }
        if super::compact::unread_preview(result, needed - input.byte_budget as usize) {
            continue;
        }
        return Err(read::budget_refusal(identity, input, needed)?);
    }
    Err(scope::unreadable(
        "continuity budget",
        "finite packet reduction did not converge",
    ))
}

fn drop_last_transcript_event(result: &mut ResumeOutput) -> bool {
    let Read::Present { value } = &mut result.transcript.transcript_events else {
        return false;
    };
    if value.pop().is_none() {
        return false;
    }
    if let Read::Present { value: count } = &mut result.transcript.transcript_events_omitted {
        *count = count.saturating_add(1);
    }
    true
}

/// Cut `excess` bytes from the provider's summary, down to `least`.
fn shorten_summary(result: &mut ResumeOutput, excess: usize, least: usize) -> bool {
    let Some(mut summary) = result.provider_summary.take() else {
        return false;
    };
    let shorter = summary.shrink(summary.shown().saturating_sub(excess).max(least));
    if shorter {
        super::summary::note_cut(result, &summary, summary.shown());
    }
    result.provider_summary = Some(summary);
    shorter
}

fn halve_unread<R: Snapshot>(
    result: &mut ResumeOutput,
    identity: &Identity,
    data: &mut Gathered,
    input: &Resume,
    cx: &mut Cx<'_, R>,
) -> Result<bool> {
    if result.unread.items().len() <= 1 {
        return Ok(false);
    }
    let count = (result.unread.items().len() / 2).max(1) as u16;
    let smaller = read::unread(identity, count, input.byte_budget, cx)?;
    result.unread = smaller.page;
    result.required_reads.retain(|v| v.kind != "message");
    result
        .required_reads
        .extend(result.unread.items().iter().map(|m| RequiredRead {
            kind: "message".into(),
            id: m.id.to_string(),
            why: "Unread message addressed to you; listing does not acknowledge it.".into(),
        }));
    result.omissions.retain(|v| v.section != "unread");
    result.omissions.push(read::omission(
        "unread",
        Some(
            data.unread_total
                .saturating_sub(result.unread.items().len() as u64),
        ),
        "packet byte budget",
        read::mail_command(identity)?,
        "stateengine_msg_list",
    ));
    Ok(true)
}

fn preview_working_state(result: &mut ResumeOutput, identity: &Identity) -> Result<()> {
    // Keep space for the map and conversation alongside a long saved note.
    const PREVIEW_BYTES: usize = 1024;
    let Read::Present { value } = &mut result.working_state else {
        return Ok(());
    };
    if value.value.text.len() > PREVIEW_BYTES {
        let command = identity.working_state()?;
        let preview = read::clip(&value.value.text, PREVIEW_BYTES).to_owned();
        let mut omitted = read::omission(
            "working_state",
            Some(value.bytes.saturating_sub(preview.len() as u64)),
            "saved note preview",
            command,
            "stateengine_working_state_get",
        );
        omitted.unit = Some("UTF-8 bytes".into());
        value.value.text = preview;
        value.complete = false;
        result.omissions.push(omitted);
    }
    Ok(())
}

fn clip_working_state(
    result: &mut ResumeOutput,
    identity: &Identity,
    input: &Resume,
    needed: usize,
) -> Result<bool> {
    let Read::Present { value } = &mut result.working_state else {
        return Ok(false);
    };
    if value.value.text.is_empty()
        || !(input.since.is_none() || value.value.text.len() > 256 || !value.complete)
    {
        return Ok(false);
    }
    if value.value.text.len() <= 256
        && value.command.is_some()
        && result
            .omissions
            .iter()
            .any(|item| item.section == "recovery_commands")
    {
        // With unusually long IDs, use the shared recovery command
        // before sacrificing the last useful fragment of saved work.
        value.command = None;
        value.argv = None;
        return Ok(true);
    }
    let existing = result
        .omissions
        .iter()
        .position(|item| item.section == "working_state");
    if existing.is_none() {
        // Account for the recovery metadata before choosing a text cut.
        // Otherwise adding the remedy after clipping can erase the note.
        let command = identity.working_state()?;
        let mut omitted = read::omission(
            "working_state",
            Some(0),
            "packet byte budget",
            command,
            "stateengine_working_state_get",
        );
        omitted.unit = Some("UTF-8 bytes".into());
        value.command = Some(omitted.command.clone());
        value.argv = Some(omitted.argv.clone());
        result.omissions.push(omitted);
        value.complete = false;
        return Ok(true);
    }
    let mut limit = value
        .value
        .text
        .len()
        .saturating_sub(needed - input.byte_budget as usize + 8);
    if input.byte_budget <= DEFAULT_BYTES {
        // Shared recovery must not erase the last saved-work fragment.
        let minimum = if input.byte_budget <= 4096 { 32 } else { 128 };
        limit = limit.max(value.value.text.len().min(minimum));
    }
    if limit < value.value.text.len() {
        value.value.text = read::clip(&value.value.text, limit).into();
        value.complete = false;
        if let Some(index) = existing {
            result.omissions[index].count =
                Some(value.bytes.saturating_sub(value.value.text.len() as u64));
        }
        return Ok(true);
    }
    Ok(false)
}

fn trim_turn(
    result: &mut ResumeOutput,
    data: &mut Gathered,
    input: &Resume,
    needed: usize,
) -> Result<bool> {
    if !result.recent_turns.is_empty() {
        // What the person last asked for outlasts the other turns, and after
        // a cursor the newest reply outlasts even that.
        let turns = &result.recent_turns;
        let last = turns.len() - 1;
        let said = |turn: &RecentTurn| conversation::person(&turn.role, &turn.preview);
        let asked = turns.iter().rposition(said);
        let reply = || turns.iter().rposition(|turn| turn.role == "assistant");
        let reply = input.since.as_ref().and_then(|_| reply());
        let index = (0..=last)
            .find(|at| Some(*at) != asked && Some(*at) != reply)
            .or(asked)
            .unwrap_or(0);
        if reply == Some(0) && last == 0 {
            let turn = &mut result.recent_turns[0];
            let shown = turn.preview.len() + turn.tail.len();
            let limit = shown.saturating_sub(needed - input.byte_budget as usize + 8);
            if !turn.shrink(limit.max(64)) {
                return Ok(false);
            }
            let command = crate::ops::AgentCommand {
                command: turn.command.clone(),
                argv: turn.argv.clone(),
            };
            if !result
                .omissions
                .iter()
                .any(|item| item.section == "recent_turn_content")
            {
                add_omission(
                    result,
                    "recent_turn_content",
                    Some(1),
                    command,
                    "stateengine_event_read",
                );
            }
            return Ok(true);
        }
        let omitted = result.recent_turns.remove(index);
        add_omission(
            result,
            "recent_turns",
            Some(1),
            crate::ops::AgentCommand {
                command: omitted.command,
                argv: omitted.argv,
            },
            "stateengine_event_read",
        );
        let mut fields = data.window.fields().cloned().ok_or_else(|| {
            scope::unreadable("context window", "complete source accounting is missing")
        })?;
        // Preserve actual store-read byte accounting; model input has its
        // own exact UTF-8 byte_size after this packet selection.
        fields.returned = result.recent_turns.len() as u64;
        let omission = if index == 0 || index < last {
            &mut fields.omitted_before
        } else {
            &mut fields.omitted_after
        };
        *omission = match omission.clone() {
            WindowOmission::None => WindowOmission::Known {
                count: std::num::NonZeroU64::MIN,
                reason: OmissionReason::Budget,
            },
            WindowOmission::Known { count, .. } => WindowOmission::Known {
                count: count.checked_add(1).ok_or_else(|| {
                    SeError::invalid("continuity omissions", "nonoverflowing count")
                })?,
                reason: OmissionReason::Budget,
            },
            WindowOmission::Unknown { .. } => WindowOmission::Unknown {
                reason: OmissionReason::Budget,
            },
        };
        data.window = Window::new(fields)?;
        return Ok(true);
    }
    Ok(false)
}
fn model_input(value: &ResumeOutput) -> Result<String> {
    let mut state = serde_json::json!({"principal":value.principal,"working_state":value.working_state,"unread":value.unread,"required_reads":value.required_reads,"recent_turns":value.recent_turns,"omissions":value.omissions,"attention":value.attention,"complete":value.complete,"resume_status":value.resume_status,"cursor":value.cursor});
    if let Some(items) = &value.code_changes {
        state["code_changes"] = serde_json::to_value(items)
            .map_err(|e| scope::unreadable("code changes encoding", &e.to_string()))?;
    }
    if let Some(status) = &value.code_status {
        state["code_status"] = serde_json::to_value(status)
            .map_err(|e| scope::unreadable("code status encoding", &e.to_string()))?;
    }
    serde_json::to_string(&state)
        .map_err(|e| scope::unreadable("assembled model input", &e.to_string()))
}
fn as_context(
    value: &ResumeOutput,
    identity: &Identity,
    window: &Window,
    failures: &[se_types::ErrorBody],
) -> Result<SessionContextOutput> {
    let text = model_input(value)?;
    let mut warnings = value.attention.clone();
    for omission in &value.omissions {
        warnings.push(format!(
            "{} omitted ({}): {}",
            omission.section, omission.reason, omission.command
        ));
    }
    if identity.model.is_some() {
        warnings.push("Model metadata is the saved profile; the verified harness binding remains authoritative for the actual provider model.".into());
    }
    Ok(SessionContextOutput {
        schema_version: 1,
        contract: "secode.session-context-v1".into(),
        packet_id: se_types::hex_lower(&Sha256::digest(text.as_bytes())),
        project_id: identity.principal.project.id.clone(),
        agent_id: identity.principal.agent.id.clone(),
        session_id: identity.principal.session_id.clone().ok_or_else(|| {
            SeError::invalid(
                "session context",
                "a bound session; owner preview uses se resume --preview",
            )
        })?,
        source_cli: identity.harness.clone(),
        generated_at: value.generated_at.clone(),
        identity: ContextDisplayIdentity {
            agent_id: identity.principal.agent.id.clone(),
            display_name: Some(identity.principal.agent.name.clone()),
            role: identity.role.clone(),
            neutral: false,
        },
        harness: identity.harness.clone(),
        model: identity.model.clone(),
        conversation: identity.conversation.clone().ok_or_else(|| {
            scope::unreadable(
                "session context",
                "bound session has no saved provider conversation",
            )
        })?,
        byte_size: text.len() as u64,
        truncated: !value.complete,
        assembled_model_input: text,
        continuity: window.clone(),
        continuity_summary: ContinuitySummary {
            rows: value.recent_turns.len() as u64,
            latest_ts: value.recent_turns.last().map(|v| v.at.clone()),
        },
        warnings,
        failures: failures.to_vec(),
        cursor: value.cursor.clone(),
    })
}
