//! A streamed prefix is provisional. Only a terminal prompt response seals it.
use super::failure;
use crate::tool_capture::workspace_targets as targets;
use se_types::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_TURN: usize = 8 * 1024 * 1024;
/// A tool-call string longer than this is captured as `{"omitted": true,
/// "bytes": N}`, so one large edit or output cannot exhaust the turn bound.
const MAX_TOOL_STRING: usize = 64 * 1024;
/// One captured message becomes one canonical body, which has this bound.
const MAX_MESSAGE: usize = se_types::Body::MAX_BYTES;
/// Synthetic request-ID base for post-answer autonomous turns (disjoint from JSON-RPC IDs).
pub const AUTONOMOUS_REQUEST_BASE: u64 = 1u64 << 62;
const MAX_AUTONOMOUS_EVENTS: usize = 4096;
const AUTONOMOUS_NOTE_RESERVE: usize = 512;
const MAX_NOTE_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CapturedMessage {
    pub role: String,
    pub text: String,
}
/// Chronology references bounded message/tool arrays without duplicating content.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TurnItem {
    Message { index: usize },
    Tool { index: usize },
    Refusal { index: usize },
    Approval { index: usize },
    Unrecognized { index: usize },
    Note { index: usize },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TurnNoteKind {
    HelperUpdate,
    EchoDivergence,
    AutonomousTruncated,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnNote {
    pub kind: TurnNoteKind,
    pub text: String,
}
/// Permanently sealed items from an active turn (preceding a tool call or
/// unrecognized update) ready for incremental durable capture.
#[derive(Clone, Debug)]
pub struct ActiveProgress {
    pub request: u64,
    pub input_key: String,
    pub input: String,
    pub messages: Vec<CapturedMessage>,
    pub tools: Vec<Value>,
    pub refusals: Vec<String>,
    pub approvals: Vec<String>,
    pub unrecognized: Vec<Value>,
    pub notes: Vec<TurnNote>,
    pub order: Vec<TurnItem>,
    pub flushed_to: usize,
}
/// A complete protocol turn, still awaiting host-owned durable capture.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompletedTurn {
    pub request: u64,
    pub input_key: String,
    pub input: String,
    pub messages: Vec<CapturedMessage>,
    pub tools: Vec<Value>,
    #[serde(default)]
    pub refusals: Vec<String>,
    #[serde(default)]
    pub approvals: Vec<String>,
    /// Raw updates whose variant this version does not recognise.
    #[serde(default)]
    pub unrecognized: Vec<Value>,
    #[serde(default)]
    pub notes: Vec<TurnNote>,
    pub order: Vec<TurnItem>,
    pub stop_reason: String,
    #[serde(default)]
    pub autonomous: bool,
}
#[derive(Clone)]
pub struct ProvisionalText {
    pub text: String,
    pub total_bytes: u64,
    pub omitted_bytes: u64,
}
/// GitHub Copilot renders live-only `session.info` / `session.warning` notices
/// (such as `"Info: /path/to/file"` during file writes) as `agent_message_chunk`
/// frames without a `messageId`, and never persists or replays them on
/// `session/load`. Real Copilot assistant replies always carry `messageId`.
pub(crate) fn is_copilot_ephemeral_notice(update: &Value) -> bool {
    update.get("sessionUpdate").and_then(Value::as_str) == Some("agent_message_chunk")
        && update.get("messageId").is_none()
        && update.pointer("/content/type").and_then(Value::as_str) == Some("text")
        && update
            .pointer("/content/text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.starts_with("Info: ") || t.starts_with("Warning: "))
}

#[derive(Default)]
pub(crate) struct Turn {
    pub request: Option<u64>,
    pub input_key: String,
    pub input: String,
    pub messages: Vec<CapturedMessage>,
    pub tools: Vec<Value>,
    refusals: Vec<String>,
    approvals: Vec<String>,
    unrecognized: Vec<Value>,
    notes: Vec<TurnNote>,
    order: Vec<TurnItem>,
    statuses: BTreeMap<String, String>,
    permission_tools: BTreeSet<String>,
    refused_tools: BTreeSet<String>,
    edit_tools: BTreeSet<String>,
    bytes: usize,
    echo: super::wire::EchoState,
    last_message: Option<(String, Option<String>)>,
    autonomous: bool,
    autonomous_events: usize,
    autonomous_truncated: bool,
}
impl Turn {
    pub fn new(key: String, input: String) -> Result<Self> {
        if key.is_empty() || key.len() > 512 || input.is_empty() || input.len() > MAX_TURN {
            return Err(failure(
                "ACP input",
                "nonempty bounded identity and text required",
            ));
        }
        let bytes = input.len();
        Ok(Self {
            input_key: key,
            input,
            bytes,
            ..Self::default()
        })
    }
    pub fn new_autonomous(seq: u64) -> Self {
        Self {
            request: Some(AUTONOMOUS_REQUEST_BASE.saturating_add(seq)),
            input_key: format!("autonomous:{seq}"),
            autonomous: true,
            ..Self::default()
        }
    }
    pub fn has_items(&self) -> bool {
        !self.order.is_empty()
    }
    /// A permission request names a tool call before its update arrives; remember
    /// the id so an early tool_call_update cannot fail the connection.
    pub(super) fn permission_tool(&mut self, id: &str) -> Result<()> {
        self.count(id.len())?;
        self.permission_tools.insert(id.into());
        Ok(())
    }
    /// Remember a tool call whose permission StateEngine refused, so an agent
    /// that omits a final `tool_call_update` after refusal still seals cleanly.
    pub(super) fn refused_tool(&mut self, id: &str) -> Result<()> {
        self.count(id.len())?;
        self.refused_tools.insert(id.into());
        Ok(())
    }
    /// Record a preset permission refusal in turn order so durable capture
    /// commits it atomically with the active turn and its input key.
    pub(super) fn record_refusal(&mut self, reason: String) -> Result<()> {
        self.count(reason.len() + std::mem::size_of::<TurnItem>())?;
        self.order.push(TurnItem::Refusal {
            index: self.refusals.len(),
        });
        self.refusals.push(reason);
        self.last_message = None;
        Ok(())
    }
    /// Record an Owner-approved permission request in turn order so durable
    /// capture commits an audit trail alongside the active turn.
    pub(super) fn record_approval(&mut self, detail: String) -> Result<()> {
        self.count(detail.len() + std::mem::size_of::<TurnItem>())?;
        self.order.push(TurnItem::Approval {
            index: self.approvals.len(),
        });
        self.approvals.push(detail);
        self.last_message = None;
        Ok(())
    }
    /// Number of leading `order` entries that can never receive further chunks
    /// (every item up to and including the latest tool or unrecognized update).
    pub(super) fn flushable_order_len(&self) -> usize {
        if self.request.is_none() {
            return 0;
        }
        self.order
            .iter()
            .rposition(|item| !matches!(item, TurnItem::Message { .. }))
            .map_or(0, |last| last + 1)
    }
    /// Snapshot permanently sealed prefix items after `from_order` for live capture.
    pub(super) fn active_progress(&self, from_order: usize) -> Option<ActiveProgress> {
        let request = self.request?;
        let flushed_to = self.flushable_order_len();
        if flushed_to <= from_order {
            return None;
        }
        Some(ActiveProgress {
            request,
            input_key: self.input_key.clone(),
            input: self.input.clone(),
            messages: self.messages.clone(),
            tools: self.tools.clone(),
            refusals: self.refusals.clone(),
            approvals: self.approvals.clone(),
            unrecognized: self.unrecognized.clone(),
            notes: self.notes.clone(),
            order: self.order[..flushed_to].to_vec(),
            flushed_to,
        })
    }
    pub fn preview(&self) -> ProvisionalText {
        let total = self.messages.iter().map(|m| m.text.len()).sum::<usize>();
        let mut skip = total.saturating_sub(8192);
        let mut text = String::new();
        for message in &self.messages {
            if skip >= message.text.len() {
                skip -= message.text.len();
                continue;
            }
            while !message.text.is_char_boundary(skip) {
                skip += 1;
            }
            text.push_str(&message.text[skip..]);
            skip = 0;
        }
        ProvisionalText {
            omitted_bytes: (total - text.len()) as u64,
            total_bytes: total as u64,
            text,
        }
    }
    pub fn update(&mut self, update: &Value) -> Result<()> {
        let kind = update
            .get("sessionUpdate")
            .and_then(Value::as_str)
            .ok_or_else(|| failure("ACP update", "variant is absent"))?;
        match kind {
            "agent_message_chunk" | "user_message_chunk" => self.message_chunk(kind, update)?,
            // Reasoning is not a completed assistant message or a tool result;
            // it is discarded whatever its content block holds.
            "agent_thought_chunk" => {}
            "tool_call" | "tool_call_update" => self.tool_call(kind, update)?,
            "plan"
            | "available_commands_update"
            | "current_mode_update"
            | "config_option_update"
            | "session_info_update"
            | "usage_update" => {}
            // A variant this version does not know may carry content; keep it
            // raw and named in the capture instead of claiming it was empty.
            _ => self.unrecognized(update)?,
        }
        Ok(())
    }
    fn message_chunk(&mut self, kind: &str, update: &Value) -> Result<()> {
        // An image, audio or resource block is kept raw rather than dropped.
        let Some(text) = text(update.get("content"))? else {
            return self.unrecognized(update);
        };
        if text.is_empty() {
            return Ok(());
        }
        if kind == "user_message_chunk" {
            if !self.autonomous {
                self.echo.observe(&self.input, text);
            }
            return Ok(());
        }
        self.count(text.len())?;
        let id = update
            .get("messageId")
            .map(|v| {
                v.as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 512)
                    .map(str::to_owned)
                    .ok_or_else(|| failure("ACP message", "invalid message identity"))
            })
            .transpose()?;
        let identity = ("assistant".to_owned(), id);
        // A long reply continues in further messages, each one canonical body.
        let mut rest = text;
        if self.last_message.as_ref() == Some(&identity) {
            let last = self
                .messages
                .last_mut()
                .ok_or_else(|| failure("ACP message", "missing streamed message"))?;
            let (head, tail) =
                rest.split_at(fit(rest, MAX_MESSAGE.saturating_sub(last.text.len())));
            last.text.push_str(head);
            rest = tail;
        }
        while !rest.is_empty() {
            let (head, tail) = rest.split_at(fit(rest, MAX_MESSAGE));
            self.count(
                std::mem::size_of::<CapturedMessage>()
                    + std::mem::size_of::<TurnItem>()
                    + "assistant".len(),
            )?;
            self.order.push(TurnItem::Message {
                index: self.messages.len(),
            });
            self.messages.push(CapturedMessage {
                role: "assistant".into(),
                text: head.into(),
            });
            rest = tail;
        }
        self.last_message = Some(identity);
        Ok(())
    }
    fn tool_call(&mut self, kind: &str, update: &Value) -> Result<()> {
        let id = update
            .get("toolCallId")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty() && v.len() <= 512)
            .ok_or_else(|| failure("ACP tool", "bounded tool identity required"))?;
        let status = update.get("status").and_then(Value::as_str);
        if kind == "tool_call" {
            if !self.autonomous && self.statuses.contains_key(id) {
                return Err(failure("ACP tool", "duplicate tool creation"));
            }
            self.permission_tools.remove(id);
            self.statuses
                .insert(id.into(), status.unwrap_or("pending").into());
            if is_edit_tool(update) {
                self.count(id.len())?;
                self.edit_tools.insert(id.into());
            }
        } else {
            if !self.autonomous
                && !self.statuses.contains_key(id)
                && !self.permission_tools.remove(id)
            {
                return Err(failure("ACP tool", "update has no original tool call"));
            }
            let original = self
                .statuses
                .entry(id.into())
                .or_insert_with(|| "pending".to_owned());
            if let Some(status) = status {
                *original = status.into();
            }
        }
        if status.is_some_and(|s| {
            !matches!(
                s,
                "pending" | "in_progress" | "completed" | "failed" | "cancelled"
            )
        }) {
            return Err(failure("ACP tool", "unknown tool state"));
        }
        // An update without its own kind keeps the kind its call opened with;
        // an explicit kind on the update still decides.
        let is_edit = match update.get("kind") {
            None => self.edit_tools.contains(id),
            Some(_) => is_edit_tool(update),
        };
        let update = bounded_tool_capture(update, is_edit);
        let bytes = serde_json::to_vec(&update)
            .map_err(|_| failure("ACP tool", "encoding failed"))?
            .len();
        self.count(bytes)?;
        self.order.push(TurnItem::Tool {
            index: self.tools.len(),
        });
        self.tools.push(update);
        self.last_message = None;
        Ok(())
    }
    pub(crate) fn record_unrecognized(&mut self, update: &Value) -> Result<()> {
        self.unrecognized(update)
    }
    fn unrecognized(&mut self, update: &Value) -> Result<()> {
        let bytes = serde_json::to_vec(update)
            .map_err(|_| failure("ACP update", "encoding failed"))?
            .len();
        self.count(bytes)?;
        self.order.push(TurnItem::Unrecognized {
            index: self.unrecognized.len(),
        });
        self.unrecognized.push(update.clone());
        self.last_message = None;
        Ok(())
    }
    pub(crate) fn update_autonomous(&mut self, update: &Value) -> Result<()> {
        if !self.admit_autonomous_event() {
            return Ok(());
        }
        let kind = update
            .get("sessionUpdate")
            .and_then(Value::as_str)
            .ok_or_else(|| failure("ACP update", "variant is absent"))?;
        if kind == "agent_thought_chunk" {
            return Ok(());
        }
        let out = if kind == "plan" {
            self.unrecognized(update)
        } else {
            self.update(update)
        };
        self.clamp_autonomous_bound(out)
    }
    pub(crate) fn record_helper_update(&mut self, helper_id: &str, update: &Value) -> Result<()> {
        if self.autonomous && !self.admit_autonomous_event() {
            return Ok(());
        }
        let kind = update
            .get("sessionUpdate")
            .and_then(Value::as_str)
            .ok_or_else(|| failure("ACP update", "variant is absent"))?;
        let note = TurnNote {
            kind: TurnNoteKind::HelperUpdate,
            text: super::wire::format_helper_note(helper_id, kind, update, MAX_NOTE_BYTES),
        };
        let out = self
            .count(
                note.text.len() + std::mem::size_of::<TurnNote>() + std::mem::size_of::<TurnItem>(),
            )
            .map(|()| {
                self.order.push(TurnItem::Note {
                    index: self.notes.len(),
                });
                self.notes.push(note);
                self.last_message = None;
            });
        if self.autonomous {
            self.clamp_autonomous_bound(out)
        } else {
            out
        }
    }
    fn admit_autonomous_event(&mut self) -> bool {
        if self.autonomous_truncated {
            return false;
        }
        if self.autonomous_events >= MAX_AUTONOMOUS_EVENTS {
            self.mark_autonomous_truncated();
            return false;
        }
        self.autonomous_events += 1;
        true
    }
    fn clamp_autonomous_bound(&mut self, outcome: Result<()>) -> Result<()> {
        if let Err(ref e) = outcome
            && e.body.message().contains("eight-MiB turn bound exceeded")
        {
            self.mark_autonomous_truncated();
            return Ok(());
        }
        outcome
    }
    fn mark_autonomous_truncated(&mut self) {
        if !self.autonomous_truncated {
            self.autonomous_truncated = true;
            self.order.push(TurnItem::Note {
                index: self.notes.len(),
            });
            self.notes.push(TurnNote {
                kind: TurnNoteKind::AutonomousTruncated,
                text: "Unsolicited post-answer updates exceeded the session capture limit; further autonomous updates were dropped until the next prompt.".into(),
            });
            self.last_message = None;
        }
    }
    fn count(&mut self, bytes: usize) -> Result<()> {
        let cap = if self.autonomous {
            MAX_TURN - AUTONOMOUS_NOTE_RESERVE
        } else {
            MAX_TURN
        };
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .filter(|n| *n <= cap)
            .ok_or_else(|| failure("ACP capture", "eight-MiB turn bound exceeded"))?;
        Ok(())
    }
    pub fn seal(&self, request: u64, result: &Value) -> Result<CompletedTurn> {
        let reason = result
            .get("stopReason")
            .and_then(Value::as_str)
            .filter(|s| {
                matches!(
                    *s,
                    "end_turn" | "max_tokens" | "max_turn_requests" | "refusal" | "cancelled"
                )
            })
            .ok_or_else(|| failure("ACP completion", "valid terminal stop reason required"))?;
        let (mut tools, mut notes, mut order) =
            (self.tools.clone(), self.notes.clone(), self.order.clone());
        for (id, status) in &self.statuses {
            if matches!(status.as_str(), "completed" | "failed" | "cancelled") {
                continue;
            }
            let by = if reason == "cancelled" {
                "cancellation"
            } else if self.refused_tools.contains(id) {
                "permission_refusal"
            } else {
                return Err(failure("ACP completion", "a tool call remains unsettled"));
            };
            push_settled(&mut tools, &mut order, id, by);
        }
        if let Some(note) = self.echo.divergence_note(&self.input) {
            order.push(TurnItem::Note { index: notes.len() });
            notes.push(note);
        }
        Ok(self.finish_turn(request, reason, false, tools, notes, order))
    }
    pub fn seal_autonomous(&self) -> CompletedTurn {
        let (mut tools, mut order) = (self.tools.clone(), self.order.clone());
        for (id, status) in &self.statuses {
            if !matches!(status.as_str(), "completed" | "failed" | "cancelled") {
                push_settled(&mut tools, &mut order, id, "autonomous_flush");
            }
        }
        let req = self.request.unwrap_or(AUTONOMOUS_REQUEST_BASE);
        self.finish_turn(req, "autonomous", true, tools, self.notes.clone(), order)
    }
    fn finish_turn(
        &self,
        request: u64,
        reason: &str,
        autonomous: bool,
        tools: Vec<Value>,
        notes: Vec<TurnNote>,
        order: Vec<TurnItem>,
    ) -> CompletedTurn {
        CompletedTurn {
            request,
            input_key: self.input_key.clone(),
            input: if autonomous {
                String::new()
            } else {
                self.input.clone()
            },
            messages: self.messages.clone(),
            tools,
            refusals: self.refusals.clone(),
            approvals: self.approvals.clone(),
            unrecognized: self.unrecognized.clone(),
            notes,
            order,
            stop_reason: reason.into(),
            autonomous,
        }
    }
    /// Observations retained after native exit, without a protocol completion
    /// or an input-acceptance claim. Pending tool statuses stay unchanged.
    pub(super) fn interrupted_prefix(&self) -> Value {
        serde_json::json!({
            "schema": "se.acp-interrupted-prefix/v1",
            "terminal_reply": "absent",
            "request": self.request,
            "input_key": self.input_key,
            "offered_input": self.input,
            "input_echo": self.echo.snapshot(&self.input),
            "messages": self.messages,
            "tools": self.tools,
            "unrecognized": self.unrecognized,
            "notes": self.notes,
            "order": self.order,
        })
    }
}

fn push_settled(tools: &mut Vec<Value>, order: &mut Vec<TurnItem>, id: &str, by: &str) {
    order.push(TurnItem::Tool { index: tools.len() });
    tools.push(json!({"sessionUpdate":"tool_call_update","toolCallId":id,"status":"cancelled","_meta":{"stateengine.dev/settled_by":by}}));
}

/// The longest prefix of `text` within `max` bytes that ends on a character boundary.
fn fit(text: &str, max: usize) -> usize {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}
/// Normalized `rawInput` keys that hold only literal file/replacement text.
/// Every other key (paths, directories, patches, commands, MCP metadata,
/// encoded arguments, or unknown fields) stays whole for permission checks.
const OMITTABLE_EDIT_TEXT_KEYS_NORM: [&str; 10] = [
    "oldtext",
    "newtext",
    "oldstring",
    "newstring",
    "oldstr",
    "newstr",
    "oldcontent",
    "newcontent",
    "content",
    "filetext",
];

fn omit_long_string(value: &Value) -> Value {
    match value {
        Value::String(text) if text.len() > MAX_TOOL_STRING => {
            json!({"omitted": true, "bytes": text.len()})
        }
        other => other.clone(),
    }
}

fn is_edit_tool(tool: &Value) -> bool {
    tool.get("kind").and_then(Value::as_str) == Some("edit")
}

/// Lossless permission view: omits large literal edit-body text strings ONLY
/// on explicit `kind == "edit"` tool calls (`rawInput` edit fields and ACP
/// `diff` content blocks). Non-edit tools, unknown nested structures, paths,
/// patches, commands, `_meta`, and `rawOutput` stay whole so oversized
/// permission evidence fails closed instead of being silently dropped.
pub(super) fn bounded_permission_tool(tool: &Value) -> Value {
    if !is_edit_tool(tool) {
        return tool.clone();
    }
    map_object(tool, |key, value| match key {
        "rawInput" => bounded_edit_raw_input(value),
        "content" => bounded_diff_content(value),
        _ => value.clone(),
    })
}

/// Transcript capture view: keeps all permission-relevant evidence identical
/// to `bounded_permission_tool`, and also omits oversized strings in
/// `rawOutput` (execution output, never read by permission policy).
fn bounded_tool_capture(update: &Value, is_edit: bool) -> Value {
    map_object(update, |key, value| match key {
        "rawInput" if is_edit => bounded_edit_raw_input(value),
        "content" if is_edit => bounded_diff_content(value),
        "rawOutput" => bounded_output_value(value),
        _ => value.clone(),
    })
}

/// Only recognized top-level edit fields or a direct `arguments` object
/// (matching the schemas `workspace_targets` inspects); `edits[]` and any
/// other nested structures stay verbatim so oversized evidence fails closed.
fn bounded_edit_raw_input(value: &Value) -> Value {
    fn omit_fields(value: &Value, allow_args: bool) -> Value {
        map_object(value, |key, val| {
            if targets::matches_any_norm(key, &OMITTABLE_EDIT_TEXT_KEYS_NORM) {
                omit_long_string(val)
            } else if allow_args && targets::eq_key_norm(key, "arguments") && val.is_object() {
                omit_fields(val, false)
            } else {
                val.clone()
            }
        })
    }
    omit_fields(value, true)
}

fn bounded_diff_content(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(bounded_diff_item).collect()),
        other => other.clone(),
    }
}

fn bounded_diff_item(item: &Value) -> Value {
    if item.get("type").and_then(Value::as_str) == Some("diff") {
        map_object(item, |k, v| {
            if k == "oldText" || k == "newText" {
                omit_long_string(v)
            } else {
                v.clone()
            }
        })
    } else {
        item.clone()
    }
}

fn bounded_output_value(value: &Value) -> Value {
    match value {
        Value::String(_) => omit_long_string(value),
        Value::Array(items) => Value::Array(items.iter().map(bounded_output_value).collect()),
        Value::Object(_) => map_object(value, |_, val| bounded_output_value(val)),
        other => other.clone(),
    }
}

fn map_object(value: &Value, map: impl Fn(&str, &Value) -> Value) -> Value {
    match value.as_object() {
        Some(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, val)| (key.clone(), map(key, val)))
                .collect(),
        ),
        None => value.clone(),
    }
}
/// The text of a content block, or `None` for another named block type
/// (image, audio, resource, resource link, or a later one).
pub(super) fn text(content: Option<&Value>) -> Result<Option<&str>> {
    let content = content.ok_or_else(|| failure("ACP text", "content is absent"))?;
    match content.get("type").and_then(Value::as_str) {
        Some("text") => content
            .get("text")
            .and_then(Value::as_str)
            .map(Some)
            .ok_or_else(|| failure("ACP text", "text value is absent")),
        Some(_) => Ok(None),
        None => Err(failure("ACP text", "content block type is absent")),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    /// Protects: an update without its own kind keeps the kind its call
    /// opened with, so an edit's later bodies stay bounded; an update that
    /// names a non-edit kind keeps its body whole, and only for itself.
    #[test]
    fn an_update_keeps_its_calls_edit_kind_unless_it_names_its_own() -> se_types::Result<()> {
        let mut turn = super::Turn::new("turn-key".into(), "input".into())?;
        let long = "x".repeat(super::MAX_TOOL_STRING + 1);
        let update = |kind: Option<&str>| {
            let mut update = json!({"toolCallId": "t1", "rawInput": {"newText": long}});
            if let Some(kind) = kind {
                update["kind"] = json!(kind);
            }
            update
        };
        turn.tool_call("tool_call", &update(Some("edit")))?;
        turn.tool_call("tool_call_update", &update(None))?;
        turn.tool_call("tool_call_update", &update(Some("execute")))?;
        turn.tool_call("tool_call_update", &update(None))?;
        let shrunk = |tool: &Value| tool.pointer("/rawInput/newText/omitted") == Some(&json!(true));
        let kept = |tool: &Value| tool.pointer("/rawInput/newText") == Some(&json!(long));
        let tools = &turn.tools;
        assert_eq!(tools.len(), 4);
        assert!(shrunk(&tools[0]) && shrunk(&tools[1]) && shrunk(&tools[3]));
        assert!(kept(&tools[2]));
        Ok(())
    }
}
