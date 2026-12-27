//! A streamed prefix is provisional. Only a terminal prompt response seals it.
mod payload;
use super::{correlate::CallFacts, failure};
pub(crate) use payload::is_copilot_ephemeral_notice;
pub use payload::{
    ActiveProgress, CapturedMessage, CompletedTurn, ProvisionalText, TurnItem, TurnNote,
    TurnNoteKind,
};
pub(super) use payload::{bounded_permission_tool, text};
use payload::{bounded_tool_capture, fit, is_edit_tool};
use se_core::ops::continuity::recorded_for;
use se_types::{Result, SeError};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_TURN: usize = 8 * 1024 * 1024;
/// One captured message becomes one canonical body, which has this bound.
const MAX_MESSAGE: usize = se_types::Body::MAX_BYTES;
/// Synthetic request-ID base for post-answer autonomous turns (disjoint from JSON-RPC IDs).
pub const AUTONOMOUS_REQUEST_BASE: u64 = 1u64 << 62;
const MAX_AUTONOMOUS_EVENTS: usize = 4096;
const MAX_PROMPT_HELPER_EVENTS: usize = 256;
const MAX_PROMPT_HELPER_BYTES: usize = 256 * 1024;
const NOTE_RESERVE: usize = 512;
const MAX_NOTE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TurnKind {
    Prompt {
        helper_events: usize,
        helper_bytes: usize,
        helper_truncated: bool,
    },
    Autonomous {
        events: usize,
        truncated: bool,
    },
}

impl Default for TurnKind {
    fn default() -> Self {
        Self::Prompt {
            helper_events: 0,
            helper_bytes: 0,
            helper_truncated: false,
        }
    }
}

enum TurnUpdateError {
    BoundExceeded,
    Fatal(SeError),
}

impl From<SeError> for TurnUpdateError {
    fn from(err: SeError) -> Self {
        Self::Fatal(err)
    }
}

impl TurnUpdateError {
    fn into_se_error(self) -> SeError {
        match self {
            Self::BoundExceeded => failure("ACP capture", "eight-MiB turn bound exceeded"),
            Self::Fatal(err) => err,
        }
    }
}

type UpdateResult = std::result::Result<(), TurnUpdateError>;

struct SealSpec<'a> {
    request: u64,
    reason: &'a str,
    autonomous: bool,
    tools: Vec<Value>,
    notes: Vec<TurnNote>,
    order: Vec<TurnItem>,
    prompt_error: Option<super::wire::PromptErrorState>,
}

fn is_terminal_tool_status(status: &str) -> bool {
    matches!(status, "completed" | "failed" | "cancelled")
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
    /// What the updates of this turn said about each call so far, latest last.
    calls: BTreeMap<String, CallFacts>,
    permission_tools: BTreeSet<String>,
    refused_tools: BTreeSet<String>,
    /// Tool calls opened as `kind == "edit"`: their later updates may omit the
    /// kind and still carry edit bodies. A subset of `statuses`, so bounded
    /// by the same turn byte count.
    edit_tools: BTreeSet<String>,
    /// Still-open background tool IDs carried across autonomous flushes or
    /// errored prompt retirements, mapping `toolCallId -> is_edit`.
    carried_tools: BTreeMap<String, bool>,
    bytes: usize,
    echo: super::wire::EchoState,
    last_message: Option<(String, Option<String>)>,
    kind: TurnKind,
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
            kind: TurnKind::Autonomous {
                events: 0,
                truncated: false,
            },
            ..Self::default()
        }
    }

    fn is_autonomous(&self) -> bool {
        matches!(self.kind, TurnKind::Autonomous { .. })
    }

    pub fn has_items(&self) -> bool {
        !self.order.is_empty()
    }

    pub(super) fn seed_carried_tools(&mut self, tools: BTreeMap<String, bool>) {
        self.carried_tools = tools;
    }

    pub(super) fn unsettled_tools(&self) -> Vec<(String, bool)> {
        self.statuses
            .iter()
            .filter(|(_, status)| !is_terminal_tool_status(status))
            .map(|(id, _)| {
                let is_edit = self.edit_tools.contains(id)
                    || self.carried_tools.get(id).copied().unwrap_or(false);
                (id.clone(), is_edit)
            })
            .collect()
    }

    pub(super) fn settled_tool_ids(&self) -> Vec<String> {
        self.statuses
            .iter()
            .filter(|(_, status)| is_terminal_tool_status(status))
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub(super) fn known_call(&self, id: &str) -> CallFacts {
        self.calls.get(id).cloned().unwrap_or_default()
    }

    /// A permission request names a tool call before its update arrives; remember
    /// the id so an early tool_call_update cannot fail the connection.
    pub(super) fn permission_tool(&mut self, id: &str) -> Result<()> {
        self.count(id.len())
            .map_err(TurnUpdateError::into_se_error)?;
        self.permission_tools.insert(id.into());
        Ok(())
    }

    /// Remember a tool call whose permission StateEngine refused, so an agent
    /// that omits a final `tool_call_update` after refusal still seals cleanly.
    pub(super) fn refused_tool(&mut self, id: &str) -> Result<()> {
        self.count(id.len())
            .map_err(TurnUpdateError::into_se_error)?;
        self.refused_tools.insert(id.into());
        Ok(())
    }

    /// Record a preset permission refusal in turn order so durable capture
    /// commits it atomically with the active turn and its input key.
    pub(super) fn record_refusal(&mut self, reason: String) -> Result<()> {
        self.count(reason.len() + std::mem::size_of::<TurnItem>())
            .map_err(TurnUpdateError::into_se_error)?;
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
        self.count(detail.len() + std::mem::size_of::<TurnItem>())
            .map_err(TurnUpdateError::into_se_error)?;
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
        self.update_inner(update)
            .map_err(TurnUpdateError::into_se_error)
    }

    fn update_inner(&mut self, update: &Value) -> UpdateResult {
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

    fn message_chunk(&mut self, kind: &str, update: &Value) -> UpdateResult {
        // An image, audio or resource block is kept raw rather than dropped.
        let Some(text) = text(update.get("content"))? else {
            return self.unrecognized(update);
        };
        if text.is_empty() {
            return Ok(());
        }
        if kind == "user_message_chunk" {
            if !self.is_autonomous() {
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

    fn tool_call(&mut self, kind: &str, update: &Value) -> UpdateResult {
        let id = update
            .get("toolCallId")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty() && v.len() <= 512)
            .ok_or_else(|| failure("ACP tool", "bounded tool identity required"))?;
        let status = update.get("status").and_then(Value::as_str);
        if status.is_some_and(|s| {
            !matches!(
                s,
                "pending" | "in_progress" | "completed" | "failed" | "cancelled"
            )
        }) {
            return Err(failure("ACP tool", "unknown tool state").into());
        }
        if kind == "tool_call" {
            if !self.is_autonomous() && self.statuses.contains_key(id) {
                return Err(failure("ACP tool", "duplicate tool creation").into());
            }
            self.permission_tools.remove(id);
            self.carried_tools.remove(id);
            self.statuses
                .insert(id.into(), status.unwrap_or("pending").into());
            if is_edit_tool(update) {
                self.count(id.len())?;
                self.edit_tools.insert(id.into());
            }
        } else {
            let carried_edit = self.carried_tools.get(id).copied();
            if !self.is_autonomous()
                && !self.statuses.contains_key(id)
                && !self.permission_tools.remove(id)
                && carried_edit.is_none()
            {
                return Err(failure("ACP tool", "update has no original tool call").into());
            }
            if carried_edit == Some(true) {
                self.edit_tools.insert(id.into());
            }
            let original = self
                .statuses
                .entry(id.into())
                .or_insert_with(|| "pending".to_owned());
            if let Some(status) = status {
                *original = status.into();
            }
        }
        let said = CallFacts::of(update);
        self.calls.entry(id.into()).or_default().learn(&said);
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
            .map_err(TurnUpdateError::into_se_error)
    }

    fn unrecognized(&mut self, update: &Value) -> UpdateResult {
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
        let kind = update
            .get("sessionUpdate")
            .and_then(Value::as_str)
            .ok_or_else(|| failure("ACP update", "variant is absent"))?;
        if kind == "agent_thought_chunk" || !self.admit_autonomous_event() {
            return Ok(());
        }
        let outcome = if kind == "plan" {
            self.unrecognized(update)
        } else {
            self.update_inner(update)
        };
        match outcome {
            Ok(()) => Ok(()),
            Err(TurnUpdateError::BoundExceeded) => {
                self.mark_autonomous_truncated();
                Ok(())
            }
            Err(TurnUpdateError::Fatal(err)) => Err(err),
        }
    }

    pub(crate) fn record_helper_update(&mut self, helper_id: &str, update: &Value) -> Result<()> {
        let kind = update
            .get("sessionUpdate")
            .and_then(Value::as_str)
            .ok_or_else(|| failure("ACP update", "variant is absent"))?;
        // Never write helper reasoning to durable history, matching parent thought chunks.
        if kind == "agent_thought_chunk" {
            return Ok(());
        }
        let note = TurnNote {
            kind: TurnNoteKind::HelperUpdate,
            text: super::wire::format_helper_note(helper_id, kind, update, MAX_NOTE_BYTES),
        };
        let cost =
            note.text.len() + std::mem::size_of::<TurnNote>() + std::mem::size_of::<TurnItem>();
        match self.kind {
            TurnKind::Autonomous { .. } => {
                if !self.admit_autonomous_event() {
                    return Ok(());
                }
                match self.count(cost) {
                    Ok(()) => self.push_note(note),
                    Err(TurnUpdateError::BoundExceeded) => self.mark_autonomous_truncated(),
                    Err(TurnUpdateError::Fatal(err)) => return Err(err),
                }
            }
            TurnKind::Prompt {
                helper_events,
                helper_bytes,
                helper_truncated,
            } => {
                if helper_truncated {
                    return Ok(());
                }
                if helper_events >= MAX_PROMPT_HELPER_EVENTS
                    || helper_bytes.saturating_add(cost) > MAX_PROMPT_HELPER_BYTES
                {
                    self.mark_helper_truncated();
                    return Ok(());
                }
                match self.count_with_reserve(cost, NOTE_RESERVE) {
                    Ok(()) => {
                        self.kind = TurnKind::Prompt {
                            helper_events: helper_events + 1,
                            helper_bytes: helper_bytes + cost,
                            helper_truncated: false,
                        };
                        self.push_note(note);
                    }
                    Err(TurnUpdateError::BoundExceeded) => self.mark_helper_truncated(),
                    Err(TurnUpdateError::Fatal(err)) => return Err(err),
                }
            }
        }
        Ok(())
    }

    fn push_note(&mut self, note: TurnNote) {
        self.order.push(TurnItem::Note {
            index: self.notes.len(),
        });
        self.notes.push(note);
        self.last_message = None;
    }

    fn admit_autonomous_event(&mut self) -> bool {
        let TurnKind::Autonomous { events, truncated } = &mut self.kind else {
            return false;
        };
        if *truncated {
            return false;
        }
        if *events >= MAX_AUTONOMOUS_EVENTS {
            self.mark_autonomous_truncated();
            return false;
        }
        *events += 1;
        true
    }

    fn mark_autonomous_truncated(&mut self) {
        if let TurnKind::Autonomous { truncated, .. } = &mut self.kind
            && !*truncated
        {
            *truncated = true;
            self.push_note(TurnNote {
                kind: TurnNoteKind::AutonomousTruncated,
                text: "Unsolicited post-answer updates exceeded the session capture limit; further autonomous updates were dropped until the next prompt.".into(),
            });
        }
    }

    fn mark_helper_truncated(&mut self) {
        if let TurnKind::Prompt {
            helper_truncated, ..
        } = &mut self.kind
            && !*helper_truncated
        {
            *helper_truncated = true;
            self.push_note(TurnNote {
                kind: TurnNoteKind::HelperTruncated,
                text: "Helper session updates exceeded the per-turn capture limit; further helper updates for this turn were dropped.".into(),
            });
        }
    }

    fn count(&mut self, bytes: usize) -> UpdateResult {
        let reserve = if self.is_autonomous() {
            NOTE_RESERVE
        } else {
            0
        };
        self.count_with_reserve(bytes, reserve)
    }

    fn count_with_reserve(&mut self, bytes: usize, reserve: usize) -> UpdateResult {
        let cap = MAX_TURN.saturating_sub(reserve);
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .filter(|n| *n <= cap)
            .ok_or(TurnUpdateError::BoundExceeded)?;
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
            if is_terminal_tool_status(status) || self.carried_tools.contains_key(id) {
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
        Ok(self.finish_turn(SealSpec {
            request,
            reason,
            autonomous: false,
            tools,
            notes,
            order,
            prompt_error: None,
        }))
    }

    /// Seal buffered post-answer output without fabricating cancellation for
    /// background tools that may still report completion later.
    pub fn seal_autonomous(&self) -> CompletedTurn {
        self.finish_turn(SealSpec {
            request: self.request.unwrap_or(AUTONOMOUS_REQUEST_BASE),
            reason: "autonomous",
            autonomous: true,
            tools: self.tools.clone(),
            notes: self.notes.clone(),
            order: self.order.clone(),
            prompt_error: None,
        })
    }

    /// Seal an errored `session/prompt` turn durably so user input, streamed
    /// partial output, and a sanitized error note enter history and mail settles.
    pub fn seal_prompt_error(
        &self,
        request: u64,
        error: super::wire::PromptErrorState,
    ) -> CompletedTurn {
        let (mut notes, mut order) = (self.notes.clone(), self.order.clone());
        if let Some(note) = self.echo.divergence_note(&self.input) {
            order.push(TurnItem::Note { index: notes.len() });
            notes.push(note);
        }
        order.push(TurnItem::Note { index: notes.len() });
        notes.push(TurnNote {
            kind: TurnNoteKind::PromptError,
            text: error.diagnostic_summary(),
        });
        self.finish_turn(SealSpec {
            request,
            reason: "error",
            autonomous: false,
            tools: self.tools.clone(),
            notes,
            order,
            prompt_error: Some(error),
        })
    }

    fn finish_turn(&self, spec: SealSpec<'_>) -> CompletedTurn {
        CompletedTurn {
            request: spec.request,
            input_key: self.input_key.clone(),
            input: if spec.autonomous {
                String::new()
            } else {
                self.input.clone()
            },
            messages: self.messages.clone(),
            tools: spec.tools,
            refusals: self.refusals.clone(),
            approvals: self.approvals.clone(),
            unrecognized: self.unrecognized.clone(),
            notes: spec.notes,
            order: spec.order,
            stop_reason: spec.reason.into(),
            autonomous: spec.autonomous,
            prompt_error: spec.prompt_error,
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
            "offered_input": recorded_for(se_store::Role::User, &self.input),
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

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    /// Protects: an update without its own kind keeps the kind its call
    /// opened with, so an edit's later bodies stay bounded; an update that
    /// names a non-edit kind keeps its body whole, and only for itself.
    #[test]
    fn an_update_keeps_its_calls_edit_kind_unless_it_names_its_own() -> se_types::Result<()> {
        let mut turn = super::Turn::new("turn-key".into(), "input".into())?;
        let long = "x".repeat(super::payload::MAX_TOOL_STRING + 1);
        let update = |kind: Option<&str>| {
            let mut update = json!({"toolCallId": "t1", "rawInput": {"newText": long}});
            if let Some(kind) = kind {
                update["kind"] = json!(kind);
            }
            update
        };
        turn.tool_call("tool_call", &update(Some("edit")))
            .map_err(super::TurnUpdateError::into_se_error)?;
        turn.tool_call("tool_call_update", &update(None))
            .map_err(super::TurnUpdateError::into_se_error)?;
        turn.tool_call("tool_call_update", &update(Some("execute")))
            .map_err(super::TurnUpdateError::into_se_error)?;
        turn.tool_call("tool_call_update", &update(None))
            .map_err(super::TurnUpdateError::into_se_error)?;
        let shrunk = |tool: &Value| tool.pointer("/rawInput/newText/omitted") == Some(&json!(true));
        let kept = |tool: &Value| tool.pointer("/rawInput/newText") == Some(&json!(long));
        let tools = &turn.tools;
        assert_eq!(tools.len(), 4);
        assert!(shrunk(&tools[0]) && shrunk(&tools[1]) && shrunk(&tools[3]));
        assert!(kept(&tools[2]));
        Ok(())
    }
}
