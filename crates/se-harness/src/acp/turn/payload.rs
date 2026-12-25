//! ACP update content parsing and lossless tool-payload bounding.
use super::super::failure;
use crate::tool_capture::workspace_targets as targets;
use se_types::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// A tool-call string longer than this is captured as `{"omitted": true,
/// "bytes": N}`, so one large edit or output cannot exhaust the turn bound.
pub(super) const MAX_TOOL_STRING: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CapturedMessage {
    pub role: String,
    pub text: String,
}

/// Chronology references bounded message/tool arrays without duplicating content.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TurnItem {
    Message {
        index: usize,
    },
    Tool {
        index: usize,
    },
    /// A protocol permission request refused by the saved preset during this turn.
    Refusal {
        index: usize,
    },
    /// A protocol permission request explicitly approved by the Owner during this turn.
    Approval {
        index: usize,
    },
    /// An update variant this version does not recognise, retained raw.
    Unrecognized {
        index: usize,
    },
    /// A sanitized diagnostic note recorded in turn order.
    Note {
        index: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TurnNoteKind {
    HelperUpdate,
    HelperTruncated,
    EchoDivergence,
    AutonomousTruncated,
    PromptError,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_error: Option<super::super::wire::PromptErrorState>,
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

/// The longest prefix of `text` within `max` bytes that ends on a character boundary.
pub(super) fn fit(text: &str, max: usize) -> usize {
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

pub(super) fn is_edit_tool(tool: &Value) -> bool {
    tool.get("kind").and_then(Value::as_str) == Some("edit")
}

/// Lossless permission view: omits large literal edit-body text strings ONLY
/// on explicit `kind == "edit"` tool calls (`rawInput` edit fields and ACP
/// `diff` content blocks). Non-edit tools, unknown nested structures, paths,
/// patches, commands, `_meta`, and `rawOutput` stay whole so oversized
/// permission evidence fails closed instead of being silently dropped.
pub(in crate::acp) fn bounded_permission_tool(tool: &Value) -> Value {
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
pub(super) fn bounded_tool_capture(update: &Value, is_edit: bool) -> Value {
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
pub(in crate::acp) fn text(content: Option<&Value>) -> Result<Option<&str>> {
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
