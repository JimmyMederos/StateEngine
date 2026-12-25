//! Whether a one-line summary shows everything its tool request holds.
//! Anything this module does not recognize counts as not shown.
use super::{
    redact,
    summary::{Described, RAW_COMMAND_KEYS_NORM, Shown},
    workspace_targets::{is_path_key, matches_any_norm},
};
use serde_json::{Map, Value};

/// True only when `described` shows every non-empty field of `tool` whole.
pub(crate) fn shows_everything(tool: &Value, described: &Described, tool_label: &str) -> bool {
    let Some(fields) = tool.as_object() else {
        return false;
    };
    described.whole
        && fields.iter().all(|(key, value)| {
            is_empty(value)
                || match key.as_str() {
                    // Protocol bookkeeping, not part of what the tool would do.
                    "toolCallId" | "sessionUpdate" | "status" => true,
                    "kind" => value
                        .as_str()
                        .is_some_and(|kind| kind == "other" || kind == tool_label),
                    "title" | "name" => value
                        .as_str()
                        .is_some_and(|label| shows_label(label, &described.text, tool_label)),
                    "locations" => shows_paths(value, &described.shown.paths),
                    "rawInput" => value
                        .as_object()
                        .is_some_and(|input| shows_input(input, &described.shown)),
                    _ => false,
                }
        })
}

/// Whether joining an argument list with spaces keeps its boundaries readable.
pub(crate) fn joins_clearly(command: &Value) -> bool {
    match command {
        Value::String(_) => true,
        Value::Array(words) => words.iter().all(|word| {
            word.as_str()
                .is_some_and(|word| !word.is_empty() && !word.contains(char::is_whitespace))
        }),
        _ => false,
    }
}

pub(crate) fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.trim().is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Whether a value is empty, or holds nothing but empty values at any depth.
pub(crate) fn says_nothing(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().all(says_nothing),
        Value::Object(fields) => fields.values().all(says_nothing),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => is_empty(value),
    }
}

fn shows_input(input: &Map<String, Value>, shown: &Shown) -> bool {
    let is_list_key = |key: &str| matches_any_norm(key, &["paths", "files"]);
    shown.input
        || names_one_path(input, |key| is_path_key(key) || is_list_key(key))
            && input.iter().all(|(key, value)| {
                is_empty(value)
                    || if shown.field.as_deref() == Some(key.as_str()) {
                        value.is_string()
                    } else if matches_any_norm(key, &RAW_COMMAND_KEYS_NORM) {
                        shown.command && joins_clearly(value)
                    } else if is_path_key(key) {
                        value
                            .as_str()
                            .is_some_and(|path| shows_path(path, &shown.paths))
                    } else {
                        is_list_key(key) && shows_paths(value, &shown.paths)
                    }
            })
}

/// A summary lists paths without their field names, so two fields leave open
/// which path is moved and which is replaced.
fn names_one_path(fields: &Map<String, Value>, is_path: impl Fn(&str) -> bool) -> bool {
    let named = fields
        .iter()
        .filter(|(key, value)| is_path(key) && !is_empty(value));
    named.count() <= 1
}

fn shows_path(path: &str, shown: &[String]) -> bool {
    shown.iter().any(|known| known == path.trim())
}

/// A list of paths, each a string or an object holding nothing but its path.
fn shows_paths(value: &Value, shown: &[String]) -> bool {
    value.as_array().is_some_and(|items| {
        items.iter().all(|item| match item {
            Value::String(path) => shows_path(path, shown),
            Value::Object(fields) => {
                names_one_path(fields, is_path_key)
                    && fields.iter().all(|(key, value)| {
                        is_empty(value)
                            || (is_path_key(key)
                                && value.as_str().is_some_and(|path| shows_path(path, shown)))
                    })
            }
            _ => false,
        })
    })
}

/// A label adds nothing when it only names the kind of tool, or when each of
/// its words already stands in the summary or the tool column.
fn shows_label(label: &str, text: &str, tool_label: &str) -> bool {
    let label = label.trim();
    if tool_label == "execute"
        && [
            "bash",
            "powershell",
            "shell",
            "execute_command",
            "run_command",
            "run_shell_command",
        ]
        .contains(&label)
    {
        return true;
    }
    let bare = |word: &str| {
        word.trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | ':' | ',' | '(' | ')'))
            .to_owned()
    };
    let shown: Vec<String> = text
        .split_whitespace()
        .chain(tool_label.split_whitespace())
        .map(bare)
        .collect();
    let clean = redact::scrub_text(label.strip_prefix("Run shell command: ").unwrap_or(label));
    let clean = se_types::terminal::line(&clean);
    clean.split_whitespace().enumerate().all(|(index, word)| {
        let word = bare(word);
        shown
            .iter()
            .any(|known| *known == word || (index == 0 && known.eq_ignore_ascii_case(&word)))
    })
}
