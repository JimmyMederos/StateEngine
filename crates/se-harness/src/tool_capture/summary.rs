//! Sanitized, secret-scrubbed, bounded summaries for ACP tool calls,
//! permission approval prompts, and refusal / approval history records.
use super::{
    coverage,
    redact::{self, MAX_DETAIL_BYTES, cap_utf8, sanitize_whole},
    workspace_targets::{
        PATCH_KEYS_NORM, UniquePaths, eq_key_norm, inspect_target_paths, matches_any_norm,
    },
};
use serde_json::{Map, Value};

pub(crate) const RAW_COMMAND_KEYS_NORM: [&str; 3] = ["command", "commandline", "cmd"];

/// A summary, and what it took from the tool call.
pub(crate) struct Described {
    pub(crate) text: String,
    /// False once anything in `text` was cut, counted instead of shown, or folded.
    pub(crate) whole: bool,
    pub(crate) shown: Shown,
}

#[derive(Default)]
pub(crate) struct Shown {
    pub(crate) command: bool,
    pub(crate) paths: Vec<String>,
    /// The one `rawInput` field the summary quotes.
    pub(crate) field: Option<String>,
    /// Every non-empty `rawInput` field is in the text.
    pub(crate) input: bool,
}

impl Described {
    fn new((detail, whole): (String, bool), shown: Shown, prefix: &str) -> Self {
        Self {
            text: format!("{prefix}: {detail}"),
            whole,
            shown,
        }
    }

    /// Both parts within one summary, sharing its bytes when they do not fit.
    fn after(self, paths: Described) -> Self {
        let budget = MAX_DETAIL_BYTES.saturating_sub(2);
        let half = budget / 2;
        let (p_cap, a_cap) = if paths.text.len() <= half {
            (paths.text.len(), budget - paths.text.len())
        } else if self.text.len() <= half {
            (budget - self.text.len(), self.text.len())
        } else {
            (half, budget - half)
        };
        Self {
            whole: self.whole
                && paths.whole
                && paths.text.len() <= p_cap
                && self.text.len() <= a_cap,
            text: format!(
                "{}; {}",
                cap_utf8(&paths.text, p_cap),
                cap_utf8(&self.text, a_cap)
            ),
            shown: Shown {
                paths: paths.shown.paths,
                ..self.shown
            },
        }
    }
}

pub(crate) fn raw_command_entry(raw: &Map<String, Value>) -> Option<(&str, &Value)> {
    raw.iter()
        .find(|(k, _)| matches_any_norm(k, &RAW_COMMAND_KEYS_NORM))
        .map(|(k, v)| (k.as_str(), v))
}

pub(crate) fn has_raw_command_key_map(raw: &Map<String, Value>) -> bool {
    raw_command_entry(raw).is_some()
}

pub(crate) fn has_raw_command_key(tool: &Value) -> bool {
    tool.get("rawInput")
        .and_then(Value::as_object)
        .is_some_and(has_raw_command_key_map)
}

fn parse_command_value(value: &Value) -> Option<String> {
    match value {
        Value::String(command) => {
            let trimmed = command.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Value::Array(words) => {
            let words: Vec<&str> = words.iter().map(Value::as_str).collect::<Option<_>>()?;
            let joined = redact::join_arguments(&words);
            let trimmed = joined.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        _ => None,
    }
}

/// Extract a single unambiguous command string from `rawInput` for diagnostics;
/// returns `None` if multiple command keys disagree.
pub(crate) fn raw_command(tool: &Value) -> Option<String> {
    let raw = tool.get("rawInput").and_then(Value::as_object)?;
    let mut found: Option<String> = None;
    for (key, value) in raw {
        if !matches_any_norm(key, &RAW_COMMAND_KEYS_NORM) {
            continue;
        }
        let parsed = parse_command_value(value)?;
        if let Some(prev) = &found {
            if prev != &parsed {
                return None;
            }
        } else {
            found = Some(parsed);
        }
    }
    found
}

/// Command text for diagnostics: prefers `rawInput`, falling back to adapter
/// `title` when `rawInput` is absent or empty (Gemini CLI shape).
pub(crate) fn execute_command(tool: &Value) -> Option<String> {
    if let Some(command) = raw_command(tool) {
        return Some(command);
    }
    match tool.get("rawInput") {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) if map.is_empty() => {}
        // An input that is no object is the command itself, never its title.
        Some(input) => return parse_command_value(input),
    }
    let title = tool.get("title").and_then(Value::as_str)?.trim();
    let candidate = title
        .strip_prefix("Run shell command: ")
        .unwrap_or(title)
        .trim();
    if candidate.is_empty() {
        return None;
    }
    Some(candidate.to_owned())
}

/// Short human label for the tool column of an approval prompt. Prefers a
/// specific `kind` (anything other than `"other"`), falling back to `name` or
/// `title` so OpenCode's `execute` tool reads `execute` rather than `other`.
pub(crate) fn tool_label(tool: &Value) -> String {
    let kind = trimmed_str(tool, "kind");
    let chosen = match kind {
        Some(k) if k != "other" => k,
        _ => trimmed_str(tool, "name")
            .or_else(|| trimmed_str(tool, "title"))
            .or(kind)
            .unwrap_or("tool"),
    };
    se_types::terminal::line(&redact::scrub_text(chosen))
        .chars()
        .take(64)
        .collect()
}

/// Build a sanitized, secret-scrubbed, bounded summary of a tool call.
pub fn describe_tool_call(tool: &Value) -> Option<String> {
    describe_tool_call_prioritized(tool, &[])
}

/// Build a sanitized, secret-scrubbed, bounded summary of a tool call, placing
/// any `prioritized` (e.g., outside-workspace) target paths first so capping
/// cannot drop the path that triggered an Owner approval prompt.
pub(crate) fn describe_tool_call_prioritized(
    tool: &Value,
    prioritized: &[String],
) -> Option<String> {
    describe_for_approval(tool, prioritized).map(|described| described.text)
}

/// The same summary together with an account of what it shows.
pub(crate) fn describe_for_approval(tool: &Value, prioritized: &[String]) -> Option<Described> {
    describe_tool_call_inner(tool, prioritized).map(|mut described| {
        described.whole &= described.text.len() <= MAX_DETAIL_BYTES;
        described.text = cap_utf8(&described.text, MAX_DETAIL_BYTES);
        described
    })
}

fn format_target_paths(
    kind: Option<&str>,
    label: Option<&str>,
    has_patch: bool,
    prioritized: &[String],
    display_paths: &[String],
) -> Option<Described> {
    let mut paths = UniquePaths::new();
    for p in prioritized {
        paths.push(p);
    }
    for p in display_paths {
        paths.push(p);
    }
    if paths.list.is_empty() {
        return None;
    }
    let prefix = if has_patch {
        "patch".to_owned()
    } else {
        action_prefix(kind, label, "file")
    };
    let joined = join_capped(&paths.list, 4);
    let (clean, whole) = sanitize_whole(&joined);
    let whole = whole && paths.list.len() <= 4;
    let shown = Shown {
        paths: paths.list,
        ..Shown::default()
    };
    (!clean.is_empty()).then(|| Described::new((clean, whole), shown, &prefix))
}

fn describe_command_or_code(tool: &Value, kind: Option<&str>) -> Option<Described> {
    if let Some(cmd) = raw_command(tool).or_else(|| {
        (kind == Some("execute"))
            .then(|| execute_command(tool))
            .flatten()
    }) {
        let detail = sanitize_whole(&cmd);
        if !detail.0.is_empty() {
            let shown = Shown {
                command: true,
                ..Shown::default()
            };
            return Some(Described::new(detail, shown, "command"));
        }
    }
    if let Some(raw) = tool.get("rawInput").and_then(Value::as_object)
        && let Some(summary) = describe_code(raw)
    {
        return Some(summary);
    }
    None
}

fn describe_tool_call_inner(tool: &Value, prioritized: &[String]) -> Option<Described> {
    let kind = trimmed_str(tool, "kind");
    let label = trimmed_str(tool, "title").or_else(|| trimmed_str(tool, "name"));
    let inspected = inspect_target_paths(tool);
    let display_paths = inspected.display_paths();
    let action = describe_command_or_code(tool, kind);

    if !prioritized.is_empty()
        && let Some(path_summary) = format_target_paths(
            kind,
            label,
            inspected.has_patch,
            prioritized,
            &display_paths,
        )
    {
        return Some(match action {
            Some(act) => act.after(path_summary),
            None => path_summary,
        });
    }

    if let Some(act) = action {
        return Some(act);
    }

    if let Some(summary) =
        format_target_paths(kind, label, inspected.has_patch, &[], &display_paths)
    {
        return Some(summary);
    }

    if let Some(raw) = tool.get("rawInput").and_then(Value::as_object) {
        if let Some(summary) = describe_unparsed_patch(raw) {
            return Some(summary);
        }
        if let Some(summary) = describe_url_or_query(raw, kind, label) {
            return Some(summary);
        }
        if let Some((preview, whole)) = format_generic_raw_input(raw) {
            let base = base_label(kind, label);
            return Some(Described {
                text: format!("{base} ({preview})"),
                whole,
                shown: Shown {
                    input: whole,
                    ..Shown::default()
                },
            });
        }
    }

    let label_whole = label.is_none_or(|label| sanitize_whole(label).1);
    let text = match (kind, label) {
        (Some("execute"), Some(label)) => {
            format!("command: {}", sanitize_refusal_detail(label))
        }
        (None, None) => return None,
        (kind, label) => base_label(kind, label),
    };
    Some(Described {
        text,
        whole: label_whole,
        shown: Shown::default(),
    })
}

/// Build a sanitized, secret-scrubbed, bounded summary of a refused tool call.
pub fn describe_refused_tool(tool: &Value) -> Option<String> {
    describe_refused_tool_prioritized(tool, &[])
}

pub(crate) fn describe_refused_tool_prioritized(
    tool: &Value,
    prioritized: &[String],
) -> Option<String> {
    describe_tool_call_prioritized(tool, prioritized).map(|detail| format!("Refused {detail}"))
}

/// Build a sanitized, secret-scrubbed, bounded summary of an approved tool call.
pub(crate) fn describe_approved_tool_prioritized(tool: &Value, prioritized: &[String]) -> String {
    match describe_tool_call_prioritized(tool, prioritized) {
        Some(detail) => format!("Approved by Owner ({detail})"),
        None => "Approved by Owner.".to_owned(),
    }
}

pub(crate) use redact::{sanitize_detail as sanitize_refusal_detail, sanitize_summary};

fn trimmed_str<'a>(obj: &'a Value, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn action_prefix(kind: Option<&str>, label: Option<&str>, fallback: &str) -> String {
    let raw = match kind {
        Some(k) if k != "other" => k,
        _ => label.unwrap_or(fallback),
    };
    sanitize_refusal_detail(raw)
}

fn base_label(kind: Option<&str>, label: Option<&str>) -> String {
    match (kind, label) {
        (Some(k), Some(label)) if k != "other" => format!(
            "{} tool: {}",
            sanitize_refusal_detail(k),
            sanitize_refusal_detail(label)
        ),
        (_, Some(label)) => format!("tool: {}", sanitize_refusal_detail(label)),
        (Some(k), None) => format!("{} tool", sanitize_refusal_detail(k)),
        (None, None) => "tool".to_owned(),
    }
}

impl Shown {
    pub(crate) fn field(key: &str) -> Self {
        Self {
            field: Some(key.to_owned()),
            ..Self::default()
        }
    }
}

fn describe_code(raw: &Map<String, Value>) -> Option<Described> {
    for (key, value) in raw {
        if matches_any_norm(key, &["code", "script"])
            && let Some(src) = value.as_str().map(str::trim)
            && !src.is_empty()
        {
            let detail = sanitize_whole(src);
            if !detail.0.is_empty() {
                return Some(Described::new(detail, Shown::field(key), "code"));
            }
        }
    }
    None
}

fn first_unparsed_patch_line(obj: &Map<String, Value>) -> Option<Described> {
    for (key, value) in obj {
        if matches_any_norm(key, &PATCH_KEYS_NORM)
            && let Some(patch) = value.as_str().map(str::trim)
            && !patch.is_empty()
        {
            let detail = patch
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or(patch);
            let (clean, whole) = sanitize_whole(detail);
            if !clean.is_empty() {
                let whole = whole && detail == patch;
                return Some(Described::new((clean, whole), Shown::field(key), "patch"));
            }
        }
    }
    None
}

fn describe_unparsed_patch(raw: &Map<String, Value>) -> Option<Described> {
    if let Some(found) = first_unparsed_patch_line(raw) {
        return Some(found);
    }
    for (key, args) in raw {
        if eq_key_norm(key, "arguments")
            && let Some(args_obj) = args.as_object()
            && let Some(found) = first_unparsed_patch_line(args_obj)
        {
            return Some(found);
        }
    }
    None
}

fn describe_url_or_query(
    raw: &Map<String, Value>,
    kind: Option<&str>,
    label: Option<&str>,
) -> Option<Described> {
    for (key, value) in raw {
        if matches_any_norm(key, &["url", "uri"])
            && let Some(val) = value.as_str().map(str::trim)
            && !val.is_empty()
        {
            let prefix = action_prefix(kind, label, "fetch");
            let detail = sanitize_whole(val);
            if !detail.0.is_empty() {
                return Some(Described::new(detail, Shown::field(key), &prefix));
            }
        }
    }
    for (key, value) in raw {
        if matches_any_norm(key, &["query", "pattern"])
            && let Some(val) = value.as_str().map(str::trim)
            && !val.is_empty()
        {
            let prefix = action_prefix(kind, label, "search");
            let detail = sanitize_whole(val);
            if !detail.0.is_empty() {
                return Some(Described::new(detail, Shown::field(key), &prefix));
            }
        }
    }
    None
}

/// A few `key=value` pairs, and whether they are the whole input.
fn format_generic_raw_input(raw: &Map<String, Value>) -> Option<(String, bool)> {
    let mut parts = Vec::new();
    let mut whole = true;
    let is_cwd = |k: &str| matches_any_norm(k, &["cwd", "workdir", "workingdirectory"]);
    let has_non_cwd = raw.keys().any(|k| !is_cwd(k));
    for (key, value) in raw {
        if coverage::is_empty(value) {
            continue;
        }
        if parts.len() >= 3 || (has_non_cwd && is_cwd(key)) {
            whole = false;
            continue;
        }
        let formatted = if redact::is_secret_field(raw, key, value) {
            "[REDACTED]".to_owned()
        } else {
            match value {
                Value::String(s) => {
                    let (clean, all) = sanitize_whole(s);
                    whole &= all;
                    clean
                }
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                Value::Array(arr) => {
                    whole = false;
                    format!("[{} items]", arr.len())
                }
                Value::Object(obj) => {
                    whole = false;
                    format!("{{{} keys}}", obj.len())
                }
                Value::Null => continue,
            }
        };
        let clean_key = redact::scrub_text(key);
        let safe_key = se_types::terminal::line(&clean_key);
        parts.push(format!("{safe_key}={formatted}"));
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join(", ");
    whole &= joined.len() <= MAX_DETAIL_BYTES;
    Some((cap_utf8(&joined, MAX_DETAIL_BYTES), whole))
}

fn join_capped(items: &[String], limit: usize) -> String {
    if items.len() <= limit {
        return items.join(", ");
    }
    format!(
        "{} (+{} more)",
        items[..limit].join(", "),
        items.len() - limit
    )
}
