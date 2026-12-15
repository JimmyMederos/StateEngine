//! Sanitized, secret-scrubbed, bounded summaries for ACP tool calls,
//! permission approval prompts, and refusal / approval history records.
use super::redact::{self, MAX_DETAIL_BYTES, cap_utf8, is_sensitive_key};
use serde_json::{Map, Value};

pub(crate) const RAW_COMMAND_KEYS: [&str; 3] = ["command", "CommandLine", "cmd"];

const PATH_KEYS: [&str; 8] = [
    "filePath",
    "file_path",
    "path",
    "filepath",
    "target_file",
    "filename",
    "old_path",
    "new_path",
];

const DIR_KEYS: [&str; 2] = ["directory", "parentDir"];

pub(crate) fn has_raw_command_key(tool: &Value) -> bool {
    tool.get("rawInput")
        .and_then(Value::as_object)
        .is_some_and(|raw| RAW_COMMAND_KEYS.iter().any(|k| raw.contains_key(*k)))
}

fn parse_command_value(value: &Value) -> Option<String> {
    match value {
        Value::String(command) => {
            let trimmed = command.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Value::Array(words) => {
            let words: Vec<&str> = words.iter().map(Value::as_str).collect::<Option<_>>()?;
            let joined = words.join(" ");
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
    for key in RAW_COMMAND_KEYS {
        let Some(value) = raw.get(key) else {
            continue;
        };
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
    let raw_absent_or_empty = match tool.get("rawInput") {
        None | Some(Value::Null) => true,
        Some(Value::Object(map)) => map.is_empty(),
        _ => false,
    };
    if !raw_absent_or_empty {
        return None;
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

/// Enrich a permission request's display metadata from matching earlier
/// `tool_call` / `tool_call_update` updates in the active turn when the
/// permission payload omits `rawInput`, `locations`, `content`, or a specific
/// `kind`/`title`. Never used for policy decisions.
pub(crate) fn enrich_tool_call(tool: &Value, prior_tools: &[Value]) -> Value {
    let Some(base) = tool.as_object() else {
        return tool.clone();
    };
    let Some(id) = base
        .get("toolCallId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return tool.clone();
    };
    let mut merged = base.clone();
    for update in prior_tools.iter().rev() {
        let Some(obj) = update.as_object() else {
            continue;
        };
        if obj.get("toolCallId").and_then(Value::as_str) != Some(id) {
            continue;
        }
        merge_missing_object(&mut merged, obj, "rawInput");
        merge_missing_array(&mut merged, obj, "locations");
        merge_missing_array(&mut merged, obj, "content");
        merge_missing_str(&mut merged, obj, "name");
        merge_richer_kind(&mut merged, obj);
        merge_richer_title(&mut merged, obj);
    }
    Value::Object(merged)
}

fn merge_missing_object(target: &mut Map<String, Value>, source: &Map<String, Value>, key: &str) {
    let target_empty = target
        .get(key)
        .and_then(Value::as_object)
        .is_none_or(Map::is_empty);
    if target_empty
        && let Some(src) = source.get(key).and_then(Value::as_object)
        && !src.is_empty()
    {
        target.insert(key.to_owned(), Value::Object(src.clone()));
    }
}

fn merge_missing_array(target: &mut Map<String, Value>, source: &Map<String, Value>, key: &str) {
    let target_empty = target
        .get(key)
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    if target_empty
        && let Some(src) = source.get(key).and_then(Value::as_array)
        && !src.is_empty()
    {
        target.insert(key.to_owned(), Value::Array(src.clone()));
    }
}

fn merge_missing_str(target: &mut Map<String, Value>, source: &Map<String, Value>, key: &str) {
    let target_empty = target
        .get(key)
        .and_then(Value::as_str)
        .is_none_or(|s| s.trim().is_empty());
    if target_empty
        && let Some(src) = source.get(key).and_then(Value::as_str)
        && !src.trim().is_empty()
    {
        target.insert(key.to_owned(), Value::String(src.to_owned()));
    }
}

fn merge_richer_kind(target: &mut Map<String, Value>, source: &Map<String, Value>) {
    let current = target.get("kind").and_then(Value::as_str).map(str::trim);
    if matches!(current, None | Some("" | "other"))
        && let Some(src) = source.get("kind").and_then(Value::as_str).map(str::trim)
        && !src.is_empty()
        && src != "other"
    {
        target.insert("kind".to_owned(), Value::String(src.to_owned()));
    }
}

fn merge_richer_title(target: &mut Map<String, Value>, source: &Map<String, Value>) {
    let current = target
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let generic = current.is_empty() || matches!(current, "execute" | "other" | "tool");
    if generic
        && let Some(src) = source.get("title").and_then(Value::as_str).map(str::trim)
        && !src.is_empty()
        && !matches!(src, "execute" | "other" | "tool")
    {
        target.insert("title".to_owned(), Value::String(src.to_owned()));
    }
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
    se_types::terminal::line(chosen).chars().take(64).collect()
}

/// Build a sanitized, secret-scrubbed, bounded summary of a tool call.
pub fn describe_tool_call(tool: &Value) -> Option<String> {
    let kind = trimmed_str(tool, "kind");
    let label = trimmed_str(tool, "title").or_else(|| trimmed_str(tool, "name"));

    if let Some(cmd) = raw_command(tool).or_else(|| {
        (kind == Some("execute"))
            .then(|| execute_command(tool))
            .flatten()
    }) {
        let clean = sanitize_refusal_detail(&cmd);
        if !clean.is_empty() {
            return Some(format!("command: {clean}"));
        }
    }

    if let Some(raw) = tool.get("rawInput").and_then(Value::as_object)
        && let Some(summary) = describe_code_or_patch(raw)
    {
        return Some(summary);
    }

    let paths = collect_paths(tool);
    if !paths.is_empty() {
        let prefix = action_prefix(kind, label, "file");
        let joined = join_capped(&paths, 4);
        let clean = sanitize_refusal_detail(&joined);
        if !clean.is_empty() {
            return Some(format!("{prefix}: {clean}"));
        }
    }

    if let Some(raw) = tool.get("rawInput").and_then(Value::as_object) {
        if let Some(summary) = describe_url_or_query(raw, kind, label) {
            return Some(summary);
        }
        if let Some(preview) = format_generic_raw_input(raw) {
            let base = base_label(kind, label);
            return Some(format!("{base} ({preview})"));
        }
    }

    match (kind, label) {
        (Some("execute"), Some(label)) => {
            Some(format!("command: {}", sanitize_refusal_detail(label)))
        }
        (Some(k), Some(label)) if k != "other" => Some(format!(
            "{} tool: {}",
            sanitize_refusal_detail(k),
            sanitize_refusal_detail(label)
        )),
        (_, Some(label)) => Some(format!("tool: {}", sanitize_refusal_detail(label))),
        (Some(k), None) => Some(format!("{} tool", sanitize_refusal_detail(k))),
        (None, None) => None,
    }
}

/// Build a sanitized, secret-scrubbed, bounded summary of a refused tool call.
pub fn describe_refused_tool(tool: &Value) -> Option<String> {
    describe_tool_call(tool).map(|detail| format!("Refused {detail}"))
}

/// Build a sanitized, secret-scrubbed, bounded summary of an approved tool call.
pub(crate) fn describe_approved_tool(tool: &Value) -> String {
    match describe_tool_call(tool) {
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

fn describe_code_or_patch(raw: &Map<String, Value>) -> Option<String> {
    for key in ["code", "script"] {
        if let Some(src) = raw.get(key).and_then(Value::as_str).map(str::trim)
            && !src.is_empty()
        {
            let clean = sanitize_refusal_detail(src);
            if !clean.is_empty() {
                return Some(format!("code: {clean}"));
            }
        }
    }
    for key in ["patchText", "patch"] {
        if let Some(patch) = raw.get(key).and_then(Value::as_str).map(str::trim)
            && !patch.is_empty()
        {
            let files = extract_patch_paths(patch);
            let detail = if !files.is_empty() {
                join_capped(&files, 4)
            } else {
                patch
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .unwrap_or(patch)
                    .to_owned()
            };
            let clean = sanitize_refusal_detail(&detail);
            if !clean.is_empty() {
                return Some(format!("patch: {clean}"));
            }
        }
    }
    None
}

fn extract_patch_paths(patch: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in patch.lines() {
        let trimmed = line.trim();
        let candidate = trimmed
            .strip_prefix("*** Update File: ")
            .or_else(|| trimmed.strip_prefix("*** Add File: "))
            .or_else(|| trimmed.strip_prefix("*** Delete File: "))
            .or_else(|| trimmed.strip_prefix("*** Move to: "))
            .or_else(|| trimmed.strip_prefix("+++ b/"))
            .or_else(|| trimmed.strip_prefix("+++ "))
            .or_else(|| trimmed.strip_prefix("--- a/"))
            .or_else(|| trimmed.strip_prefix("--- "))
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "/dev/null");
        if let Some(p) = candidate
            && !paths.iter().any(|existing| existing == p)
        {
            paths.push(p.to_owned());
        }
    }
    paths
}

const TARGET_MOVE_KEYS: [&str; 7] = [
    "oldPath",
    "newPath",
    "source",
    "destination",
    "from",
    "to",
    "target",
];

/// Extract every target file or directory path referenced by an ACP tool call
/// for workspace-containment policy checks. Unlike display summaries, this
/// inspects every path, directory, move, array, patch, location, and diff field
/// without short-circuiting.
pub(crate) fn extract_target_paths(tool: &Value) -> Vec<String> {
    collect_paths_inner(tool, true)
}

fn push_unique(paths: &mut Vec<String>, candidate: &str) {
    let trimmed = candidate.trim();
    if !trimmed.is_empty() && !paths.iter().any(|existing| existing == trimmed) {
        paths.push(trimmed.to_owned());
    }
}

fn collect_paths(tool: &Value) -> Vec<String> {
    collect_paths_inner(tool, false)
}

fn collect_paths_inner(tool: &Value, all_targets: bool) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(raw) = tool.get("rawInput").and_then(Value::as_object) {
        for key in PATH_KEYS {
            if let Some(val) = raw.get(key).and_then(Value::as_str) {
                push_unique(&mut paths, val);
            }
        }
        if all_targets || paths.is_empty() {
            for key in DIR_KEYS {
                if let Some(val) = raw.get(key).and_then(Value::as_str) {
                    push_unique(&mut paths, val);
                }
            }
        }
        if all_targets {
            for key in TARGET_MOVE_KEYS {
                if let Some(val) = raw.get(key).and_then(Value::as_str) {
                    push_unique(&mut paths, val);
                }
            }
            for key in ["paths", "files"] {
                for item in raw.get(key).and_then(Value::as_array).into_iter().flatten() {
                    if let Some(val) = item.as_str().or_else(|| {
                        item.get("path")
                            .or_else(|| item.get("filePath"))
                            .and_then(Value::as_str)
                    }) {
                        push_unique(&mut paths, val);
                    }
                }
            }
            for key in ["patchText", "patch"] {
                if let Some(patch) = raw.get(key).and_then(Value::as_str) {
                    for p in extract_patch_paths(patch) {
                        push_unique(&mut paths, &p);
                    }
                }
            }
        }
    }
    for loc in tool
        .get("locations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(val) = loc.get("path").and_then(Value::as_str) {
            push_unique(&mut paths, val);
        }
    }
    for item in tool
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if item.get("type").and_then(Value::as_str) == Some("diff")
            && let Some(val) = item.get("path").and_then(Value::as_str)
        {
            push_unique(&mut paths, val);
        }
    }
    paths
}

fn describe_url_or_query(
    raw: &Map<String, Value>,
    kind: Option<&str>,
    label: Option<&str>,
) -> Option<String> {
    for key in ["url", "uri"] {
        if let Some(val) = raw.get(key).and_then(Value::as_str).map(str::trim)
            && !val.is_empty()
        {
            let prefix = action_prefix(kind, label, "fetch");
            let clean = sanitize_refusal_detail(val);
            if !clean.is_empty() {
                return Some(format!("{prefix}: {clean}"));
            }
        }
    }
    for key in ["query", "pattern"] {
        if let Some(val) = raw.get(key).and_then(Value::as_str).map(str::trim)
            && !val.is_empty()
        {
            let prefix = action_prefix(kind, label, "search");
            let clean = sanitize_refusal_detail(val);
            if !clean.is_empty() {
                return Some(format!("{prefix}: {clean}"));
            }
        }
    }
    None
}

fn format_generic_raw_input(raw: &Map<String, Value>) -> Option<String> {
    let mut parts = Vec::new();
    let has_non_cwd = raw.keys().any(|k| !matches!(k.as_str(), "cwd" | "workdir"));
    for (key, value) in raw {
        if has_non_cwd && matches!(key.as_str(), "cwd" | "workdir") {
            continue;
        }
        let formatted = if is_sensitive_key(key) {
            "[REDACTED]".to_owned()
        } else {
            match value {
                Value::String(s) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    sanitize_refusal_detail(trimmed)
                }
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                Value::Array(arr) if !arr.is_empty() => format!("[{} items]", arr.len()),
                Value::Object(obj) if !obj.is_empty() => format!("{{{} keys}}", obj.len()),
                _ => continue,
            }
        };
        if !formatted.is_empty() {
            let safe_key = se_types::terminal::line(key);
            parts.push(format!("{safe_key}={formatted}"));
            if parts.len() >= 3 {
                break;
            }
        }
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join(", ");
    Some(cap_utf8(&joined, MAX_DETAIL_BYTES))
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn enrich_tool_call_fills_omitted_fields_from_matching_prior_updates() {
        let bare_perm = json!({
            "toolCallId": "call-1",
            "kind": "other",
            "title": "execute"
        });
        let prior = vec![
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "other-call",
                "kind": "execute",
                "rawInput": {"command": "wrong-call"}
            }),
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "call-1",
                "kind": "other",
                "name": "execute",
                "rawInput": {"code": "await shell('git log --oneline -n 3')"}
            }),
        ];
        let enriched = enrich_tool_call(&bare_perm, &prior);
        assert_eq!(tool_label(&enriched), "execute");
        let desc = describe_tool_call(&enriched).unwrap_or_default();
        assert!(
            desc.starts_with("code: ") && desc.contains("git log --oneline -n 3"),
            "{desc}"
        );
        assert!(!desc.contains("wrong-call"), "{desc}");
    }

    #[test]
    fn enrich_tool_call_prefers_latest_update_when_raw_input_changes() {
        let bare_perm = json!({
            "toolCallId": "call-2",
            "kind": "other",
            "title": "execute"
        });
        let prior = vec![
            json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "call-2",
                "kind": "other",
                "rawInput": {"command": "git status"}
            }),
            json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "call-2",
                "kind": "other",
                "rawInput": {"command": "rm -rf /tmp/latest"}
            }),
        ];
        let enriched = enrich_tool_call(&bare_perm, &prior);
        assert_eq!(
            describe_tool_call(&enriched).as_deref(),
            Some("command: rm -rf /tmp/latest")
        );
    }
}
