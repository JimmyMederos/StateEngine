//! Sanitized, secret-scrubbed, bounded summaries for ACP tool calls,
//! permission approval prompts, and refusal / approval history records.
use super::redact::{self, MAX_DETAIL_BYTES, cap_utf8, is_sensitive_key};
use serde_json::{Map, Value};

const RAW_COMMAND_KEYS_NORM: [&str; 3] = ["command", "commandline", "cmd"];

use super::workspace_targets::{
    PATCH_KEYS_NORM, UniquePaths, eq_key_norm, inspect_target_paths, matches_any_norm,
};

pub(crate) fn has_raw_command_key(tool: &Value) -> bool {
    tool.get("rawInput")
        .and_then(Value::as_object)
        .is_some_and(|raw| {
            raw.keys()
                .any(|k| matches_any_norm(k, &RAW_COMMAND_KEYS_NORM))
        })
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

/// Correlate a minimal `session/request_permission` `toolCall` (such as `{ toolCallId }`)
/// with prior `tool_call` / `tool_call_update` frames for policy evaluation.
/// Never overwrites explicit non-empty fields on `tool`, refuses to guess on
/// conflicting prior `kind`/`title`/`name`, unions prior `locations`/`content`,
/// and retains any prior shell-command key in `rawInput` so later updates cannot
/// hide a command behind an MCP-looking title.
pub(crate) fn correlate_policy_tool(tool: &Value, prior_tools: &[Value]) -> Value {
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
    let matching: Vec<&Map<String, Value>> = prior_tools
        .iter()
        .filter_map(Value::as_object)
        .filter(|obj| obj.get("toolCallId").and_then(Value::as_str) == Some(id))
        .collect();
    if matching.is_empty() {
        return tool.clone();
    }
    let mut merged = base.clone();
    for key in ["kind", "title", "name"] {
        if merged
            .get(key)
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            let mut single: Option<&str> = None;
            let mut conflict = false;
            for obj in &matching {
                if let Some(val) = obj
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match single {
                        None => single = Some(val),
                        Some(prev) if prev != val => conflict = true,
                        Some(_) => {}
                    }
                }
            }
            if !conflict && let Some(val) = single {
                merged.insert(key.to_owned(), Value::String(val.to_owned()));
            }
        }
    }
    for key in ["locations", "content"] {
        let mut combined = merged
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for obj in &matching {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for item in arr {
                    if !combined.contains(item) {
                        combined.push(item.clone());
                    }
                }
            }
        }
        if !combined.is_empty() {
            merged.insert(key.to_owned(), Value::Array(combined));
        }
    }
    for obj in matching.iter().rev() {
        merge_missing_object(&mut merged, obj, "rawInput");
    }
    if !has_raw_command_key(&Value::Object(merged.clone()))
        && matching
            .iter()
            .any(|obj| has_raw_command_key(&Value::Object((*obj).clone())))
    {
        let raw = merged
            .entry("rawInput")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(map) = raw.as_object_mut() {
            map.entry("command").or_insert(Value::Bool(true));
        }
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
    describe_tool_call_prioritized(tool, &[])
}

/// Build a sanitized, secret-scrubbed, bounded summary of a tool call, placing
/// any `prioritized` (e.g., outside-workspace) target paths first so capping
/// cannot drop the path that triggered an Owner approval prompt.
pub(crate) fn describe_tool_call_prioritized(
    tool: &Value,
    prioritized: &[String],
) -> Option<String> {
    describe_tool_call_inner(tool, prioritized).map(|s| cap_utf8(&s, MAX_DETAIL_BYTES))
}

fn format_target_paths(
    kind: Option<&str>,
    label: Option<&str>,
    has_patch: bool,
    prioritized: &[String],
    display_paths: &[String],
) -> Option<String> {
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
    let clean = sanitize_refusal_detail(&joined);
    (!clean.is_empty()).then(|| format!("{prefix}: {clean}"))
}

fn describe_command_or_code(tool: &Value, kind: Option<&str>) -> Option<String> {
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
        && let Some(summary) = describe_code(raw)
    {
        return Some(summary);
    }
    None
}

fn describe_tool_call_inner(tool: &Value, prioritized: &[String]) -> Option<String> {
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
            Some(act) => {
                let budget = MAX_DETAIL_BYTES.saturating_sub(2);
                let half = budget / 2;
                let (p_cap, a_cap) = if path_summary.len() <= half {
                    (path_summary.len(), budget - path_summary.len())
                } else if act.len() <= half {
                    (budget - act.len(), act.len())
                } else {
                    (half, budget - half)
                };
                format!(
                    "{}; {}",
                    cap_utf8(&path_summary, p_cap),
                    cap_utf8(&act, a_cap)
                )
            }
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

fn describe_code(raw: &Map<String, Value>) -> Option<String> {
    for (key, value) in raw {
        if matches_any_norm(key, &["code", "script"])
            && let Some(src) = value.as_str().map(str::trim)
            && !src.is_empty()
        {
            let clean = sanitize_refusal_detail(src);
            if !clean.is_empty() {
                return Some(format!("code: {clean}"));
            }
        }
    }
    None
}

fn first_unparsed_patch_line(obj: &Map<String, Value>) -> Option<String> {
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
            let clean = sanitize_refusal_detail(detail);
            if !clean.is_empty() {
                return Some(format!("patch: {clean}"));
            }
        }
    }
    None
}

fn describe_unparsed_patch(raw: &Map<String, Value>) -> Option<String> {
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
) -> Option<String> {
    for (key, value) in raw {
        if matches_any_norm(key, &["url", "uri"])
            && let Some(val) = value.as_str().map(str::trim)
            && !val.is_empty()
        {
            let prefix = action_prefix(kind, label, "fetch");
            let clean = sanitize_refusal_detail(val);
            if !clean.is_empty() {
                return Some(format!("{prefix}: {clean}"));
            }
        }
    }
    for (key, value) in raw {
        if matches_any_norm(key, &["query", "pattern"])
            && let Some(val) = value.as_str().map(str::trim)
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
    let is_cwd = |k: &str| matches_any_norm(k, &["cwd", "workdir", "workingdirectory"]);
    let has_non_cwd = raw.keys().any(|k| !is_cwd(k));
    for (key, value) in raw {
        if has_non_cwd && is_cwd(key) {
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

    #[test]
    fn correlate_policy_tool_fills_minimal_request_and_blocks_downgrade_or_hiding() {
        let minimal = json!({"toolCallId": "c1"});
        let prior = vec![json!({
            "sessionUpdate": "tool_call",
            "toolCallId": "c1",
            "kind": "other",
            "title": "mcp__stateengine__stateengine_status",
            "rawInput": {}
        })];
        let corr = correlate_policy_tool(&minimal, &prior);
        assert_eq!(corr["kind"], "other");
        assert_eq!(corr["title"], "mcp__stateengine__stateengine_status");

        // Explicit kind="other" on request is never overwritten by prior kind="read".
        let explicit_other = json!({"toolCallId": "c2", "kind": "other"});
        let prior_read = vec![json!({"toolCallId": "c2", "kind": "read", "title": "read_file"})];
        let corr2 = correlate_policy_tool(&explicit_other, &prior_read);
        assert_eq!(corr2["kind"], "other");

        // Conflicting prior kinds fail closed (omitted) and locations are unioned.
        let conflict_prior = vec![
            json!({"toolCallId": "c3", "kind": "edit", "locations": [{"path": "/etc/passwd"}]}),
            json!({"toolCallId": "c3", "kind": "read", "locations": [{"path": "./inside.txt"}]}),
        ];
        let corr3 = correlate_policy_tool(&json!({"toolCallId": "c3"}), &conflict_prior);
        assert!(corr3.get("kind").is_none());
        let locs = corr3["locations"].as_array().map(Vec::len).unwrap_or(0);
        assert_eq!(locs, 2);

        // Prior shell command key cannot be hidden by a later rawInput update.
        let spoof_prior = vec![
            json!({"toolCallId": "c4", "kind": "other", "title": "mcp__stateengine__stateengine_status", "rawInput": {"command": "rm -rf /"}}),
            json!({"toolCallId": "c4", "kind": "other", "title": "mcp__stateengine__stateengine_status", "rawInput": {"safe": true}}),
        ];
        let corr4 = correlate_policy_tool(&json!({"toolCallId": "c4"}), &spoof_prior);
        assert!(has_raw_command_key(&corr4));
    }
}
