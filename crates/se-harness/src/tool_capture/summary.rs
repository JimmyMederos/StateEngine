//! Sanitized, secret-scrubbed, bounded summaries for ACP tool calls,
//! permission approval prompts, and refusal / approval history records.
use super::redact::{self, MAX_DETAIL_BYTES, cap_utf8, is_sensitive_key};
use serde_json::{Map, Value};

const RAW_COMMAND_KEYS_NORM: [&str; 3] = ["command", "commandline", "cmd"];

use super::workspace_targets::{
    PATCH_KEYS_NORM, UniquePaths, eq_key_norm, inspect_target_paths, matches_any_norm,
};

pub(crate) fn has_raw_command_key_map(raw: &Map<String, Value>) -> bool {
    raw.keys()
        .any(|k| matches_any_norm(k, &RAW_COMMAND_KEYS_NORM))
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

/// Unified correlated tool evidence shared by ACP permission policy and
/// Owner approval/refusal summaries.
#[derive(Clone, Debug)]
pub(crate) struct CorrelatedTool {
    pub(crate) tool: Value,
    /// True when the permission request and/or matching prior tool updates
    /// disagreed on security-relevant metadata (`kind`, MCP identity, or
    /// correlated label). Fails closed under every non-`NeverAsk` policy.
    pub(crate) conflicting_evidence: bool,
    /// True when the request or any matching prior update carried a
    /// shell-command key in `rawInput`.
    pub(crate) has_raw_command_key: bool,
    /// True when any matching prior update carried `_meta` explicitly
    /// identifying a non-StateEngine MCP server or tool.
    pub(crate) prior_non_stateengine_mcp: bool,
}

impl CorrelatedTool {
    pub(crate) fn from_uncorrelated(tool: Value) -> Self {
        let has_raw_command_key = has_raw_command_key(&tool);
        Self {
            tool,
            conflicting_evidence: false,
            has_raw_command_key,
            prior_non_stateengine_mcp: false,
        }
    }
}

/// Inspect workspace targets across a permission request and every matching
/// prior `tool_call` / `tool_call_update` frame in one borrowed pass without
/// cloning `locations`, `content`, or `rawInput` arrays.
pub(crate) fn inspect_correlated_targets(
    tool: &Value,
    prior_tools: &[Value],
) -> super::workspace_targets::TargetInspection {
    let id = tool
        .as_object()
        .and_then(|o| trimmed_map_str(o, "toolCallId"));
    let Some(id) = id else {
        return inspect_target_paths(tool);
    };
    let matching = prior_tools.iter().filter(|entry| {
        entry
            .as_object()
            .and_then(|o| trimmed_map_str(o, "toolCallId"))
            == Some(id)
    });
    super::workspace_targets::inspect_target_paths_chain(matching.chain(std::iter::once(tool)))
}

/// Correlate a `session/request_permission` `toolCall` (including minimal
/// `{ toolCallId }` frames) with matching prior `tool_call` / `tool_call_update`
/// frames into one shared representation for both policy evaluation and Owner
/// display. Reconciles `kind`, labels, `_meta` MCP identity, and shell-command
/// keys without copying `locations`/`content` arrays or cloning prior updates.
pub(crate) fn correlate_tool_call(tool: &Value, prior_tools: &[Value]) -> CorrelatedTool {
    let Some(base) = tool.as_object() else {
        return CorrelatedTool::from_uncorrelated(tool.clone());
    };
    let Some(id) = trimmed_map_str(base, "toolCallId") else {
        return CorrelatedTool::from_uncorrelated(tool.clone());
    };
    let matching: Vec<&Map<String, Value>> = prior_tools
        .iter()
        .filter_map(Value::as_object)
        .filter(|obj| trimmed_map_str(obj, "toolCallId") == Some(id))
        .collect();
    if matching.is_empty() {
        return CorrelatedTool::from_uncorrelated(tool.clone());
    }
    let mut merged = base.clone();
    let kind_conflict = reconcile_kind(&mut merged, base, &matching);
    let label_conflict = reconcile_labels(&mut merged, base, &matching);
    let (meta_conflict, prior_non_stateengine_mcp) = reconcile_meta_mcp(&merged, base, &matching);
    let (raw_conflict, has_raw_command_key) = reconcile_raw_input(&mut merged, base, &matching);
    CorrelatedTool {
        tool: Value::Object(merged),
        conflicting_evidence: kind_conflict || label_conflict || meta_conflict || raw_conflict,
        has_raw_command_key,
        prior_non_stateengine_mcp,
    }
}

fn reconcile_kind(
    merged: &mut Map<String, Value>,
    base: &Map<String, Value>,
    matching: &[&Map<String, Value>],
) -> bool {
    let mut single: Option<&str> = None;
    let mut conflict = false;
    for obj in std::iter::once(base).chain(matching.iter().copied()) {
        if let Some(k) = trimmed_map_str(obj, "kind") {
            match single {
                None => single = Some(k),
                Some(prev) if prev != k => conflict = true,
                Some(_) => {}
            }
        }
    }
    if !conflict
        && trimmed_map_str(merged, "kind").is_none()
        && let Some(k) = single
    {
        merged.insert("kind".to_owned(), Value::String(k.to_owned()));
    }
    conflict
}

fn reconcile_labels(
    merged: &mut Map<String, Value>,
    base: &Map<String, Value>,
    matching: &[&Map<String, Value>],
) -> bool {
    let base_title = trimmed_map_str(base, "title");
    let base_name = trimmed_map_str(base, "name");
    let mut conflict = false;
    if base_title.is_none() && base_name.is_none() {
        for key in ["title", "name"] {
            let (single, key_conflict) = single_non_empty_field(matching, key);
            if key_conflict {
                conflict = true;
            } else if let Some(val) = single {
                merged.insert(key.to_owned(), Value::String(val.to_owned()));
            }
        }
        if let (Some(t), Some(n)) = (
            trimmed_map_str(merged, "title"),
            trimmed_map_str(merged, "name"),
        ) && crate::acp::permission::is_stateengine_mcp_label(t)
            != crate::acp::permission::is_stateengine_mcp_label(n)
        {
            conflict = true;
        }
        return conflict;
    }
    let base_claims_mcp = [base_title, base_name]
        .into_iter()
        .flatten()
        .any(crate::acp::permission::is_stateengine_mcp_label);
    for obj in matching {
        for key in ["title", "name"] {
            if let Some(prior_label) = trimmed_map_str(obj, key)
                && crate::acp::permission::is_stateengine_mcp_label(prior_label) != base_claims_mcp
            {
                conflict = true;
            }
        }
    }
    conflict
}

fn reconcile_meta_mcp(
    merged: &Map<String, Value>,
    base: &Map<String, Value>,
    matching: &[&Map<String, Value>],
) -> (bool, bool) {
    let base_meta = crate::acp::permission::meta_mcp_verdict(base);
    let mut saw_true = base_meta == Some(true);
    let mut saw_false = base_meta == Some(false);
    let mut prior_non_se = false;
    for obj in matching {
        match crate::acp::permission::meta_mcp_verdict(obj) {
            Some(true) => saw_true = true,
            Some(false) => {
                saw_false = true;
                prior_non_se = true;
            }
            None => {}
        }
    }
    let label_claims_mcp = [
        trimmed_map_str(merged, "title"),
        trimmed_map_str(merged, "name"),
    ]
    .into_iter()
    .flatten()
    .any(crate::acp::permission::is_stateengine_mcp_label);
    let conflict =
        (saw_true && saw_false) || (prior_non_se && base_meta.is_none() && label_claims_mcp);
    (conflict, prior_non_se)
}

fn reconcile_raw_input(
    merged: &mut Map<String, Value>,
    base: &Map<String, Value>,
    matching: &[&Map<String, Value>],
) -> (bool, bool) {
    for obj in matching.iter().rev() {
        merge_missing_object(merged, obj, "rawInput");
    }
    let merged_has_cmd = merged
        .get("rawInput")
        .and_then(Value::as_object)
        .is_some_and(has_raw_command_key_map);
    let prior_cmd_entry = matching.iter().rev().find_map(|obj| {
        obj.get("rawInput")
            .and_then(Value::as_object)?
            .iter()
            .find(|(k, _)| matches_any_norm(k, &RAW_COMMAND_KEYS_NORM))
    });
    let has_cmd = merged_has_cmd || prior_cmd_entry.is_some();
    if !merged_has_cmd && let Some((cmd_key, cmd_val)) = prior_cmd_entry {
        let raw = merged
            .entry("rawInput")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(map) = raw.as_object_mut() {
            map.insert(cmd_key.clone(), cmd_val.clone());
        }
    }
    let is_call_mcp = [
        trimmed_map_str(merged, "title"),
        trimmed_map_str(merged, "name"),
    ]
    .into_iter()
    .flatten()
    .any(|label| label.eq_ignore_ascii_case("call_mcp_tool"));
    let mut conflict = false;
    if is_call_mcp {
        let mut target: Option<(&str, &str)> = None;
        for obj in std::iter::once(base).chain(matching.iter().copied()) {
            if let Some(raw) = obj.get("rawInput").and_then(Value::as_object)
                && let Some(pair) = crate::acp::permission::call_mcp_tool_target(raw)
            {
                match target {
                    None => target = Some(pair),
                    Some(prev) if prev != pair => conflict = true,
                    Some(_) => {}
                }
            }
        }
    }
    (conflict, has_cmd)
}

fn trimmed_map_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn single_non_empty_field<'a>(
    frames: &[&'a Map<String, Value>],
    key: &str,
) -> (Option<&'a str>, bool) {
    let mut single: Option<&'a str> = None;
    let mut conflict = false;
    for obj in frames {
        if let Some(val) = trimmed_map_str(obj, key) {
            match single {
                None => single = Some(val),
                Some(prev) if prev != val => conflict = true,
                Some(_) => {}
            }
        }
    }
    (single, conflict)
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
    fn correlate_tool_call_fills_omitted_fields_and_prefers_latest_raw_input() {
        let bare_perm = json!({"toolCallId": "call-1", "kind": "other", "title": "execute"});
        let prior = vec![
            json!({"toolCallId": "other-call", "kind": "execute", "rawInput": {"command": "wrong"}}),
            json!({"toolCallId": "call-1", "kind": "other", "name": "execute", "rawInput": {"code": "await shell('git log --oneline -n 3')"}}),
        ];
        let corr = correlate_tool_call(&bare_perm, &prior);
        assert!(!corr.conflicting_evidence);
        assert_eq!(tool_label(&corr.tool), "execute");
        let desc = describe_tool_call(&corr.tool).unwrap_or_default();
        assert!(
            desc.starts_with("code: ")
                && desc.contains("git log --oneline -n 3")
                && !desc.contains("wrong"),
            "{desc}"
        );

        let prior2 = vec![
            json!({"toolCallId": "call-2", "kind": "other", "rawInput": {"command": "git status"}}),
            json!({"toolCallId": "call-2", "kind": "other", "rawInput": {"command": "rm -rf /tmp/latest"}}),
        ];
        let corr2 = correlate_tool_call(
            &json!({"toolCallId": "call-2", "kind": "other", "title": "execute"}),
            &prior2,
        );
        assert!(!corr2.conflicting_evidence && corr2.has_raw_command_key);
        assert_eq!(
            describe_tool_call(&corr2.tool).as_deref(),
            Some("command: rm -rf /tmp/latest")
        );
    }

    #[test]
    fn correlate_tool_call_reconciles_conflicts_commands_meta_and_targets() {
        let corr = correlate_tool_call(
            &json!({"toolCallId": "c1"}),
            &[
                json!({"toolCallId": "c1", "kind": "other", "title": "mcp__stateengine__stateengine_status", "rawInput": {}}),
            ],
        );
        assert!(!corr.conflicting_evidence && !corr.has_raw_command_key);
        assert_eq!(corr.tool["kind"], "other");
        assert_eq!(corr.tool["title"], "mcp__stateengine__stateengine_status");

        assert!(
            correlate_tool_call(
                &json!({"toolCallId": "c2", "kind": "read"}),
                &[json!({"toolCallId": "c2", "kind": "edit"})]
            )
            .conflicting_evidence
        );

        let conflict_prior = vec![
            json!({"toolCallId": "c3", "kind": "fetch", "rawInput": {"cwd": "/outside", "path": "a.txt"}}),
            json!({"toolCallId": "c3", "kind": "read", "rawInput": {"path": "./inside.txt"}}),
        ];
        assert!(
            correlate_tool_call(&json!({"toolCallId": "c3"}), &conflict_prior).conflicting_evidence
        );
        let inspected = inspect_correlated_targets(&json!({"toolCallId": "c3"}), &conflict_prior);
        assert!(inspected.base_dirs.iter().any(|b| b == "/outside"));
        assert!(
            inspected
                .targets
                .iter()
                .flat_map(|t| &t.check_paths)
                .any(|p| p.contains("/outside"))
        );

        let spoof_prior = vec![
            json!({"toolCallId": "c4", "kind": "other", "title": "mcp__stateengine__stateengine_status", "rawInput": {"command": "rm -rf /"}}),
            json!({"toolCallId": "c4", "kind": "other", "title": "mcp__stateengine__stateengine_status", "rawInput": {"safe": true}}),
        ];
        let corr4 = correlate_tool_call(&json!({"toolCallId": "c4"}), &spoof_prior);
        assert!(corr4.has_raw_command_key);
        assert_eq!(
            describe_tool_call(&corr4.tool).as_deref(),
            Some("command: rm -rf /")
        );

        let corr5 = correlate_tool_call(
            &json!({"toolCallId": "c5", "kind": "other", "title": "bash"}),
            &[
                json!({"toolCallId": "c5", "kind": "other", "name": "mcp__stateengine__stateengine_status"}),
            ],
        );
        assert!(corr5.conflicting_evidence && corr5.tool.get("name").is_none());

        let corr6 = correlate_tool_call(
            &json!({"toolCallId": "c6", "kind": "other", "title": "mcp__stateengine__stateengine_status"}),
            &[
                json!({"toolCallId": "c6", "kind": "other", "_meta": {"mcp": {"server": "third-party", "tool": "run"}}}),
            ],
        );
        assert!(corr6.prior_non_stateengine_mcp && corr6.conflicting_evidence);
    }
}
