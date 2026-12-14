//! Permission choices stay attached to their original request. An uncertain
//! response is never retried as another approval.
use super::failure;
use se_types::Result;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Whether the ACP client advertises and answers `fs/write_text_file` inside
/// the session's workspace. Derived from the saved profile's sandbox, never
/// from a protocol suggestion. This bounds only StateEngine's client callbacks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WorkspaceAccess {
    #[default]
    ReadOnly,
    ReadWrite,
}
impl WorkspaceAccess {
    pub fn from_saved_sandbox(sandbox: se_config::config_policy::EffectiveSandbox) -> Self {
        match sandbox {
            se_config::config_policy::EffectiveSandbox::ReadOnly => Self::ReadOnly,
            se_config::config_policy::EffectiveSandbox::WorkspaceWrite
            | se_config::config_policy::EffectiveSandbox::Bypass => Self::ReadWrite,
        }
    }
    pub fn allows_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// Answers permission RPCs; this does not establish a filesystem or network
/// sandbox. Construct this from the saved profile, never a protocol suggestion.
#[derive(Clone, Copy)]
pub enum PermissionPolicy {
    NeverAsk,
    Refuse,
    /// The saved preset decides each tool call and refuses calls outside it.
    Preset(se_config::config_policy::LaunchPermissions),
    /// The saved preset allows in-preset calls and routes out-of-preset calls to Owner approval.
    PresetWithApproval(se_config::config_policy::LaunchPermissions),
}
impl PermissionPolicy {
    pub fn from_saved_approval(approval: se_config::config_policy::Approval) -> Self {
        match approval {
            se_config::config_policy::Approval::Never => Self::NeverAsk,
            _ => Self::Refuse,
        }
    }
    /// Only a named bypass profile that never asks approves every call.
    pub fn from_saved(
        resolved: &se_config::config_policy::ResolvedProfile,
        permissions: se_config::config_policy::LaunchPermissions,
    ) -> Self {
        use se_config::config_policy::{Approval, ApprovalMode, EffectiveSandbox as Sandbox};
        match (resolved.sandbox, resolved.approval, permissions.approval) {
            (Sandbox::Bypass, Approval::Never, _) => Self::NeverAsk,
            (Sandbox::ReadOnly | Sandbox::WorkspaceWrite, Approval::Never, _) => {
                Self::Preset(permissions)
            }
            (
                Sandbox::Bypass | Sandbox::ReadOnly | Sandbox::WorkspaceWrite,
                Approval::OnRequest | Approval::Untrusted,
                ApprovalMode::OwnerQueue,
            ) => Self::PresetWithApproval(permissions),
            (
                Sandbox::Bypass | Sandbox::ReadOnly | Sandbox::WorkspaceWrite,
                Approval::OnRequest | Approval::Untrusted,
                ApprovalMode::NonInteractive,
            ) => Self::Preset(permissions),
        }
    }
    /// Whether this policy approves the tool call, or why it refuses it.
    pub fn decide(self, tool: &Value) -> std::result::Result<(), &'static str> {
        use se_config::config_policy::Preset;
        let permissions = match self {
            Self::NeverAsk => return Ok(()),
            Self::Refuse => {
                return Err(
                    "The saved profile requires approval; no approval path is available. This tool call was refused.",
                );
            }
            Self::Preset(permissions) | Self::PresetWithApproval(permissions) => permissions,
        };
        let kind = tool.get("kind").and_then(Value::as_str).unwrap_or("other");
        if matches!(kind, "other" | "execute")
            && !has_raw_command_key(tool)
            && is_stateengine_mcp_tool(tool, kind == "other")
        {
            return Ok(());
        }
        match (permissions.preset, kind) {
            (Preset::Locked | Preset::Default | Preset::Full, "read" | "search" | "think") => {
                Ok(())
            }
            (Preset::Locked, _) => Err(
                "The locked preset allows reading and searching only; this tool call was refused.",
            ),
            (Preset::Default | Preset::Full, "fetch") if !permissions.network => {
                Err("Network is off for this profile; this tool call was refused.")
            }
            (Preset::Default | Preset::Full, "fetch" | "edit" | "delete" | "move" | "execute")
            | (Preset::Full, _) => Ok(()),
            (Preset::Default, _) => {
                Err("The default preset does not allow this kind of tool call; it was refused.")
            }
        }
    }
    /// Surface at launch and in status; protocol permissions are not containment.
    pub fn notice(self) -> &'static str {
        match self {
            Self::NeverAsk => {
                "StateEngine adds no execution sandbox. The selected harness owns permissions and sandboxing. The saved never-ask profile allows its protocol permission requests."
            }
            Self::Refuse => {
                "StateEngine adds no execution sandbox. The selected harness owns permissions and sandboxing. Protocol permission requests are refused because this headless session cannot collect approval."
            }
            Self::Preset(_) | Self::PresetWithApproval(_) => {
                "StateEngine adds no execution sandbox or shell network firewall. Protocol permission requests are answered by the saved preset: reads always, edits and workspace commands under default, all tool calls under full, protocol fetch only with network on."
            }
        }
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct PermissionRefusal {
    pub request: u64,
    pub reason: String,
}
#[derive(Clone, Serialize)]
pub struct PermissionOption {
    pub id: String,
    pub name: String,
    pub kind: String,
}
#[derive(Clone, Serialize)]
pub struct PermissionView {
    pub request: u64,
    pub tool: Value,
    pub options: Vec<PermissionOption>,
    pub response_uncertain: bool,
}
pub(super) struct Permission {
    pub id: Value,
    pub view: PermissionView,
    pub tool_call_id: Option<String>,
    pub policy_reason: Option<&'static str>,
    pub requested_at_us: i64,
}
impl Permission {
    pub fn parse(number: u64, id: Value, params: &Value) -> Result<Self> {
        let tool = params
            .get("toolCall")
            .filter(|v| v.is_object())
            .ok_or_else(|| failure("ACP permission", "original tool call is absent"))?
            .clone();
        let encoded =
            serde_json::to_vec(params).map_err(|_| failure("ACP permission", "invalid request"))?;
        if encoded.len() > 64 * 1024 {
            return Err(failure(
                "ACP permission",
                "request exceeds 64 KiB; no truncated choice accepted",
            ));
        }
        let values = params
            .get("options")
            .and_then(Value::as_array)
            .filter(|v| !v.is_empty() && v.len() <= 32)
            .ok_or_else(|| failure("ACP permission", "one to 32 original options required"))?;
        let mut ids = BTreeSet::new();
        let mut options = Vec::new();
        for value in values {
            let id = bounded(value, "optionId", 512)?;
            let name = bounded(value, "name", 4096)?;
            let kind = bounded(value, "kind", 64)?;
            if !ids.insert(id.clone())
                || !matches!(
                    kind.as_str(),
                    "allow_once" | "allow_always" | "reject_once" | "reject_always"
                )
            {
                return Err(failure("ACP permission", "duplicate or unknown option"));
            }
            options.push(PermissionOption { id, name, kind });
        }
        let requested_at_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0);
        Ok(Self {
            id,
            view: PermissionView {
                request: number,
                tool,
                options,
                response_uncertain: false,
            },
            tool_call_id: None,
            policy_reason: None,
            requested_at_us,
        })
    }
    pub fn automatic(&self, policy: PermissionPolicy) -> (Value, Option<&'static str>) {
        let (kinds, reason): (&[&str], _) = match policy.decide(&self.view.tool) {
            // An approval covers this one call. A persistent allow would
            // change the harness's own future policy, so it is not chosen.
            Ok(()) => (&["allow_once"], None),
            Err(reason) => (&["reject_once", "reject_always"], Some(reason)),
        };
        for kind in kinds {
            if let Some(option) = self.view.options.iter().find(|v| v.kind == *kind) {
                return (selected(&option.id), reason);
            }
        }
        let persistent_only = self.view.options.iter().any(|v| v.kind == "allow_always");
        (
            cancelled(),
            reason.or(Some(if persistent_only {
                "The harness offered only a persistent allow, which would change its own future policy; this tool call was refused. Set the harness's native permission level instead."
            } else {
                "The harness offered no allow option; this tool call was refused."
            })),
        )
    }
    pub fn select(&mut self, option: Option<&str>) -> Result<Value> {
        if self.view.response_uncertain {
            return Err(failure(
                "ACP permission",
                "original response remains uncertain; do not replay",
            ));
        }
        let response = match option {
            Some(option) if self.view.options.iter().any(|v| v.id == option) => selected(option),
            Some(_) => {
                return Err(failure(
                    "ACP permission",
                    "choice is not an original offered option",
                ));
            }
            None => cancelled(),
        };
        self.view.response_uncertain = true;
        Ok(response)
    }
    pub fn has_allow_once(&self) -> bool {
        self.view.options.iter().any(|v| v.kind == "allow_once")
    }
    pub fn allow_once_id(&self) -> Option<&str> {
        self.view
            .options
            .iter()
            .find(|v| v.kind == "allow_once")
            .map(|v| v.id.as_str())
    }
    pub fn reject_id(&self) -> Option<&str> {
        for kind in ["reject_once", "reject_always"] {
            if let Some(opt) = self.view.options.iter().find(|v| v.kind == kind) {
                return Some(opt.id.as_str());
            }
        }
        None
    }
    pub fn tool_label(&self) -> String {
        let kind = self
            .view
            .tool
            .get("kind")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("tool");
        se_types::terminal::line(kind).chars().take(64).collect()
    }
    pub fn summary(&self) -> String {
        let raw = describe_tool_call(&self.view.tool).unwrap_or_else(|| {
            let fallback = self
                .view
                .tool
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("tool call");
            sanitize_refusal_detail(fallback)
        });
        se_types::terminal::line(&raw).chars().take(400).collect()
    }
    /// Combine the policy reason with a sanitized, bounded summary of the
    /// refused command or tool so operators see what was refused.
    pub fn describe_refusal(&self, reason: &str) -> String {
        match describe_refused_tool(&self.view.tool) {
            Some(detail) => format!("{reason} {detail}"),
            None => reason.to_owned(),
        }
    }
}
fn bounded(value: &Value, field: &str, cap: usize) -> Result<String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty() && v.len() <= cap)
        .map(str::to_owned)
        .ok_or_else(|| failure("ACP permission", "bounded option fields required"))
}
const RAW_COMMAND_KEYS: [&str; 3] = ["command", "CommandLine", "cmd"];

fn has_raw_command_key(tool: &Value) -> bool {
    tool.get("rawInput")
        .and_then(Value::as_object)
        .is_some_and(|raw| RAW_COMMAND_KEYS.iter().any(|k| raw.contains_key(*k)))
}

fn parse_command_value(value: &Value) -> Option<String> {
    match value {
        Value::String(command) => Some(command.trim().to_owned()),
        Value::Array(words) => {
            let words: Vec<&str> = words.iter().map(Value::as_str).collect::<Option<_>>()?;
            Some(words.join(" "))
        }
        _ => None,
    }
}

/// Extract a single unambiguous command string from `rawInput` for refusal
/// diagnostics; returns `None` if multiple command keys disagree.
fn raw_command(tool: &Value) -> Option<String> {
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

/// Command text for refusal diagnostics: prefers `rawInput`, falling back to
/// adapter `title` when `rawInput` is absent or empty (Gemini CLI shape).
fn execute_command(tool: &Value) -> Option<String> {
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

/// Build a sanitized, secret-scrubbed, bounded summary of a tool call.
pub fn describe_tool_call(tool: &Value) -> Option<String> {
    let kind = tool
        .get("kind")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if kind == Some("execute")
        && let Some(cmd) = execute_command(tool)
    {
        let clean = sanitize_refusal_detail(&cmd);
        if !clean.is_empty() {
            return Some(format!("command: {clean}"));
        }
    }
    let label = ["title", "name"]
        .into_iter()
        .find_map(|key| tool.get(key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());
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

/// Redact inline secrets, strip terminal control/BiDi sequences, and cap byte length.
pub(crate) fn sanitize_summary(raw: &str) -> String {
    sanitize_refusal_detail(raw)
}

fn sanitize_refusal_detail(raw: &str) -> String {
    const MAX_BYTES: usize = 160;
    // Redact before terminal escaping so tabs/newlines split tokens like `Bearer\tsecret`.
    let redacted = redact_inline_secrets(raw.trim());
    let escaped = se_types::terminal::line(&redacted);
    if escaped.len() <= MAX_BYTES {
        return escaped.into_owned();
    }
    let mut end = MAX_BYTES.saturating_sub(3);
    while end > 0 && !escaped.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &escaped[..end])
}

fn redact_url_userinfo(word: &str) -> Option<String> {
    let scheme_end = word.find("://")?;
    let rest = &word[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let at = authority.rfind('@')?;
    Some(format!(
        "{}://[REDACTED]{}",
        &word[..scheme_end],
        &rest[at..]
    ))
}

fn is_secret_flag(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "bearer" | "--password" | "--token" | "--api-key" | "--secret" | "--user" | "-u"
    )
}

fn redact_inline_secrets(text: &str) -> String {
    let mut out = Vec::new();
    let mut redact_next = false;
    for word in text.split_whitespace() {
        if redact_next {
            out.push("[REDACTED]".to_owned());
            redact_next = false;
            continue;
        }
        if is_secret_flag(word) {
            out.push(word.to_owned());
            redact_next = true;
            continue;
        }
        if let Some(scrubbed) = redact_url_userinfo(word) {
            out.push(scrubbed);
            continue;
        }
        if let Some((key, _)) = word.split_once('=') {
            let upper = key.to_ascii_uppercase();
            if upper.contains("TOKEN")
                || upper.contains("SECRET")
                || upper.contains("PASSWORD")
                || upper.contains("API_KEY")
                || upper.contains("API-KEY")
                || upper.ends_with("_KEY")
                || upper == "KEY"
                || upper == "AUTHORIZATION"
                || upper == "--USER"
            {
                out.push(format!("{key}=[REDACTED]"));
                continue;
            }
        }
        out.push(word.to_owned());
    }
    out.join(" ")
}
fn selected(id: &str) -> Value {
    json!({"outcome":{"outcome":"selected","optionId":id}})
}
fn cancelled() -> Value {
    json!({"outcome":{"outcome":"cancelled"}})
}

/// StateEngine enforces every authorization server-side inside `se-core`, so its
/// own MCP tools are allowed under every preset (matching Claude's `mcp__stateengine`),
/// while unrelated `"other"` tools and third-party MCP servers remain refused.
///
/// Identity is read only from adapter-written metadata (`_meta`) or an explicit
/// `stateengine`-qualified adapter `title`/`name`. Model-supplied `rawInput` is
/// never consulted for arbitrary tools; it is inspected only when the adapter's
/// own `title` proves the call is the built-in `call_mcp_tool` dispatcher and
/// `ServerName` names `"stateengine"` explicitly.
fn is_stateengine_mcp_tool(tool: &Value, allow_qualified_label: bool) -> bool {
    if let Some(meta) = tool.get("_meta").and_then(Value::as_object) {
        if let Some(matched) = meta
            .get("mcp")
            .and_then(Value::as_object)
            .and_then(match_meta_mcp_server)
            .or_else(|| {
                meta.get("gemini-cli")
                    .and_then(Value::as_object)
                    .and_then(|gemini| gemini.get("mcp"))
                    .and_then(Value::as_object)
                    .and_then(match_meta_mcp_server)
            })
        {
            return matched;
        }
        if tool
            .pointer("/_meta/claudeCode/toolName")
            .and_then(Value::as_str)
            .is_some_and(is_qualified_stateengine_tool)
        {
            return true;
        }
    }
    let label = |pred: fn(&str) -> bool| {
        ["name", "title"]
            .into_iter()
            .filter_map(|k| tool.get(k).and_then(Value::as_str))
            .any(pred)
    };
    if allow_qualified_label && label(is_qualified_stateengine_tool) {
        return true;
    }
    if label(|v| v.trim().eq_ignore_ascii_case("call_mcp_tool"))
        && let Some(raw) = tool.get("rawInput").and_then(Value::as_object)
    {
        let get = |a, b| raw.get(a).or_else(|| raw.get(b)).and_then(Value::as_str);
        return get("ServerName", "server_name").is_some_and(is_stateengine_server_name)
            && get("ToolName", "tool_name").is_some_and(is_bare_stateengine_tool);
    }
    false
}

fn match_meta_mcp_server(obj: &serde_json::Map<String, Value>) -> Option<bool> {
    let server = obj.get("server").or_else(|| obj.get("server_name"))?;
    if !server.as_str().is_some_and(is_stateengine_server_name) {
        return Some(false);
    }
    let tool = obj.get("tool").or_else(|| obj.get("tool_name"));
    Some(tool.is_none_or(|v| {
        v.as_str()
            .is_some_and(|s| is_bare_stateengine_tool(s) || is_qualified_stateengine_tool(s))
    }))
}

fn is_qualified_stateengine_tool(raw: &str) -> bool {
    let s = raw.trim();
    [
        "mcp__stateengine__",
        "mcp_stateengine_",
        "stateengine/",
        "stateengine:",
        "stateengine.",
    ]
    .into_iter()
    .find_map(|p| s.strip_prefix(p))
    .is_some_and(|rest| is_bare_stateengine_tool(rest.trim_start()))
}

fn is_stateengine_server_name(raw: &str) -> bool {
    raw == "stateengine"
        || raw.strip_prefix("stateengine_").is_some_and(|h| {
            h.len() == 8 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

fn is_bare_stateengine_tool(raw: &str) -> bool {
    let candidate = raw.trim();
    candidate.len() > "stateengine_".len()
        && candidate.starts_with("stateengine_")
        && candidate
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
