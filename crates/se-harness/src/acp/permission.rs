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
    /// The saved preset decides each tool call, as it does for every harness.
    Preset(se_config::config_policy::LaunchPermissions),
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
        use se_config::config_policy::{Approval, EffectiveSandbox as Sandbox};
        match (resolved.sandbox, resolved.approval) {
            (Sandbox::Bypass, Approval::Never) => Self::NeverAsk,
            (Sandbox::Bypass, Approval::OnRequest | Approval::Untrusted)
            | (
                Sandbox::ReadOnly | Sandbox::WorkspaceWrite,
                Approval::Never | Approval::OnRequest | Approval::Untrusted,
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
            Self::Preset(permissions) => permissions,
        };
        let kind = tool.get("kind").and_then(Value::as_str).unwrap_or("other");
        if matches!(kind, "other" | "execute")
            && !has_raw_command_key(tool)
            && is_stateengine_mcp_tool(tool, kind == "other")
        {
            return Ok(());
        }
        let tests = || execute_command(tool).is_some_and(|c| permissions.tests.allows(&c));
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
            (Preset::Default | Preset::Full, "fetch" | "edit" | "delete" | "move")
            | (Preset::Full, _) => Ok(()),
            (Preset::Default, "execute") if tests() => Ok(()),
            (Preset::Default, "execute") => Err(
                "The default preset runs only the project's detected test commands; this command was refused.",
            ),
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
            Self::Preset(_) => {
                "StateEngine adds no execution sandbox. Protocol permission requests are answered by the saved preset: reads always, edits unless locked, test commands under default, any command under full, web access only with network on."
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
        Ok(Self {
            id,
            view: PermissionView {
                request: number,
                tool,
                options,
                response_uncertain: false,
            },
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
    /// Combine the policy reason with a sanitized, bounded summary of the
    /// refused command or tool so operators see what was refused.
    pub fn describe_refusal(&self, reason: &'static str) -> String {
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
        Value::String(command) => Some(unwrap_shell_string(command)),
        Value::Array(words) => {
            let words: Vec<&str> = words.iter().map(Value::as_str).collect::<Option<_>>()?;
            Some(unwrap_shell_argv(&words))
        }
        _ => None,
    }
}

/// The shell command carried in `rawInput`, when an adapter populates it.
/// Refuses (`None`) if multiple command keys are present and disagree.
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

/// The shell command an `execute` call runs. Prefers `rawInput` when present;
/// falls back to adapter `title` only when `rawInput` is absent or empty
/// (as in Gemini CLI's `session/request_permission` payload).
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
    Some(unwrap_shell_string(candidate))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ShellKind {
    Posix,
    Cmd,
    PowerShell,
}

/// Only bare shell names or standard system shell paths may unwrap; relative or
/// workspace paths like `./bash` or `/work/bash` are never unwrapped.
fn allowed_shell(word: &str) -> Option<ShellKind> {
    if !word.contains(['/', '\\']) {
        let bare = word
            .strip_suffix(".exe")
            .or_else(|| word.strip_suffix(".EXE"))
            .unwrap_or(word);
        if matches!(bare, "sh" | "bash" | "zsh" | "dash") {
            return Some(ShellKind::Posix);
        }
        if bare.eq_ignore_ascii_case("cmd") {
            return Some(ShellKind::Cmd);
        }
        if bare.eq_ignore_ascii_case("powershell") || bare.eq_ignore_ascii_case("pwsh") {
            return Some(ShellKind::PowerShell);
        }
        return None;
    }
    if matches!(
        word,
        "/bin/sh"
            | "/bin/bash"
            | "/bin/zsh"
            | "/bin/dash"
            | "/usr/bin/sh"
            | "/usr/bin/bash"
            | "/usr/bin/zsh"
            | "/usr/bin/dash"
            | "/usr/local/bin/bash"
            | "/usr/local/bin/zsh"
            | "/opt/homebrew/bin/bash"
            | "/opt/homebrew/bin/zsh"
    ) {
        return Some(ShellKind::Posix);
    }
    let win = word.replace('/', "\\");
    if win.eq_ignore_ascii_case(r"C:\Windows\System32\cmd.exe") {
        return Some(ShellKind::Cmd);
    }
    if win.eq_ignore_ascii_case(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        || win.eq_ignore_ascii_case(r"C:\Program Files\PowerShell\7\pwsh.exe")
    {
        return Some(ShellKind::PowerShell);
    }
    None
}

fn is_shell_wrapper(shell: &str, flag: &str) -> bool {
    match allowed_shell(shell) {
        Some(ShellKind::Posix) => matches!(flag, "-c" | "-lc"),
        Some(ShellKind::Cmd) => flag.eq_ignore_ascii_case("/c"),
        Some(ShellKind::PowerShell) => {
            flag.eq_ignore_ascii_case("-Command") || flag.eq_ignore_ascii_case("-c")
        }
        None => false,
    }
}

fn unwrap_shell_argv(words: &[&str]) -> String {
    match words {
        [shell, flag, inner] if is_shell_wrapper(shell, flag) => (*inner).to_owned(),
        [shell, opt, flag, inner]
            if allowed_shell(shell) == Some(ShellKind::PowerShell)
                && opt.eq_ignore_ascii_case("-NoProfile")
                && is_shell_wrapper(shell, flag) =>
        {
            (*inner).to_owned()
        }
        _ => words.join(" "),
    }
}

/// Unwrap an unquoted single-command shell wrapper string (e.g. `cmd /c pytest`)
/// without stripping quotes or allowing shell metacharacters past `TestCommands::allows`.
fn unwrap_shell_string(command: &str) -> String {
    let trimmed = command.trim();
    if trimmed
        .chars()
        .any(|c| c.is_control() || "'\"`;&|$<>()".contains(c))
    {
        return trimmed.to_owned();
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if words.len() >= 3 && is_shell_wrapper(words[0], words[1]) {
        return words[2..].join(" ");
    }
    if words.len() >= 4
        && allowed_shell(words[0]) == Some(ShellKind::PowerShell)
        && words[1].eq_ignore_ascii_case("-NoProfile")
        && is_shell_wrapper(words[0], words[2])
    {
        return words[3..].join(" ");
    }
    trimmed.to_owned()
}

/// Build a sanitized, secret-scrubbed, bounded summary of a refused tool call.
pub fn describe_refused_tool(tool: &Value) -> Option<String> {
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
            return Some(format!("Refused command: {clean}"));
        }
    }
    let label = ["title", "name"]
        .into_iter()
        .find_map(|key| tool.get(key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (kind, label) {
        (Some("execute"), Some(label)) => Some(format!(
            "Refused command: {}",
            sanitize_refusal_detail(label)
        )),
        (Some(k), Some(label)) if k != "other" => Some(format!(
            "Refused {} tool: {}",
            sanitize_refusal_detail(k),
            sanitize_refusal_detail(label)
        )),
        (_, Some(label)) => Some(format!("Refused tool: {}", sanitize_refusal_detail(label))),
        (Some(k), None) => Some(format!("Refused {} tool", sanitize_refusal_detail(k))),
        (None, None) => None,
    }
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
