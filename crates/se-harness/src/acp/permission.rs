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
        if kind == "other" && is_stateengine_mcp_tool(tool) {
            return Ok(());
        }
        let tests = || command(tool).is_some_and(|c| permissions.tests.allows(&c));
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
#[derive(Clone, Serialize)]
pub struct PermissionRefusal {
    pub request: u64,
    pub reason: &'static str,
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
}
fn bounded(value: &Value, field: &str, cap: usize) -> Result<String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty() && v.len() <= cap)
        .map(str::to_owned)
        .ok_or_else(|| failure("ACP permission", "bounded option fields required"))
}
/// The shell command an execute call runs, as the harness reported it.
fn command(tool: &Value) -> Option<String> {
    match tool.pointer("/rawInput/command")? {
        Value::String(command) => Some(command.clone()),
        Value::Array(words) => words
            .iter()
            .map(|word| word.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .map(|words| words.join(" ")),
        _ => None,
    }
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
fn is_stateengine_mcp_tool(tool: &Value) -> bool {
    if let Some(meta) = tool.get("_meta").and_then(Value::as_object) {
        if let Some(mcp) = meta.get("mcp").and_then(Value::as_object)
            && let Some(matched) = match_meta_mcp_server(mcp)
        {
            return matched;
        }
        if let Some(matched) = match_meta_mcp_server(meta) {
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
    if ["name", "title"].into_iter().any(|field| {
        tool.get(field)
            .and_then(Value::as_str)
            .is_some_and(is_qualified_stateengine_tool)
    }) {
        return true;
    }
    let is_mcp_dispatcher = ["name", "title"].into_iter().any(|field| {
        tool.get(field)
            .and_then(Value::as_str)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("call_mcp_tool"))
    });
    if is_mcp_dispatcher && let Some(raw_input) = tool.get("rawInput").and_then(Value::as_object) {
        let server = raw_input
            .get("ServerName")
            .or_else(|| raw_input.get("server_name"))
            .and_then(Value::as_str);
        let tool_name = raw_input
            .get("ToolName")
            .or_else(|| raw_input.get("tool_name"))
            .and_then(Value::as_str);
        return server == Some("stateengine") && tool_name.is_some_and(is_bare_stateengine_tool);
    }
    false
}

fn match_meta_mcp_server(obj: &serde_json::Map<String, Value>) -> Option<bool> {
    let server = ["server", "serverName", "server_name", "ServerName"]
        .into_iter()
        .find_map(|key| obj.get(key))?;
    if server.as_str() != Some("stateengine") {
        return Some(false);
    }
    let tool = ["tool", "toolName", "tool_name", "ToolName", "name"]
        .into_iter()
        .find_map(|key| obj.get(key));
    Some(match tool {
        Some(value) => value
            .as_str()
            .is_some_and(|v| is_bare_stateengine_tool(v) || is_qualified_stateengine_tool(v)),
        None => true,
    })
}

fn is_qualified_stateengine_tool(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some(candidate) = trimmed
        .strip_prefix("mcp__stateengine__")
        .or_else(|| trimmed.strip_prefix("mcp_stateengine_"))
        .or_else(|| trimmed.strip_prefix("stateengine/"))
        .or_else(|| trimmed.strip_prefix("stateengine:"))
        .or_else(|| trimmed.strip_prefix("stateengine."))
        .map(str::trim_start)
    else {
        return false;
    };
    is_bare_stateengine_tool(candidate)
}

fn is_bare_stateengine_tool(raw: &str) -> bool {
    let candidate = raw.trim();
    candidate.len() > "stateengine_".len()
        && candidate.starts_with("stateengine_")
        && candidate
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
