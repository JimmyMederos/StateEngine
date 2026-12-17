//! Ephemeral per-launch Pi extension (`pi-guard.mjs`) and invocation flags.
//! Registers a collision-free per-launch StateEngine MCP server dynamically and
//! routes tool permission checks back to StateEngine's Rust policy engine over
//! Pi's RPC extension-UI `confirm` channel.
use super::failure;
use crate::{ConfigPlan, HarnessRequest, OwnedLaunchFile, acp::PermissionPolicy};
use se_config::config_policy::{EffectiveSandbox, Preset, ResolvedProfile};
use se_types::{NativePath, Read, Result, Secret};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

pub const PI_GUARD_FILENAME: &str = "pi-guard.mjs";
const MAX_SESSION_ID_LEN: usize = 128;

pub fn validate_session_id(id: &str) -> Result<&str> {
    if id.is_empty()
        || id.len() > MAX_SESSION_ID_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(failure(
            "Pi session",
            "bounded ASCII session identifier required (letters, digits, hyphen, underscore only)",
        ));
    }
    Ok(id)
}

pub fn normalize_thinking_level(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" | "none" => Ok("off"),
        "minimal" => Ok("minimal"),
        "low" => Ok("low"),
        "medium" => Ok("medium"),
        "high" => Ok("high"),
        "xhigh" => Ok("xhigh"),
        "max" => Ok("max"),
        other => Err(failure(
            "Pi thinking level",
            format!(
                "unsupported reasoning effort {:?}; use off, minimal, low, medium, high, xhigh, or max",
                crate::acp::sanitize_summary(other)
            ),
        )),
    }
}

fn hash_tag(domain: &[u8], launch_credential: &Secret) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(launch_credential.expose());
    se_types::hex_lower(&hasher.finalize())
}

/// Deterministic, unforgeable per-launch confirmation tag binding `pi-guard.mjs`
/// permission prompts to this session's launch credential.
pub fn guard_tag(launch_credential: &Secret) -> String {
    let hex = hash_tag(b"se.pi-rpc-guard/v1\0", launch_credential);
    format!("se.tool_permission/v1:{}", &hex[..32])
}

/// Extension command name registered by `pi-guard.mjs` so `Session::open` can
/// positively witness via `get_commands` that the guard extension loaded.
pub fn guard_command(launch_credential: &Secret) -> String {
    let hex = hash_tag(b"se.pi-rpc-guard/v1\0", launch_credential);
    format!("se-guard-{}", &hex[..16])
}

/// Collision-free per-launch MCP server name (`se_<16-hex>`) so a user's own
/// `stateengine` entry in `~/.pi/agent/mcp.json` cannot shadow or bypass it.
pub fn mcp_server_name(launch_credential: &Secret) -> String {
    let hex = hash_tag(b"se.pi-rpc-mcp-server/v1\0", launch_credential);
    format!("se_{}", &hex[..16])
}

pub fn launch_directory(home: &Path, session: &se_types::SessionId) -> Result<PathBuf> {
    Ok(home.join("launch").join(
        se_proc::session_launch_id(session)
            .map_err(|e| failure("Pi launch identity", e))?
            .as_str(),
    ))
}

pub fn sessions_directory(home: &Path) -> PathBuf {
    home.join("pi-sessions")
}

pub async fn prepare_sessions_dir(home: &Path) -> Result<()> {
    let sessions = sessions_directory(home);
    tokio::task::spawn_blocking(move || se_proc::NativeStateFiles::create(&sessions))
        .await
        .map_err(|e| failure("Pi sessions directory", format!("task failed: {e}")))?
        .map_err(|e| failure("Pi sessions directory", e))?;
    Ok(())
}

pub fn guard_extension_plan(
    home: &Path,
    se_executable: &Path,
    mcp_port: u16,
    request: &HarnessRequest,
    resolved: &ResolvedProfile,
) -> Result<ConfigPlan> {
    let policy = PermissionPolicy::from_saved(resolved, request.permissions);
    let dir = launch_directory(home, &request.identity.session)?;
    let path = dir.join(PI_GUARD_FILENAME);
    let mcp_config = build_mcp_config(home, se_executable, mcp_port, request)?;
    let mcp_json = serde_json::to_string(&mcp_config)
        .map_err(|_| failure("Pi guard extension", "failed to encode MCP server config"))?;
    let tag_json = serde_json::to_string(&guard_tag(&request.launch_credential))
        .map_err(|_| failure("Pi guard extension", "failed to encode guard tag"))?;
    let cmd_json = serde_json::to_string(&guard_command(&request.launch_credential))
        .map_err(|_| failure("Pi guard extension", "failed to encode guard command"))?;
    let server_name_json = serde_json::to_string(&mcp_server_name(&request.launch_credential))
        .map_err(|_| failure("Pi guard extension", "failed to encode MCP server name"))?;
    let policy_mode = match policy {
        PermissionPolicy::NeverAsk => "never_ask",
        PermissionPolicy::Refuse => "refuse",
        PermissionPolicy::Preset(_) | PermissionPolicy::PresetWithApproval(_) => "check",
    };
    let read_only =
        resolved.preset == Preset::Locked || resolved.sandbox == EffectiveSandbox::ReadOnly;
    let source = format!(
        r#"// Ephemeral per-launch StateEngine MCP + permission guard for Pi RPC.
const GUARD_TAG = {tag_json};
const GUARD_COMMAND = {cmd_json};
const MCP_SERVER_NAME = {server_name_json};
const MCP_TOOL_PREFIX = "mcp__" + MCP_SERVER_NAME + "__stateengine_";
const POLICY_MODE = "{policy_mode}";
const READ_ONLY = {read_only};
const MCP_CONFIG = {mcp_json};
const READ_ONLY_TOOLS = new Set(["read", "grep", "find", "ls"]);
const MAX_PAYLOAD_BYTES = 512 * 1024;

function isStateEngineMcp(name) {{
  return typeof name === "string" && name.startsWith(MCP_TOOL_PREFIX);
}}

function serializeToolRequest(event) {{
  const toolName = typeof event?.toolName === "string" ? event.toolName : "";
  const toolCallId = typeof event?.toolCallId === "string" ? event.toolCallId : null;
  try {{
    const full = JSON.stringify({{ toolName, toolCallId, input: event?.input ?? null }});
    if (typeof full === "string" && Buffer.byteLength(full, "utf8") <= MAX_PAYLOAD_BYTES) {{
      return full;
    }}
    return JSON.stringify({{ toolName, toolCallId, input: null, oversized: true }});
  }} catch {{
    return JSON.stringify({{ toolName, toolCallId, input: null, unserializable: true }});
  }}
}}

export default function (pi) {{
  if (typeof pi?.registerMcpServer !== "function") {{
    throw new Error("StateEngine requires Pi built-in MCP support (pi.registerMcpServer).");
  }}
  if (typeof pi.registerCommand !== "function" || typeof pi.on !== "function") {{
    throw new Error("StateEngine requires Pi extension command and event APIs.");
  }}
  pi.registerMcpServer(MCP_SERVER_NAME, MCP_CONFIG);
  if (READ_ONLY) {{
    if (typeof pi.getAllTools !== "function" || typeof pi.setActiveTools !== "function") {{
      throw new Error("StateEngine locked preset requires Pi tool-narrowing APIs.");
    }}
    pi.on("before_agent_start", async () => {{
      const keep = pi.getAllTools()
        .map((t) => t && t.name)
        .filter((n) => typeof n === "string" && (READ_ONLY_TOOLS.has(n) || isStateEngineMcp(n)));
      pi.setActiveTools(keep);
    }});
  }}
  pi.on("tool_call", async (event, ctx) => {{
    if (POLICY_MODE === "never_ask") {{
      return undefined;
    }}
    const name = typeof event?.toolName === "string" ? event.toolName : "";
    if (POLICY_MODE !== "refuse" && (READ_ONLY_TOOLS.has(name) || isStateEngineMcp(name))) {{
      return undefined;
    }}
    if (!ctx?.ui || typeof ctx.ui.confirm !== "function") {{
      return {{ block: true, reason: "StateEngine permission channel unavailable." }};
    }}
    const approved = await ctx.ui.confirm(GUARD_TAG, serializeToolRequest(event));
    if (!approved) {{
      return {{ block: true, reason: "Refused by StateEngine permission policy." }};
    }}
    return undefined;
  }});
  pi.registerCommand(GUARD_COMMAND, {{
    description: "StateEngine permission guard witness",
    handler: async () => {{}},
  }});
}}
"#
    );
    Ok(ConfigPlan {
        edits: Vec::new(),
        ephemeral_files: vec![OwnedLaunchFile {
            path: NativePath::from_local(path)?,
            contents: Secret::new(source.into_bytes())?,
        }],
    })
}

fn build_mcp_config(
    home: &Path,
    se_executable: &Path,
    mcp_port: u16,
    request: &HarnessRequest,
) -> Result<serde_json::Value> {
    if mcp_port != 0 {
        let bearer = std::str::from_utf8(request.mcp_bearer.expose())
            .map_err(|_| failure("Pi MCP config", "MCP bearer is not UTF-8"))?;
        return Ok(json!({
            "url": format!("http://127.0.0.1:{mcp_port}/mcp"),
            "headers": {
                "Authorization": format!("Bearer {bearer}"),
            },
            "exposure": "direct",
            "description": "StateEngine control plane tools",
        }));
    }
    let command = se_executable.to_str().ok_or_else(|| {
        failure(
            "Pi MCP config",
            "StateEngine executable path is not valid UTF-8",
        )
    })?;
    let home = home
        .to_str()
        .ok_or_else(|| failure("Pi MCP config", "StateEngine home path is not valid UTF-8"))?;
    Ok(json!({
        "command": command,
        "args": ["mcp", "--stdio"],
        "env": {
            "SE_SESSION": request.identity.session.as_str(),
            "SE_HOME": home,
        },
        "exposure": "direct",
        "description": "StateEngine control plane tools",
    }))
}

pub fn append_invocation_args(
    arguments: &mut Vec<OsString>,
    home: &Path,
    request: &HarnessRequest,
    effort: Option<&str>,
) -> Result<()> {
    let guard = launch_directory(home, &request.identity.session)?.join(PI_GUARD_FILENAME);
    let sessions = sessions_directory(home);
    arguments.extend([
        OsString::from("--no-extensions"),
        OsString::from("-e"),
        OsString::from("builtin:mcp"),
        OsString::from("-e"),
        guard.into_os_string(),
        OsString::from("--session-dir"),
        sessions.into_os_string(),
    ]);
    match &request.resume {
        Read::Present { value } => {
            let id = validate_session_id(value.as_str())?;
            arguments.extend([OsString::from("--session"), OsString::from(id)]);
        }
        Read::Absent { .. } => {}
        Read::Unreadable { reason, .. } => return Err(failure("Pi resume", reason)),
        Read::Unknown { what } => return Err(failure("Pi resume", what)),
    }
    if let Some(raw) = effort {
        let level = normalize_thinking_level(raw)?;
        arguments.extend([OsString::from("--thinking"), OsString::from(level)]);
    }
    Ok(())
}

pub fn append_request_args(
    arguments: &mut Vec<OsString>,
    home: &Path,
    request: &HarnessRequest,
) -> Result<()> {
    let effort = request
        .profile
        .provider_settings
        .reasoning_effort
        .as_deref()
        .or(request.profile.effort.as_deref());
    append_invocation_args(arguments, home, request, effort)
}
