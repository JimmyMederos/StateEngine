//! Headless Claude launch plan (section 40 §9.3, H09/H10). Pure functions: the
//! coordinator supplies trusted host facts and performs every file and process
//! effect. Nothing here mutates global Claude settings or the user's login.
//!
//! Per launch: one settings file holding only the fixed hook mappings, and one
//! MCP config naming this host's loopback /mcp with the session bearer. Both are
//! protected launch files; the bearer never enters argv or the environment,
//! which carries only the `ses_` handle hooks resolve. Claude then runs as
//! `claude -p` with stream-json input and output, so the host can write tasks
//! and mail as user messages and read readiness from the provider's own echo.
#[cfg(test)]
use crate::test_directory as cleanup_directory;
use crate::{ConfigPlan, HarnessRequest, OwnedLaunchFile, ProviderInvocation};
use se_config::config_policy::reserved_environment_name;
use se_types::{Body, NativePath, ProviderSessionId, Read, Result, SeError, Secret};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};
pub mod bell;

/// The MCP server name Claude prefixes onto tool names (mcp__stateengine__*).
pub const MCP_SERVER: &str = se_mcp::client::SERVER;
const SETTINGS_FILE: &str = "claude-settings.json";
const MCP_FILE: &str = "claude-mcp.json";

/// Trusted facts the coordinator owns; none come from provider input.
pub struct ClaudeLaunch<'a> {
    pub request: &'a HarnessRequest,
    /// The installed se executable hooks call, never resolved from PATH.
    pub se_executable: &'a Path,
    pub state_home: &'a Path,
    /// The protected per-launch directory the coordinator creates and removes.
    pub launch_directory: &'a Path,
    pub mcp_port: u16,
    pub conversation: &'a ProviderSessionId,
    /// True resumes the verified saved conversation; false starts it new.
    pub resume: bool,
}

/// The two protected launch files. The coordinator writes them owner-only
/// before exec and removes them after the process is witnessed closed.
pub fn configuration(launch: &ClaudeLaunch<'_>) -> Result<ConfigPlan> {
    configuration_with_hooks(launch, None)
}
pub fn configuration_with_hooks(
    launch: &ClaudeLaunch<'_>,
    augmentation: Option<Value>,
) -> Result<ConfigPlan> {
    let hook = |event: &str| -> Value {
        json!([{"hooks": [{"type": "command", "command": hook_command(launch, event)}]}])
    };
    let mut settings = json!({
        "hooks": {
            "SessionStart": hook("session-start"),
            "UserPromptSubmit": hook("prompt"),
            "Stop": hook("stop"),
            "SubagentStop": hook("stop"),
            "StopFailure": hook("stop-failure"),
        }
    });
    if let Some(hooks) = augmentation {
        settings["hooks"]["PreToolUse"] = hooks["PreToolUse"].clone();
    }
    let mcp = se_mcp::client::claude_config(launch.mcp_port, &launch.request.mcp_bearer)?;
    Ok(ConfigPlan {
        edits: Vec::new(),
        ephemeral_files: vec![
            file(&launch.launch_directory.join(SETTINGS_FILE), &settings)?,
            file(&launch.launch_directory.join(MCP_FILE), &mcp)?,
        ],
    })
}

/// Literal argv and environment. `environment` is the host-built base (OS
/// transport, HOME and the provider's own login); this adds only the session
/// handle the hooks present back to this host.
pub fn invocation(
    launch: &ClaudeLaunch<'_>,
    environment: Vec<(OsString, OsString)>,
) -> Result<ProviderInvocation> {
    let request = launch.request;
    request
        .profile
        .provider_settings
        .validate(se_types::Provider::Claude)?;
    let path = |name: &str| launch.launch_directory.join(name).into_os_string();
    let mut arguments: Vec<OsString> = if request.mode == se_proc::LaunchMode::Window {
        Vec::new()
    } else {
        [
            "-p",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--verbose",
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    };
    arguments.extend([
        "--settings".into(),
        path(SETTINGS_FILE),
        "--mcp-config".into(),
        path(MCP_FILE),
        "--strict-mcp-config".into(),
        if launch.resume {
            "--resume"
        } else {
            "--session-id"
        }
        .into(),
        launch.conversation.as_str().into(),
    ]);
    // Claude Code injects MCP `initialize` `instructions` directly into context,
    // so the seat operating prompt is delivered once via MCP without duplicating
    // it in `--append-system-prompt`.
    if request.mode == se_proc::LaunchMode::Window {
        // A person attends the console; only named and read-only choices are explicit.
        arguments.extend(["--allowedTools".into(), format!("mcp__{MCP_SERVER}").into()]);
        if request.profile.named_profile != "default"
            || request.profile.permission == se_store::PermissionProfile::ReadOnly
        {
            arguments.extend([
                "--permission-mode".into(),
                permission_mode(request.profile.permission).into(),
            ]);
        }
    } else {
        headless_permissions(request, &mut arguments);
    }
    if request.profile.permission == se_store::PermissionProfile::ReadOnly {
        // Keep file inspection and MCP mail available without mutating built-ins.
        arguments.extend(["--tools".into(), "Read,Glob,Grep,ToolSearch".into()]);
    }
    if let Some(model) = &request.profile.model {
        arguments.extend(["--model".into(), model.into()]);
    }
    if let Some(effort) = request
        .profile
        .provider_settings
        .reasoning_effort
        .as_ref()
        .or(request.profile.effort.as_ref())
    {
        // Keep option-like labels inside the value, even for a parser
        // that would otherwise treat the next argument as another flag.
        if effort.starts_with('-') {
            arguments.push(format!("--effort={effort}").into());
        } else {
            arguments.extend(["--effort".into(), effort.into()]);
        }
    }
    if request.mode == se_proc::LaunchMode::Window {
        // Task text is a positional prompt, even when it resembles a permission
        // flag. Keep every host-owned option before the end-of-options marker.
        arguments.extend(["--".into(), request.initial_input.as_str().into()]);
    }
    let mut entries: Vec<_> = environment
        .into_iter()
        .filter(|(name, _)| !reserved_environment_name(&name.to_string_lossy()))
        .collect();
    // Hooks present only the session handle; se resolves the secret from the
    // owner-only launch pin. The token itself never enters the environment.
    entries.push((
        "SE_SESSION".into(),
        request.identity.session.as_str().into(),
    ));
    Ok(ProviderInvocation {
        executable: request.executable.clone(),
        arguments,
        environment: se_proc::Environment { entries },
    })
}

/// Headless launches carry the saved preset as their policy: personal settings,
/// plugins and skills stay out, web tools follow network, and non-bypass
/// profiles with on-request approval bridge permission prompts over stdio to
/// the Owner queue.
fn headless_permissions(request: &crate::HarnessRequest, arguments: &mut Vec<OsString>) {
    use se_config::config_policy::{ApprovalMode, Preset};
    let permissions = &request.permissions;
    let mode = match (request.profile.permission, permissions.preset) {
        (se_store::PermissionProfile::NamedFullBypass, _) => "bypassPermissions",
        (se_store::PermissionProfile::ReadOnly, _) | (_, Preset::Locked) => "default",
        (se_store::PermissionProfile::WorkspaceWrite, Preset::Default) => "auto",
        (se_store::PermissionProfile::WorkspaceWrite, Preset::Full) => "acceptEdits",
    };
    if request.profile.permission != se_store::PermissionProfile::NamedFullBypass
        && permissions.approval == ApprovalMode::OwnerQueue
    {
        arguments.extend([
            "--permission-prompts".into(),
            "host".into(),
            "--permission-prompt-tool".into(),
            "stdio".into(),
        ]);
    }
    arguments.extend([
        "--setting-sources".into(),
        "project,local".into(),
        "--permission-mode".into(),
        mode.into(),
        "--allowedTools".into(),
        format!("mcp__{MCP_SERVER}").into(),
    ]);
    if permissions.preset == Preset::Full
        && request.profile.permission != se_store::PermissionProfile::ReadOnly
    {
        arguments.extend(["Bash".into(), "PowerShell".into()]);
        if permissions.network {
            arguments.extend(["WebFetch".into(), "WebSearch".into()]);
        }
    }
    if !permissions.network {
        arguments.extend([
            "--disallowedTools".into(),
            "WebFetch".into(),
            "WebSearch".into(),
        ]);
    }
}

/// The per-launch permission mode a saved profile selects.
fn permission_mode(profile: se_store::PermissionProfile) -> &'static str {
    match profile {
        // The built-in tool list enforces read-only; default mode permits MCP mail.
        se_store::PermissionProfile::ReadOnly => "default",
        se_store::PermissionProfile::WorkspaceWrite => "acceptEdits",
        se_store::PermissionProfile::NamedFullBypass => "bypassPermissions",
    }
}

/// One stream-json user message, newline-terminated, for stdin.
pub fn input_frame(body: &Body) -> Result<Vec<u8>> {
    let message = json!({
        "type": "user",
        "message": {"role": "user", "content": [{"type": "text", "text": body.as_str()}]},
    });
    let mut frame = serde_json::to_vec(&message)
        .map_err(|e| se_core::scope::unreadable("Claude input frame", &e.to_string()))?;
    frame.push(b'\n');
    Ok(frame)
}

#[derive(Debug, Eq, PartialEq)]
pub enum Readiness {
    /// The provider echoed the exact selected conversation.
    Ready,
    /// An ordinary stream line before the init echo.
    NotYet,
    /// The provider started a different conversation than the one selected.
    Mismatch { echoed: String },
}

/// Readiness is the provider's own `system/init` echo, never prepared argv.
pub fn readiness(line: &[u8], conversation: &ProviderSessionId) -> Readiness {
    let Ok(value) = serde_json::from_slice::<Value>(line) else {
        return Readiness::NotYet;
    };
    if value.get("type").and_then(Value::as_str) != Some("system")
        || value.get("subtype").and_then(Value::as_str) != Some("init")
    {
        return Readiness::NotYet;
    }
    match value.get("session_id").and_then(Value::as_str) {
        Some(echoed) if echoed == conversation.as_str() => Readiness::Ready,
        Some(echoed) => Readiness::Mismatch {
            echoed: echoed.to_owned(),
        },
        None => Readiness::NotYet,
    }
}

/// Where Claude writes this conversation's transcript: under its config home,
/// in a directory named by its native project-slug convention. Long slugs use
/// the first 200 UTF-16 units and a base-36 signed string hash of the full cwd.
/// The capture pin still verifies the file itself; this only names where to look.
pub fn transcript_path(
    config_home: &Path,
    cwd: &Path,
    conversation: &ProviderSessionId,
) -> Result<PathBuf> {
    se_types::validate_id_filename(conversation.as_str(), "Claude conversation ID")?;
    let cwd = cwd.to_string_lossy();
    let mut slug: String = cwd
        .encode_utf16()
        .map(|unit| match unit {
            48..=57 | 65..=90 | 97..=122 => char::from(unit as u8),
            _ => '-',
        })
        .collect();
    if slug.len() > 200 {
        let hash = cwd.encode_utf16().fold(0_i32, |hash, unit| {
            hash.wrapping_mul(31).wrapping_add(i32::from(unit))
        });
        let mut value = hash.unsigned_abs();
        let mut suffix = Vec::new();
        loop {
            suffix.push(char::from(
                b"0123456789abcdefghijklmnopqrstuvwxyz"[(value % 36) as usize],
            ));
            value /= 36;
            if value == 0 {
                break;
            }
        }
        slug.truncate(200);
        slug.push('-');
        slug.extend(suffix.into_iter().rev());
    }
    Ok(config_home
        .join("projects")
        .join(slug)
        .join(format!("{}.jsonl", conversation.as_str())))
}
/// The transcript file the launch watches. A resumed conversation keeps its
/// file under the slug of the root where it was written, so every registered
/// root the project moved away from is probed, newest move first, before the
/// current location. A brand-new conversation, or a resumed one whose file no
/// probe found, resolves to the current location and the caller waits for the
/// provider to create it, as before.
pub fn transcript_location(
    config_home: &Path,
    request: &HarnessRequest,
    conversation: &ProviderSessionId,
) -> Result<PathBuf> {
    let primary = transcript_path(
        config_home,
        &request
            .cwd
            .to_local()
            .map_err(|e| se_core::scope::unreadable("launch working directory", &e.to_string()))?,
        conversation,
    )?;
    if !matches!(&request.resume, Read::Present { .. }) {
        return Ok(primary);
    }
    for root in &request.transcript_roots {
        let path = transcript_path(
            config_home,
            &root
                .to_local()
                .map_err(|e| se_core::scope::unreadable("moved project root", &e.to_string()))?,
            conversation,
        )?;
        if std::fs::metadata(&path).is_ok() {
            return Ok(path);
        }
    }
    Ok(primary)
}

/// Claude runs hook commands through the platform shell; quote each word.
fn hook_command(launch: &ClaudeLaunch<'_>, event: &str) -> String {
    [
        launch.se_executable.to_string_lossy().as_ref(),
        "--home",
        launch.state_home.to_string_lossy().as_ref(),
        "hook",
        "claude",
        event,
    ]
    .iter()
    .map(|word| shell_word(word))
    .collect::<Vec<_>>()
    .join(" ")
}

fn shell_word(word: &str) -> String {
    if cfg!(windows) {
        format!("\"{}\"", word.replace('"', "\\\""))
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

fn file(path: &Path, value: &Value) -> Result<OwnedLaunchFile> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| se_core::scope::unreadable("Claude launch file", &e.to_string()))?;
    Ok(OwnedLaunchFile {
        path: NativePath::from_local(path.to_path_buf())?,
        contents: Secret::new(bytes)?,
    })
}

/// Shared OS, terminal, XDG, and SSH transport names without any provider
/// credentials or cloud-backend configuration.
const SHARED_ENVIRONMENT: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "TZ",
    "TMPDIR",
    "TERM",
    "SSH_AUTH_SOCK",
    "DISPLAY",
    "XAUTHORITY",
    "WAYLAND_DISPLAY",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "SystemRoot",
    "windir",
    "ComSpec",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "ProgramData",
    "ProgramFiles",
];

/// Claude-specific login and cloud-backend (Bedrock / Vertex) names.
/// Never shared with Grapt or other providers.
const CLAUDE_ENVIRONMENT: &[&str] = &[
    "CLAUDE_CONFIG_DIR",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLOUD_ML_REGION",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
];

/// A new conversation reuses the session's own UUID, so its identity is fixed
/// by the reservation before any provider runs. Resume uses the saved one.
pub fn conversation(request: &HarnessRequest) -> Result<ProviderSessionId> {
    match &request.resume {
        Read::Present { value } => {
            se_types::validate_id_filename(value.as_str(), "Claude conversation ID")?;
            Ok(value.clone())
        }
        Read::Absent { .. } => ProviderSessionId::new(session_uuid(request)?),
        Read::Unreadable { reason, .. } => Err(se_core::scope::unreadable(
            "saved Claude conversation",
            reason,
        )),
        Read::Unknown { what } => Err(se_core::scope::unreadable(
            "saved Claude conversation",
            what,
        )),
    }
}

pub fn session_uuid(request: &HarnessRequest) -> Result<&str> {
    request
        .identity
        .session
        .as_str()
        .strip_prefix("ses_")
        .ok_or_else(|| SeError::invalid("session id", "a canonical ses_<UUID> session"))
}

/// The host's provider environment with a launching terminal's sign-in laid over
/// it for one launch; the host's own process environment is never changed.
pub fn launch_environment(sign_in: Option<&crate::sign_in::SignIn>) -> Vec<(OsString, OsString)> {
    let mut environment = provider_environment();
    for name in crate::sign_in::CLAUDE {
        if let Some(value) = sign_in.and_then(|sign_in| sign_in.get(name)) {
            environment.retain(|(key, _)| !key.to_string_lossy().eq_ignore_ascii_case(name));
            environment.push((name.into(), value.into()));
        }
    }
    environment
}
const CLAUDE_PREFIXES: &[&str] = &[
    "AWS_",
    "ANTHROPIC_BEDROCK_",
    "ANTHROPIC_VERTEX_",
    "GOOGLE_CLOUD_",
    "VERTEX_REGION_",
];

fn matches_prefix(name: &str, prefix: &str) -> bool {
    if cfg!(windows) {
        name.len() >= prefix.len()
            && name.is_char_boundary(prefix.len())
            && name[..prefix.len()].eq_ignore_ascii_case(prefix)
    } else {
        name.starts_with(prefix)
    }
}

/// Shared OS/transport/locale/proxy base environment without Claude-specific
/// credentials or Bedrock/Vertex cloud configuration.
pub fn shared_base_environment() -> Vec<(OsString, OsString)> {
    std::env::vars_os()
        .filter(|(name, _)| {
            let name = name.to_string_lossy();
            SHARED_ENVIRONMENT
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&name))
                || crate::network_env::is_network_environment(&name)
                || matches_prefix(&name, "LC_")
        })
        .collect()
}

/// The base environment handed to Claude, built from an allowlist.
pub fn provider_environment() -> Vec<(OsString, OsString)> {
    std::env::vars_os()
        .filter(|(name, _)| {
            let name = name.to_string_lossy();
            SHARED_ENVIRONMENT
                .iter()
                .chain(CLAUDE_ENVIRONMENT.iter())
                .any(|allowed| allowed.eq_ignore_ascii_case(&name))
                || crate::network_env::is_network_environment(&name)
                || matches_prefix(&name, "LC_")
                || CLAUDE_PREFIXES
                    .iter()
                    .any(|prefix| matches_prefix(&name, prefix))
        })
        .collect()
}

/// Where this provider's Claude config lives, as the child will see it.
pub fn config_home(environment: &[(OsString, OsString)]) -> Result<PathBuf> {
    let value = |wanted: &str| {
        environment
            .iter()
            .find(|(name, _)| name.to_string_lossy().eq_ignore_ascii_case(wanted))
            .map(|(_, value)| PathBuf::from(value))
    };
    value("CLAUDE_CONFIG_DIR")
        .or_else(|| value("HOME").map(|home| home.join(".claude")))
        .or_else(|| value("USERPROFILE").map(|home| home.join(".claude")))
        .ok_or_else(|| SeError::invalid("Claude config home", "HOME or CLAUDE_CONFIG_DIR"))
}

#[cfg(test)]
mod transcript_location_tests {
    use super::*;
    use se_proc::{
        ContainmentRequirement, LaunchMode, LaunchPolicy, NetworkPolicy, OptionalHardening,
        WritePolicy,
    };

    fn request(
        cwd: &std::path::Path,
        resume: bool,
        roots: Vec<NativePath>,
    ) -> std::result::Result<HarnessRequest, Box<dyn std::error::Error>> {
        Ok(HarnessRequest {
            permissions: Default::default(),
            resolved: se_config::config_policy::ResolvedProfile {
                name: "default".into(),
                sandbox: se_config::config_policy::EffectiveSandbox::WorkspaceWrite,
                approval: se_config::config_policy::Approval::OnRequest,
                network: false,
                bypass: false,
                preset: se_config::config_policy::Preset::Default,
            },
            identity: crate::SessionIdentity {
                project: se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
                agent: se_types::AgentId::from_parts(1_700_000_000_000, [2; 10])?,
                session: se_types::SessionId::from_parts(1_700_000_000_000, [3; 10])?,
            },
            executable: NativePath::from_local(cwd.join("claude"))?,
            cwd: NativePath::from_local(cwd.to_path_buf())?,
            profile: se_store::Profile {
                provider_settings: Default::default(),
                provider: se_store::Provider::Claude,
                model: None,
                permission: se_store::PermissionProfile::WorkspaceWrite,
                harness: None,
                named_profile: "default".into(),
                effort: None,
                external: false,
            },
            policy: LaunchPolicy {
                containment: ContainmentRequirement::BestAvailable,
                writes: WritePolicy::ReadOnly {
                    scratch: cwd.to_path_buf(),
                },
                network: NetworkPolicy::Allow,
                hardening: OptionalHardening::Off,
            },
            mode: LaunchMode::Headless,
            resume: if resume {
                Read::Present {
                    value: ProviderSessionId::new("01234567-89ab-4cde-8f01-23456789abcd")?,
                }
            } else {
                Read::Absent {
                    checked: "new conversation".into(),
                }
            },
            transcript_roots: roots,
            #[cfg(feature = "listener")]
            replay: None,
            initial_input: Body::new("transcript location unit")?,
            launch_credential: Secret::new(vec![1; 32])?,
            mcp_bearer: Secret::new(vec![2; 32])?,
            key: se_types::IdempotencyKey::new("transcript-location-unit")?,
            sign_in: None,
            agent_role: None,
            project_instructions: None,
        })
    }

    #[test]
    fn claude_forwards_provider_defined_effort_as_one_value()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let cwd = std::env::temp_dir();
        let mut request = request(&cwd, false, vec![])?;
        let conversation = ProviderSessionId::new("01234567-89ab-4cde-8f01-23456789abcd")?;
        let invoke = |request: &HarnessRequest| {
            invocation(
                &ClaudeLaunch {
                    request,
                    se_executable: &cwd,
                    state_home: &cwd,
                    launch_directory: &cwd,
                    mcp_port: 1,
                    conversation: &conversation,
                    resume: false,
                },
                vec![],
            )
        };
        for label in ["xhigh", "future level"] {
            request.profile.provider_settings.reasoning_effort = Some(label.into());
            assert!(
                invoke(&request)?
                    .arguments
                    .windows(2)
                    .any(|pair| pair == ["--effort", label])
            );
        }
        request.profile.provider_settings.reasoning_effort = Some("--debug".into());
        let args = invoke(&request)?.arguments;
        assert!(args.iter().any(|arg| arg == "--effort=--debug"));
        assert!(!args.iter().any(|arg| arg == "--debug"));
        Ok(())
    }

    #[test]
    fn transcript_location_follows_the_resumed_conversation_to_its_original_root()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "se-transcript-location-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&base)?;
        let _root_owner = cleanup_directory::PrivateDirectory::for_case(base.clone());
        let config_home = base.join("config");
        let cwd = base.join("cwd");
        let newer_root = base.join("newer-root");
        let oldest_root = base.join("oldest-root");
        for path in [&config_home, &cwd, &newer_root, &oldest_root] {
            std::fs::create_dir_all(path)?;
        }
        let conversation = ProviderSessionId::new("01234567-89ab-4cde-8f01-23456789abcd")?;
        // The provider wrote the conversation while the project lived at the
        // oldest root; the newer root holds nothing for it.
        let held = transcript_path(&config_home, &oldest_root, &conversation)?;
        std::fs::create_dir_all(held.parent().ok_or("held transcript has no parent")?)?;
        std::fs::write(&held, "{}\n")?;
        let newer = NativePath::from_local(newer_root.clone())?;
        let oldest = NativePath::from_local(oldest_root.clone())?;
        // A resumed conversation resolves to the root that holds its file,
        // newest move first, skipping roots that do not hold it.
        let chosen = transcript_location(
            &config_home,
            &request(&cwd, true, vec![newer.clone(), oldest.clone()])?,
            &conversation,
        )?;
        assert_eq!(chosen, held);
        // With no probe hit the watch falls back to the current location and
        // waits for the provider to create the file, as before.
        let fallback = transcript_location(
            &config_home,
            &request(&cwd, true, vec![newer])?,
            &conversation,
        )?;
        assert_eq!(
            fallback,
            transcript_path(&config_home, &cwd, &conversation)?
        );
        // A brand-new conversation never probes moved roots.
        let fresh = transcript_location(
            &config_home,
            &request(&cwd, false, vec![oldest])?,
            &conversation,
        )?;
        assert_eq!(fresh, transcript_path(&config_home, &cwd, &conversation)?);
        let _ = std::fs::remove_dir_all(&base);
        _root_owner.finish(Ok(()))
    }
}

#[cfg(test)]
#[test]
fn transcript_path_refuses_a_nonportable_conversation_leaf() -> Result<()> {
    let session = ProviderSessionId::new("archive:conversation")?;
    assert!(transcript_path(Path::new("unused-home"), Path::new("unused-root"), &session).is_err());
    Ok(())
}
