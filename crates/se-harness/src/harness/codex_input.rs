//! Literal app-server requests and per-launch overrides. Never replace the
//! user's CODEX_HOME, login, global settings, or selected sandbox implementation.
use super::codex_rpc::incompatible;
use crate::{HarnessRequest, ProviderInvocation};
use se_config::config_policy::{
    Approval, EffectiveSandbox, ResolvedProfile, reserved_environment_name,
};
use se_proc::{NetworkPolicy, WritePolicy};
use se_types::{Body, NativePath, ProviderSessionId, Read, Result, SeError};
use serde_json::{Value, json};
use std::{ffi::OsString, path::Path};

pub struct CodexLaunch<'a> {
    pub request: &'a HarnessRequest,
    pub resolved: &'a ResolvedProfile,
    pub mcp_port: u16,
    pub socket: Option<&'a Path>,
}

pub fn initialize() -> Value {
    json!({"clientInfo": {
        "name": "stateengine", "title": "StateEngine", "version": env!("CARGO_PKG_VERSION")
    }, "capabilities": {"experimentalApi":true}})
}

pub(crate) const USER_APPROVALS_REVIEWER: &str = "user";

fn policy_mismatch(detail: &str) -> SeError {
    incompatible(
        &format!("the provider did not echo the selected policy — {detail}"),
        "Correct the provider/profile configuration, or close any other client holding this thread and start a fresh or forked thread; the host will not widen policy to continue.",
    )
}

fn approval(policy: &ResolvedProfile) -> &'static str {
    match policy.approval {
        Approval::Never => "never",
        Approval::OnRequest => "on-request",
        Approval::Untrusted => "untrusted",
    }
}

fn mode(policy: &ResolvedProfile) -> &'static str {
    match policy.sandbox {
        EffectiveSandbox::ReadOnly => "read-only",
        EffectiveSandbox::WorkspaceWrite => "workspace-write",
        EffectiveSandbox::Bypass => "danger-full-access",
    }
}

pub fn path(path: &Path) -> Result<&str> {
    if !path.is_absolute() {
        return Err(SeError::invalid("Codex path", "an absolute native path"));
    }
    path.to_str().ok_or_else(|| {
        incompatible(
            "the selected path is not UTF-8",
            "Select a UTF-8 project and data path.",
        )
    })
}

fn validate(launch: &CodexLaunch<'_>) -> Result<()> {
    let request = launch.request;
    let resolved = launch.resolved;
    if request.profile.provider != se_store::Provider::Codex
        || resolved.name != request.profile.named_profile
        || resolved.network != matches!(request.policy.network, NetworkPolicy::Allow)
    {
        return Err(SeError::invalid(
            "Codex profile",
            "the exact resolved saved Codex profile",
        ));
    }
    // Headless Codex routes Approval::OnRequest and Approval::Untrusted prompts
    // through StateEngine's Owner approval queue.
    let matches = match (&resolved.sandbox, &request.policy.writes) {
        (EffectiveSandbox::ReadOnly, WritePolicy::ReadOnly { .. }) => {
            request.profile.permission == se_store::PermissionProfile::ReadOnly && !resolved.bypass
        }
        (EffectiveSandbox::WorkspaceWrite, WritePolicy::Workspace { .. }) => {
            request.profile.permission == se_store::PermissionProfile::WorkspaceWrite
                && !resolved.bypass
        }
        (EffectiveSandbox::Bypass, WritePolicy::NamedUnrestricted { profile }) => {
            request.profile.permission == se_store::PermissionProfile::NamedFullBypass
                && resolved.bypass
                && profile == &resolved.name
        }
        _ => false,
    };
    if !matches {
        return Err(SeError::invalid(
            "Codex policy",
            "matching provider and native write policies",
        ));
    }
    if resolved.sandbox == EffectiveSandbox::Bypass && !resolved.network {
        return Err(incompatible(
            "danger-full-access cannot enforce the selected offline network policy",
            "Select a sandboxed profile or explicitly save a named bypass profile with network enabled.",
        ));
    }
    Ok(())
}

fn sandbox(launch: &CodexLaunch<'_>) -> Result<Value> {
    validate(launch)?;
    Ok(match &launch.request.policy.writes {
        WritePolicy::ReadOnly { .. } => {
            json!({"type":"readOnly", "networkAccess":launch.resolved.network})
        }
        WritePolicy::Workspace { roots, scratch } => {
            let mut writable = roots
                .iter()
                .map(|root| path(root))
                .collect::<Result<Vec<_>>>()?;
            let scratch = path(scratch)?;
            if !writable.contains(&scratch) {
                writable.push(scratch);
            }
            json!({"type":"workspaceWrite", "writableRoots":writable,
                "networkAccess":launch.resolved.network,
                "excludeTmpdirEnvVar":true, "excludeSlashTmp":true})
        }
        WritePolicy::NamedUnrestricted { .. } => json!({"type":"dangerFullAccess"}),
    })
}

/// Initialization/resumption carries the same policy as every new turn.
/// An unreadable saved thread never silently starts a new conversation.
pub fn thread(launch: &CodexLaunch<'_>) -> Result<(&'static str, Value)> {
    let policy = sandbox(launch)?;
    let settings = &launch.request.profile.provider_settings;
    settings.validate(se_types::Provider::Codex)?;
    let mut config = json!({
        "sandbox_workspace_write": {
            "network_access":launch.resolved.network,
            "exclude_tmpdir_env_var":true,
            "exclude_slash_tmp":true,
        },
        "sandbox_read_only": {"network_access":launch.resolved.network},
    });
    if let Some(name) = &settings.model_provider {
        config["model_provider"] = json!(name);
        if settings.base_url.is_some() || settings.wire_api.is_some() {
            let mut route = json!({"name":name});
            if let Some(url) = &settings.base_url {
                route["base_url"] = json!(url);
            }
            if let Some(api) = &settings.wire_api {
                route["wire_api"] = json!(api);
            }
            config["model_providers"] = json!({name: route});
        }
    }
    if let Some(effort) = &settings.reasoning_effort {
        config["model_reasoning_effort"] = json!(effort);
    }
    // Agents share their login's app-server, so the session a tool shell
    // reports belongs to the thread, never to the server's own environment.
    config["shell_environment_policy.set.SE_SESSION"] =
        json!(launch.request.identity.session.as_str());
    // The login's shared server keeps the owner's SSH agent for its other
    // threads, so a locked thread blanks it, which SSH clients read as absent.
    if launch.request.withholds_ssh_agent() {
        config[format!("shell_environment_policy.set.{}", crate::SSH_AGENT_SOCKET)] = json!("");
    }
    // Each agent keeps its own private temporary directory for its tools; a
    // named profile that bypasses the sandbox keeps the owner's own.
    if let WritePolicy::ReadOnly { scratch } | WritePolicy::Workspace { scratch, .. } =
        &launch.request.policy.writes
    {
        let scratch = path(scratch)?;
        for name in ["TMPDIR", "TMP", "TEMP"] {
            config[format!("shell_environment_policy.set.{name}")] = json!(scratch);
        }
    }
    if let Some(window) = settings.context_window {
        config["model_context_window"] = json!(window);
    }
    if let Some(roots) = policy.get("writableRoots") {
        config["sandbox_workspace_write"]["writable_roots"] = roots.clone();
    }
    if launch.mcp_port == 0 {
        return Err(SeError::invalid(
            "Codex MCP",
            "this host's bound loopback port",
        ));
    }
    let (server, entry) = se_mcp::client::codex_agent_server(
        launch.mcp_port,
        &launch.request.mcp_bearer,
        &launch.request.launch_credential,
    )?;
    config[server] = entry;
    let local_cwd = launch.request.cwd.to_local()?;
    let cwd = path(&local_cwd)?;
    let mut params = json!({
        "cwd": cwd,
        "approvalPolicy":approval(launch.resolved),
        "approvalsReviewer": USER_APPROVALS_REVIEWER,
        "sandbox":mode(launch.resolved), "config":config,
        // Resumption otherwise restores the prior launch's scratch directory
        // as an implicit writable root, even when config overrides are supplied.
        "runtimeWorkspaceRoots":policy.get("writableRoots").cloned()
            .unwrap_or_else(|| json!([cwd])),
    });
    if let Some(model) = &launch.request.profile.model {
        params["model"] = json!(model);
    }
    if let Some(provider) = &settings.model_provider {
        params["modelProvider"] = json!(provider);
    }
    // Developer instructions persist across the thread's turns and are
    // restated on every start, resume and fork, so they never duplicate.
    if let Some(instructions) = thread_developer_instructions(launch) {
        params["developerInstructions"] = json!(instructions);
    }
    match &launch.request.resume {
        Read::Absent { .. } => Ok(("thread/start", params)),
        Read::Present { value } => {
            params["threadId"] = json!(value.as_str());
            // Bound the resume response; history is retrieved through its own
            // paginated consumer, never retained as an unbounded RPC reply.
            params["excludeTurns"] = json!(true);
            Ok(("thread/resume", params))
        }
        Read::Unreadable { reason, .. } => {
            Err(se_core::scope::unreadable("saved Codex thread", reason))
        }
        Read::Unknown { what } => Err(se_core::scope::unreadable("saved Codex thread", what)),
    }
}
/// Keep the user's own Codex `developer_instructions` ahead of the project
/// section a thread request carries, since the request's
/// `developerInstructions` replaces the configured value. `effective` is
/// `None` when this Codex cannot report its configuration; a request without
/// a project section is never touched.
fn thread_developer_instructions(launch: &CodexLaunch<'_>) -> Option<String> {
    let role = launch.request.agent_role.as_deref();
    let project = launch.request.project_instructions.as_deref();
    let git_writable = matches!(
        &launch.request.policy.writes,
        WritePolicy::Workspace { roots, .. }
            if roots.iter().any(|r| r.file_name().is_some_and(|n| n == ".git"))
    );
    let git_readonly = (launch.resolved.sandbox != EffectiveSandbox::Bypass && !git_writable)
        .then_some(
            "Sandbox note: Codex keeps .git read-only in this mode, so git add and git commit will fail with permission denied. Leave your edits in the workspace for the owner to commit, and never clone the repo elsewhere or report a commit SHA you did not create.",
        );
    let sections: Vec<_> = [
        se_mcp::prompt::agent_role_section(role),
        se_mcp::prompt::project_instructions_section(project),
        git_readonly.map(str::to_owned),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!sections.is_empty()).then(|| sections.join("\n\n"))
}
pub fn developer_instructions(effective: Option<&Value>, params: &mut Value) -> Result<()> {
    let Some(section) = params.get("developerInstructions").and_then(Value::as_str) else {
        return Ok(());
    };
    let user = match effective.and_then(|value| value.pointer("/config/developer_instructions")) {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::String(user)) => user.trim_end(),
        Some(_) => {
            return Err(SeError::invalid(
                "Codex effective configuration",
                "developer_instructions as a string",
            ));
        }
    };
    if !user.trim_start().is_empty() {
        params["developerInstructions"] = Value::String(format!("{user}\n\n{section}"));
    }
    Ok(())
}

/// Provider readiness includes the actual thread a start, resume or fork
/// returned and its effective policy, not merely successful delivery of our
/// requested configuration. A resume returns the saved ID itself; a fork is a
/// new ID that Codex reports as forked from exactly the saved `forked_from`.
pub fn verify_thread(
    launch: &CodexLaunch<'_>,
    result: &Value,
    forked_from: Option<&ProviderSessionId>,
) -> Result<ProviderSessionId> {
    let mut expected = sandbox(launch)?;
    // Stock app-server makes cwd an implicit writable root and omits it from
    // the policy echo. Keep additional roots exact rather than widening them.
    let cwd = launch.request.cwd.to_local()?;
    if let Some(roots) = expected
        .get_mut("writableRoots")
        .and_then(Value::as_array_mut)
    {
        roots.retain(|root| root.as_str() != cwd.to_str());
    }
    // Name the exact field that differs, with both sides, so a refusal tells the
    // reader what the provider actually accepted instead of only that it differs.
    let mut wanted = vec![
        ("approvalPolicy", json!(approval(launch.resolved))),
        ("sandbox", expected),
        ("cwd", json!(path(&cwd)?)),
    ];
    if launch.resolved.approval != Approval::Never {
        wanted.push(("approvalsReviewer", json!(USER_APPROVALS_REVIEWER)));
    }
    let settings = &launch.request.profile.provider_settings;
    if let Some(provider) = &settings.model_provider {
        wanted.push(("modelProvider", json!(provider)));
    }
    if let Some(effort) = &settings.reasoning_effort {
        wanted.push(("reasoningEffort", json!(effort)));
    }
    let mismatches = wanted
        .into_iter()
        .filter_map(|(field, wanted)| {
            let actual = result.get(field);
            (actual != Some(&wanted)).then(|| {
                format!(
                    "{field}: expected {wanted}, provider echoed {}",
                    actual.map_or_else(|| "nothing".to_owned(), Value::to_string)
                )
            })
        })
        .collect::<Vec<_>>();
    if !mismatches.is_empty() {
        return Err(policy_mismatch(&mismatches.join("; ")));
    }
    let id = result
        .pointer("/thread/id")
        .and_then(Value::as_str)
        .ok_or_else(|| SeError::invalid("Codex readiness", "the provider's actual thread.id"))?;
    let id = ProviderSessionId::new(id.to_owned())?;
    let saved = match &launch.request.resume {
        Read::Present { value } => Some(value),
        _ => None,
    };
    let exact = match forked_from {
        Some(source) => {
            saved == Some(source)
                && source != &id
                && result
                    .pointer("/thread/forkedFromId")
                    .and_then(Value::as_str)
                    == Some(source.as_str())
        }
        None => saved.is_none_or(|value| value == &id),
    };
    if !exact {
        return Err(SeError::invalid(
            "Codex resume",
            "the exact saved provider thread",
        ));
    }
    Ok(id)
}

/// Refuse recovered threads whose approval policy can prompt unless Codex
/// echoes `approvalsReviewer: "user"`.
pub(crate) fn verify_recovered_approvals_reviewer(result: &Value) -> Result<()> {
    if result.get("approvalPolicy").and_then(Value::as_str) == Some("never")
        || result.get("approvalsReviewer").and_then(Value::as_str) == Some(USER_APPROVALS_REVIEWER)
    {
        return Ok(());
    }
    let echoed = result
        .get("approvalsReviewer")
        .map_or_else(|| "nothing".to_owned(), Value::to_string);
    Err(policy_mismatch(&format!(
        "approvalsReviewer: expected \"{USER_APPROVALS_REVIEWER}\", provider echoed {echoed}"
    ))
    .with_recovery_reason(se_types::RecoveryPendingReason::ReviewerNotPerson))
}

pub fn turn(
    launch: &CodexLaunch<'_>,
    conversation: &ProviderSessionId,
    body: &Body,
) -> Result<Value> {
    let mut params = json!({"threadId":conversation.as_str(),
        "input":[{"type":"text", "text":body.as_str()}],
        "cwd":path(&launch.request.cwd.to_local()?)?,
        "approvalPolicy":approval(launch.resolved), "sandboxPolicy":sandbox(launch)?});
    if let Some(model) = &launch.request.profile.model {
        params["model"] = json!(model);
    }
    if let Some(effort) = launch
        .request
        .profile
        .provider_settings
        .reasoning_effort
        .as_ref()
        .or(launch.request.profile.effort.as_ref())
    {
        params["effort"] = json!(effort);
    }
    Ok(params)
}

fn checked_turn(id: &str) -> Result<&str> {
    if id.is_empty() || id.len() > 1024 || id.chars().any(char::is_control) {
        return Err(SeError::invalid(
            "Codex turn",
            "the bounded actual provider turn ID",
        ));
    }
    Ok(id)
}

/// The caller supplies the actual current turn, never a guessed latest turn.
/// A raced completion remains the provider's precondition refusal.
pub fn steer(conversation: &ProviderSessionId, expected_turn: &str, body: &Body) -> Result<Value> {
    Ok(
        json!({"threadId":conversation.as_str(), "expectedTurnId":checked_turn(expected_turn)?,
        "input":[{"type":"text", "text":body.as_str()}]}),
    )
}

/// This request's RPC acknowledgment does not prove turn or process closure.
pub fn interrupt(conversation: &ProviderSessionId, active_turn: &str) -> Result<Value> {
    Ok(json!({"threadId":conversation.as_str(), "turnId":checked_turn(active_turn)?}))
}

/// Only non-secret provider policy enters argv. MCP configuration and both
/// first-use credentials are supplied later through the private thread RPC.
pub fn invocation(
    launch: &CodexLaunch<'_>,
    environment: Vec<(OsString, OsString)>,
) -> Result<ProviderInvocation> {
    invocation_naming(launch, environment, None)
}

/// The same invocation, naming a Windows sandbox implementation in the
/// provider's own launch settings. The provider reports its readiness for the
/// value it starts with, so the choice must reach it here, before it starts.
pub fn invocation_naming(
    launch: &CodexLaunch<'_>,
    mut environment: Vec<(OsString, OsString)>,
    windows_sandbox: Option<&'static str>,
) -> Result<ProviderInvocation> {
    validate(launch)?;
    let mut arguments = Vec::new();
    let mut settings = vec![
        ("approval_policy", json!(approval(launch.resolved))),
        ("sandbox_mode", json!(mode(launch.resolved))),
    ];
    if let Some(name) = windows_sandbox {
        settings.push(("windows.sandbox", json!(name)));
    }
    // Values are TOML-compatible scalar/array literals. No string interpolation
    // into shell commands and no per-launch replacement config home.
    for (key, value) in settings {
        arguments.extend(["-c".into(), format!("{key}={value}").into()]);
    }
    arguments.extend([
        "app-server".into(),
        "--listen".into(),
        match launch.socket {
            Some(socket) => format!("unix://{}", path(socket)?).into(),
            None => "stdio://".into(),
        },
    ]);
    environment.retain(|(name, _)| !reserved_environment_name(&name.to_string_lossy()));
    // Match Claude's hook/stdio route: this is the newly issued public handle,
    // never the secret pin or an inherited session's authority. External MCP
    // services resolve it through the same protected native credential store.
    environment.push((
        "SE_SESSION".into(),
        launch.request.identity.session.as_str().into(),
    ));
    Ok(ProviderInvocation {
        executable: launch.request.executable.clone(),
        arguments,
        environment: se_proc::Environment {
            entries: environment,
        },
    })
}

/// Where the stock server listens for `--listen unix://` under `codex_home`.
/// Kept for adopting pre-existing records that did not record an explicit path.
pub fn control_socket(codex_home: &std::path::Path) -> std::path::PathBuf {
    codex_home
        .join("app-server-control")
        .join("app-server-control.sock")
}

/// Where this StateEngine home's managed Codex app-server listens for `codex_home`.
///
/// Keyed by `(state_home, codex_home)` so this home's managed server never
/// collides with an external Codex desktop app or another StateEngine home
/// sharing the same login. On Unix, falls back to `socket_root` and the short
/// per-user temporary root when `state_home` is too deep for `sun_path`.
pub fn scoped_control_socket(
    state_home: &std::path::Path,
    socket_root: &std::path::Path,
    codex_home: &std::path::Path,
) -> std::path::PathBuf {
    use sha2::{Digest, Sha256};
    const LIMIT: usize = if cfg!(target_os = "macos") { 103 } else { 107 };
    let mut hasher = Sha256::new();
    for bytes in [state_home, codex_home].map(|p| p.as_os_str().as_encoded_bytes()) {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    let key = se_types::hex_lower(&hasher.finalize());
    let short = &key[..16];
    let preferred = state_home.join("cs").join(short).join("s");
    if preferred.as_os_str().as_encoded_bytes().len() <= LIMIT {
        return preferred;
    }
    #[cfg(unix)]
    {
        let dir = format!("se-cxs-{short}");
        let under_runtime = socket_root.join(&dir).join("s");
        if under_runtime.as_os_str().as_encoded_bytes().len() <= LIMIT {
            return under_runtime;
        }
        se_proc::native_ipc::UnixSocketPaths::short_provider_root()
            .join(&dir)
            .join("s")
    }
    #[cfg(not(unix))]
    {
        let _ = socket_root;
        preferred
    }
}

/// The agent's own process forwards to its login's shared app-server. The host
/// and an attended terminal reach it through the agent's private local socket.
pub fn forwarder_invocation(
    launch: &CodexLaunch<'_>,
    forwarder: &std::path::Path,
    mut environment: Vec<(OsString, OsString)>,
) -> Result<ProviderInvocation> {
    validate(launch)?;
    let downstream: OsString = launch
        .socket
        .ok_or_else(|| {
            incompatible(
                "this platform has no private local socket for the agent",
                "Run Codex agents on Linux, macOS or Windows.",
            )
        })?
        .as_os_str()
        .to_owned();
    environment.retain(|(name, _)| {
        let name = name.to_string_lossy();
        !name.eq_ignore_ascii_case("CODEX_HOME") && !reserved_environment_name(&name)
    });
    // The public session handle, as before; the agent's tool shells receive it
    // through their thread, because they run under the shared server.
    environment.push((
        "SE_SESSION".into(),
        launch.request.identity.session.as_str().into(),
    ));
    Ok(ProviderInvocation {
        executable: NativePath::from_local(forwarder.to_owned())?,
        arguments: vec![se_local_socket::forward::ENTRY.into(), downstream],
        environment: se_proc::Environment {
            entries: environment,
        },
    })
}

/// Codex receives its own login/configuration variables, never another
/// provider's API credentials or operator/fleet authority.
pub fn provider_environment() -> Vec<(OsString, OsString)> {
    const ALLOWED: &str = concat!(
        "PATH HOME USER LOGNAME SHELL LANG TZ TMPDIR TERM SSH_AUTH_SOCK ",
        "XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME XDG_RUNTIME_DIR ",
        "CODEX_HOME OPENAI_API_KEY OPENAI_BASE_URL SystemRoot windir ComSpec PATHEXT ",
        "USERPROFILE APPDATA LOCALAPPDATA TEMP TMP ProgramData ProgramFiles ProgramW6432 ",
        "DISPLAY XAUTHORITY",
    );
    std::env::vars_os()
        .filter(|(name, _)| {
            let name = name.to_string_lossy();
            ALLOWED
                .split_ascii_whitespace()
                .any(|allowed| allowed.eq_ignore_ascii_case(&name))
                || crate::network_env::is_network_environment(&name)
                || name.starts_with("LC_")
        })
        .collect()
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn reviewer_only_blocks_a_policy_that_can_ask() -> Result<()> {
        for (policy, reviewer) in [("never", "auto"), ("on-request", "user")] {
            verify_recovered_approvals_reviewer(&json!({
                "approvalPolicy": policy,
                "approvalsReviewer": reviewer,
            }))?;
        }
        let refused = verify_recovered_approvals_reviewer(&json!({
            "approvalPolicy": "on-request",
            "approvalsReviewer": "auto",
        }));
        assert_eq!(
            refused.err().and_then(|error| error.recovery_reason()),
            Some(se_types::RecoveryPendingReason::ReviewerNotPerson)
        );
        Ok(())
    }
}
