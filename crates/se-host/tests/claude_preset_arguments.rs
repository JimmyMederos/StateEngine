//! Headless Claude launches carry the saved preset as their whole policy and
//! leave the user's personal settings, plugins and skills out.
use se_config::config_policy::{ApprovalMode, LaunchPermissions, Preset};
use se_host::{HarnessRequest, SessionIdentity, claude};
use se_proc::{
    ContainmentRequirement, LaunchMode, LaunchPolicy, NetworkPolicy, OptionalHardening, WritePolicy,
};
use se_types::{Body, IdempotencyKey, NativePath, ProviderSessionId, Read, Secret};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn request(
    permission: se_store::PermissionProfile,
    permissions: LaunchPermissions,
) -> Check<HarnessRequest> {
    let directory = std::env::current_dir()?;
    Ok(HarnessRequest {
        permissions,
        resolved: se_config::config_policy::ResolvedProfile {
            name: "default".into(),
            sandbox: match permission {
                se_store::PermissionProfile::ReadOnly => {
                    se_config::config_policy::EffectiveSandbox::ReadOnly
                }
                se_store::PermissionProfile::WorkspaceWrite => {
                    se_config::config_policy::EffectiveSandbox::WorkspaceWrite
                }
                se_store::PermissionProfile::NamedFullBypass => {
                    se_config::config_policy::EffectiveSandbox::Bypass
                }
            },
            approval: se_config::config_policy::Approval::OnRequest,
            network: permissions.network,
            bypass: permission == se_store::PermissionProfile::NamedFullBypass,
            preset: permissions.preset,
        },
        identity: SessionIdentity {
            project: se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            agent: se_types::AgentId::from_parts(1_700_000_000_000, [2; 10])?,
            session: se_types::SessionId::from_parts(1_700_000_000_000, [3; 10])?,
        },
        executable: NativePath::from_local(directory.join("claude"))?,
        cwd: NativePath::from_local(directory.clone())?,
        profile: se_store::Profile {
            provider_settings: Default::default(),
            provider: se_store::Provider::Claude,
            model: None,
            permission,
            harness: None,
            named_profile: "default".into(),
            effort: None,
            external: false,
        },
        policy: LaunchPolicy {
            containment: ContainmentRequirement::BestAvailable,
            writes: WritePolicy::ReadOnly { scratch: directory },
            network: NetworkPolicy::Allow,
            hardening: OptionalHardening::Off,
        },
        mode: LaunchMode::Headless,
        resume: Read::Absent {
            checked: "new launch".into(),
        },
        transcript_roots: Vec::new(),
        #[cfg(feature = "listener")]
        replay: None,
        initial_input: Body::new("work")?,
        launch_credential: Secret::new(vec![1; 32])?,
        mcp_bearer: Secret::new(vec![2; 32])?,
        key: IdempotencyKey::new("preset-arguments")?,
        sign_in: None,
        agent_role: None,
        project_instructions: None,
    })
}

fn arguments(request: &HarnessRequest) -> Check<Vec<String>> {
    let directory = std::env::current_dir()?;
    let conversation = ProviderSessionId::new("01234567-89ab-4cde-8f01-23456789abcd")?;
    let launch = claude::ClaudeLaunch {
        request,
        se_executable: &directory.join("se"),
        state_home: &directory,
        launch_directory: &directory,
        mcp_port: 21345,
        conversation: &conversation,
        resume: false,
    };
    Ok(claude::invocation(&launch, Vec::new())?
        .arguments
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect())
}

fn has(args: &[String], pair: [&str; 2]) -> bool {
    args.windows(2).any(|window| window == pair)
}

/// Protects: every headless preset names its native permission mode and
/// isolates personal settings; default uses Claude's native auto mode without
/// an SE-invented shell allowlist; full allows any shell; locked is read-only;
/// named bypass retains bypassPermissions; web tools follow profile network.
#[test]
fn headless_claude_follows_the_saved_preset() -> Check {
    use se_store::PermissionProfile::{NamedFullBypass, ReadOnly, WorkspaceWrite};
    let permissions = |preset, network| LaunchPermissions {
        preset,
        network,
        approval: ApprovalMode::OwnerQueue,
    };

    let default = arguments(&request(
        WorkspaceWrite,
        permissions(Preset::Default, false),
    )?)?;
    for pair in [
        ["--setting-sources", "project,local"],
        ["--permission-mode", "auto"],
        ["--allowedTools", "mcp__stateengine"],
        ["--disallowedTools", "WebFetch"],
    ] {
        assert!(has(&default, pair), "{pair:?} in {default:?}");
    }
    assert!(default.iter().any(|a| a == "WebSearch"));
    assert!(
        !default
            .iter()
            .any(|a| a.starts_with("Bash") || a.starts_with("PowerShell")),
        "default must use native auto mode, not a shell allowlist: {default:?}"
    );

    let allowed_values = |args: &[String]| -> Vec<String> {
        let Some(pos) = args.iter().position(|a| a == "--allowedTools") else {
            return Vec::new();
        };
        args[pos + 1..]
            .iter()
            .take_while(|a| !a.starts_with("--"))
            .cloned()
            .collect()
    };
    let full = arguments(&request(WorkspaceWrite, permissions(Preset::Full, true))?)?;
    assert!(has(&full, ["--permission-mode", "acceptEdits"]));
    assert!(has(&full, ["--permission-prompts", "host"]));
    assert!(has(&full, ["--permission-prompt-tool", "stdio"]));
    let full_allowed = allowed_values(&full);
    assert_eq!(
        full_allowed,
        vec![
            "mcp__stateengine".to_owned(),
            "Bash".to_owned(),
            "PowerShell".to_owned(),
            "WebFetch".to_owned(),
            "WebSearch".to_owned(),
        ],
        "tools must remain contiguous values of --allowedTools: {full:?}"
    );
    assert!(!full.iter().any(|a| a == "--disallowedTools"));

    // Non-interactive (e.g. remote) launches omit stdio approval prompting.
    let remote_default = arguments(&request(
        WorkspaceWrite,
        LaunchPermissions {
            preset: Preset::Default,
            network: false,
            approval: ApprovalMode::NonInteractive,
        },
    )?)?;
    assert!(!has(&remote_default, ["--permission-prompt-tool", "stdio"]));

    let locked = arguments(&request(ReadOnly, permissions(Preset::Locked, false))?)?;
    assert!(has(&locked, ["--permission-mode", "default"]));
    assert!(has(&locked, ["--tools", "Read,Glob,Grep,ToolSearch"]));
    assert!(has(&locked, ["--allowedTools", "mcp__stateengine"]));
    assert!(
        !locked
            .iter()
            .any(|a| a.starts_with("Bash") || a.starts_with("PowerShell"))
    );

    let bypass = arguments(&request(NamedFullBypass, permissions(Preset::Full, true))?)?;
    assert!(has(&bypass, ["--permission-mode", "bypassPermissions"]));
    assert!(!has(&bypass, ["--permission-prompt-tool", "stdio"]));
    assert!(!bypass.iter().any(|a| a == "--disallowedTools"));
    Ok(())
}
