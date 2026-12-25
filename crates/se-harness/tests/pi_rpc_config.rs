//! Unit tests for Pi RPC config validation, session-id / thinking-level
//! normalization, and ephemeral `pi-guard.mjs` extension plan generation.
#![cfg(feature = "listener")]

use se_config::config_policy::{
    Approval, ApprovalMode, ConfigFile, EffectiveSandbox, LaunchPermissions, Preset,
    ResolvedProfile,
};
use se_harness::{
    HarnessRequest, SessionIdentity,
    pi_rpc::{
        append_invocation_args, guard_command, guard_extension_plan, guard_tag, mcp_server_name,
        normalize_thinking_level, validate_session_id,
    },
};
use se_types::{
    AgentId, Body, IdempotencyKey, NativePath, ProjectId, Provider, Read, Secret, SessionId,
};

type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[test]
fn pi_rpc_extension_plan_validation_and_config_rules() -> Check {
    assert!(validate_session_id("01a2844f-38e3_7038").is_ok());
    assert!(validate_session_id("../evil").is_err());
    assert_eq!(normalize_thinking_level("HIGH")?, "high");
    assert!(normalize_thinking_level("turbo").is_err());
    let cfg: ConfigFile = toml::from_str(
        "version = 1\n[harnesses.pi]\ndriver = \"pi-rpc\"\ncommand = \"node\"\narguments = [\"--mode\", \"rpc\"]\n[harnesses.pi.permissions.default]\nmode = \"default\"\n",
    )?;
    assert!(cfg.validate().is_err());

    let home = std::env::temp_dir().join("se-pi-plan-test");
    let req = HarnessRequest {
        permissions: LaunchPermissions {
            preset: Preset::Locked,
            network: false,
            approval: ApprovalMode::NonInteractive,
        },
        resolved: ResolvedProfile {
            name: "locked".into(),
            sandbox: EffectiveSandbox::ReadOnly,
            approval: Approval::Never,
            network: false,
            bypass: false,
            preset: Preset::Locked,
        },
        identity: SessionIdentity {
            project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            agent: AgentId::from_parts(1_700_000_000_000, [2; 10])?,
            session: SessionId::from_parts(1_700_000_000_000, [3; 10])?,
        },
        executable: NativePath::from_local(home.join("node"))?,
        cwd: NativePath::from_local(home.clone())?,
        profile: se_store::Profile {
            provider: Provider::Acp.into(),
            named_profile: "locked".into(),
            harness: Some("pi".into()),
            permission: se_store::PermissionProfile::ReadOnly,
            external: false,
            model: None,
            effort: Some("high".into()),
            provider_settings: Default::default(),
        },
        policy: se_proc::LaunchPolicy {
            containment: se_proc::ContainmentRequirement::BestAvailable,
            writes: se_proc::WritePolicy::ReadOnly {
                scratch: home.clone(),
            },
            network: se_proc::NetworkPolicy::Allow,
            hardening: se_proc::OptionalHardening::Off,
        },
        mode: se_proc::LaunchMode::Headless,
        resume: Read::Absent {
            checked: "none".into(),
        },
        transcript_roots: Vec::new(),
        replay: None,
        initial_input: Body::new("hello".to_owned())?,
        launch_credential: Secret::new(b"sec1.test-launch-pin".to_vec())?,
        mcp_bearer: Secret::new(b"sels-test-bearer".to_vec())?,
        key: IdempotencyKey::new("k1")?,
        sign_in: None,
        agent_role: None,
        project_instructions: None,
    };
    let resolved = ResolvedProfile {
        name: "locked".into(),
        preset: Preset::Locked,
        sandbox: EffectiveSandbox::ReadOnly,
        approval: Approval::OnRequest,
        network: false,
        bypass: false,
    };
    let plan = guard_extension_plan(&home, &home.join("se"), 4321, &req, &resolved)?;
    let js = std::str::from_utf8(plan.ephemeral_files[0].contents.expose())?;
    let expected_server = mcp_server_name(&req.launch_credential);
    assert!(expected_server.starts_with("se_"));
    assert!(js.contains(&format!("const MCP_SERVER_NAME = \"{expected_server}\";")));
    assert!(js.contains("pi.registerMcpServer(MCP_SERVER_NAME, MCP_CONFIG);"));
    assert!(js.contains("Bearer sels-test-bearer"));
    assert!(!js.contains("sec1.test-launch-pin"));
    assert!(js.contains("const READ_ONLY = true;"));
    assert!(js.contains(&guard_tag(&req.launch_credential)));
    assert!(js.contains(&guard_command(&req.launch_credential)));

    let mut args = Vec::new();
    append_invocation_args(&mut args, &home, &req, Some("high"))?;
    let strs: Vec<String> = args
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(strs.windows(2).any(|w| w == ["-e", "builtin:mcp"]));
    assert!(strs.windows(2).any(|w| w == ["--thinking", "high"]));
    Ok(())
}
