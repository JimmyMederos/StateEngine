#![cfg(feature = "listener")]
use se_config::config_policy::{Approval, EffectiveSandbox, ResolvedProfile};
use se_host::{HarnessRequest, SessionIdentity, codex_input};
use se_proc::{
    ContainmentRequirement, LaunchMode, LaunchPolicy, NetworkPolicy, OptionalHardening, WritePolicy,
};
use se_types::{Body, IdempotencyKey, NativePath, Read, Secret};

#[test]
fn external_stdio_gets_only_the_new_public_session_in_both_surfaces()
-> Result<(), Box<dyn std::error::Error>> {
    let cwd = std::env::current_dir()?;
    let mut request = HarnessRequest {
        permissions: Default::default(),
        resolved: se_config::config_policy::ResolvedProfile {
            name: "default".into(),
            sandbox: se_config::config_policy::EffectiveSandbox::WorkspaceWrite,
            approval: se_config::config_policy::Approval::OnRequest,
            network: false,
            bypass: false,
            preset: se_config::config_policy::Preset::Default,
        },
        identity: SessionIdentity {
            project: se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            agent: se_types::AgentId::from_parts(1_700_000_000_000, [2; 10])?,
            session: se_types::SessionId::from_parts(1_700_000_000_000, [3; 10])?,
        },
        executable: NativePath::from_local(cwd.join("codex"))?,
        cwd: NativePath::from_local(cwd.clone())?,
        profile: se_store::Profile {
            provider_settings: Default::default(),
            provider: se_store::Provider::Codex,
            model: None,
            permission: se_store::PermissionProfile::WorkspaceWrite,
            harness: None,
            named_profile: "default".into(),
            effort: None,
            external: false,
        },
        policy: LaunchPolicy {
            containment: ContainmentRequirement::BestAvailable,
            writes: WritePolicy::Workspace {
                roots: vec![cwd.clone()],
                scratch: cwd.join("launch"),
            },
            network: NetworkPolicy::Offline,
            hardening: OptionalHardening::Off,
        },
        mode: LaunchMode::Headless,
        resume: Read::Absent {
            checked: "new launch".into(),
        },
        transcript_roots: Vec::new(),
        replay: None,
        initial_input: Body::new("Read your context.")?,
        launch_credential: Secret::new(b"sec1.never-in-environment".to_vec())?,
        mcp_bearer: Secret::new(b"sels-never-in-environment".to_vec())?,
        key: IdempotencyKey::new("fresh-public-session")?,
        sign_in: None,
        agent_role: None,
        project_instructions: None,
    };
    let resolved = ResolvedProfile {
        name: "default".into(),
        sandbox: EffectiveSandbox::WorkspaceWrite,
        approval: Approval::Never,
        network: false,
        bypass: false,
        preset: Default::default(),
    };
    for mode in [LaunchMode::Headless, LaunchMode::Window] {
        request.mode = mode;
        let launch = codex_input::CodexLaunch {
            request: &request,
            resolved: &resolved,
            mcp_port: 21345,
            socket: None,
        };
        let invocation = codex_input::invocation(
            &launch,
            vec![
                ("se_session".into(), "another-session".into()),
                ("STATEENGINE_AGENT_ID".into(), "another-agent".into()),
                ("SECODE_STATEENGINE_BEARER".into(), "another-secret".into()),
                ("CODEX_HOME".into(), "existing-provider-home".into()),
            ],
        )?;
        assert_eq!(
            invocation.environment.entries,
            vec![
                ("CODEX_HOME".into(), "existing-provider-home".into()),
                (
                    "SE_SESSION".into(),
                    request.identity.session.as_str().into()
                ),
            ]
        );
        let params = codex_input::thread(&launch)?.1;
        assert_eq!(params["approvalPolicy"], "never");
        assert_eq!(params["sandbox"], "workspace-write");
        assert_eq!(
            params["config"]["sandbox_workspace_write"]["network_access"],
            false
        );
    }
    Ok(())
}

/// The implementation a Windows workspace-write launch names must reach the
/// provider's own launch settings, because readiness reports the value the
/// provider started with. A launch that names none adds no such setting.
#[test]
fn a_named_windows_sandbox_reaches_the_providers_launch_settings()
-> Result<(), Box<dyn std::error::Error>> {
    let cwd = std::env::current_dir()?;
    let request = HarnessRequest {
        permissions: Default::default(),
        resolved: se_config::config_policy::ResolvedProfile {
            name: "default".into(),
            sandbox: se_config::config_policy::EffectiveSandbox::WorkspaceWrite,
            approval: se_config::config_policy::Approval::OnRequest,
            network: false,
            bypass: false,
            preset: se_config::config_policy::Preset::Default,
        },
        identity: SessionIdentity {
            project: se_types::ProjectId::from_parts(1_700_000_000_000, [4; 10])?,
            agent: se_types::AgentId::from_parts(1_700_000_000_000, [5; 10])?,
            session: se_types::SessionId::from_parts(1_700_000_000_000, [6; 10])?,
        },
        executable: NativePath::from_local(cwd.join("codex"))?,
        cwd: NativePath::from_local(cwd.clone())?,
        profile: se_store::Profile {
            provider_settings: Default::default(),
            provider: se_store::Provider::Codex,
            model: None,
            permission: se_store::PermissionProfile::WorkspaceWrite,
            harness: None,
            named_profile: "default".into(),
            effort: None,
            external: false,
        },
        policy: LaunchPolicy {
            containment: ContainmentRequirement::BestAvailable,
            writes: WritePolicy::Workspace {
                roots: vec![cwd.clone()],
                scratch: cwd.join("launch"),
            },
            network: NetworkPolicy::Offline,
            hardening: OptionalHardening::Off,
        },
        mode: LaunchMode::Headless,
        resume: Read::Absent {
            checked: "new launch".into(),
        },
        transcript_roots: Vec::new(),
        replay: None,
        initial_input: Body::new("Read your context.")?,
        launch_credential: Secret::new(b"sec1.never-in-environment".to_vec())?,
        mcp_bearer: Secret::new(b"sels-never-in-environment".to_vec())?,
        key: IdempotencyKey::new("named-sandbox-launch")?,
        sign_in: None,
        agent_role: None,
        project_instructions: None,
    };
    let resolved = ResolvedProfile {
        name: "default".into(),
        sandbox: EffectiveSandbox::WorkspaceWrite,
        approval: Approval::Never,
        network: false,
        bypass: false,
        preset: Default::default(),
    };
    let launch = codex_input::CodexLaunch {
        request: &request,
        resolved: &resolved,
        mcp_port: 21345,
        socket: None,
    };
    let arguments = |named: Option<&'static str>| {
        codex_input::invocation_naming(&launch, Vec::new(), named)
            .map(|invocation| invocation.arguments)
    };
    let rendered = arguments(Some("unelevated"))?
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert!(
        rendered
            .windows(2)
            .any(|pair| pair == ["-c", "windows.sandbox=\"unelevated\""]),
        "{rendered:?}"
    );
    let unnamed = arguments(None)?
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert!(
        !unnamed
            .iter()
            .any(|argument| argument.contains("windows.sandbox")),
        "{unnamed:?}"
    );
    Ok(())
}
