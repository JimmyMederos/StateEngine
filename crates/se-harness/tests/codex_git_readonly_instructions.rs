#![cfg(feature = "listener")]
//! Codex threads receive a .git read-only sandbox note on `default` and
//! `locked`, and omit it on `full` (`danger-full-access`). A `locked` thread's
//! tool shells also lose the owner's SSH agent socket.
use se_config::config_policy::{
    Approval, EffectiveSandbox, LaunchPermissions, Preset, ResolvedProfile,
};
use se_harness::{
    HarnessRequest, SessionIdentity,
    codex_input::{CodexLaunch, thread},
};
use se_proc::{
    ContainmentRequirement, LaunchMode, LaunchPolicy, NetworkPolicy, OptionalHardening, WritePolicy,
};
use se_types::{Body, IdempotencyKey, NativePath, Read, Secret};

type Check = Result<(), Box<dyn std::error::Error>>;

fn build_thread(
    permission: se_store::PermissionProfile,
    preset: Preset,
    sandbox: EffectiveSandbox,
    network: bool,
    bypass: bool,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let dir = std::env::current_dir()?;
    let writes = match sandbox {
        EffectiveSandbox::ReadOnly => WritePolicy::ReadOnly {
            scratch: dir.clone(),
        },
        EffectiveSandbox::WorkspaceWrite => WritePolicy::Workspace {
            roots: vec![dir.clone()],
            scratch: dir.clone(),
        },
        EffectiveSandbox::Bypass => WritePolicy::NamedUnrestricted {
            profile: preset.name().into(),
        },
    };
    let request = HarnessRequest {
        permissions: LaunchPermissions {
            preset,
            network,
            ..Default::default()
        },
        resolved: ResolvedProfile {
            name: preset.name().into(),
            sandbox,
            approval: Approval::OnRequest,
            network,
            bypass: sandbox == EffectiveSandbox::Bypass,
            preset,
        },
        identity: SessionIdentity {
            project: se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            agent: se_types::AgentId::from_parts(1_700_000_000_000, [2; 10])?,
            session: se_types::SessionId::from_parts(1_700_000_000_000, [3; 10])?,
        },
        executable: NativePath::from_local(dir.join("codex"))?,
        cwd: NativePath::from_local(dir)?,
        profile: se_store::Profile {
            provider_settings: Default::default(),
            provider: se_store::Provider::Codex,
            model: None,
            permission,
            harness: None,
            named_profile: preset.name().into(),
            effort: None,
            external: false,
        },
        policy: LaunchPolicy {
            containment: ContainmentRequirement::BestAvailable,
            writes,
            network: if network {
                NetworkPolicy::Allow
            } else {
                NetworkPolicy::Offline
            },
            hardening: OptionalHardening::Off,
        },
        mode: LaunchMode::Headless,
        resume: Read::Absent {
            checked: "fresh".into(),
        },
        transcript_roots: Vec::new(),
        #[cfg(feature = "listener")]
        replay: None,
        initial_input: Body::new("work")?,
        launch_credential: Secret::new(vec![1; 32])?,
        mcp_bearer: Secret::new(vec![2; 32])?,
        key: IdempotencyKey::new("codex-git-note")?,
        sign_in: None,
        agent_role: None,
        project_instructions: None,
    };
    let resolved = ResolvedProfile {
        name: preset.name().into(),
        sandbox,
        approval: Approval::Never,
        network,
        bypass,
        preset,
    };
    let (_, params) = thread(&CodexLaunch {
        request: &request,
        resolved: &resolved,
        mcp_port: 21345,
        socket: None,
    })?;
    Ok(params)
}

/// The login's shared server keeps the owner's SSH agent for other threads;
/// only a locked thread's tool shells see it blank.
#[test]
fn only_a_locked_codex_thread_blanks_the_ssh_agent_socket() -> Check {
    let blank = "shell_environment_policy.set.SSH_AUTH_SOCK";
    let locked = build_thread(
        se_store::PermissionProfile::ReadOnly,
        Preset::Locked,
        EffectiveSandbox::ReadOnly,
        false,
        false,
    )?;
    assert_eq!(locked["config"][blank], "", "{locked}");
    let default = build_thread(
        se_store::PermissionProfile::WorkspaceWrite,
        Preset::Default,
        EffectiveSandbox::WorkspaceWrite,
        false,
        false,
    )?;
    assert!(default["config"].get(blank).is_none(), "{default}");
    Ok(())
}

#[test]
fn codex_developer_instructions_note_git_readonly_only_when_sandboxed() -> Check {
    for (perm, preset, sandbox) in [
        (
            se_store::PermissionProfile::WorkspaceWrite,
            Preset::Default,
            EffectiveSandbox::WorkspaceWrite,
        ),
        (
            se_store::PermissionProfile::ReadOnly,
            Preset::Locked,
            EffectiveSandbox::ReadOnly,
        ),
    ] {
        let params = build_thread(perm, preset, sandbox, false, false)?;
        let note = params["developerInstructions"]
            .as_str()
            .ok_or("expected developerInstructions on sandboxed Codex")?;
        assert!(
            note.contains(".git read-only") && note.contains("owner to commit"),
            "missing .git read-only note for {preset:?}: {note}"
        );
    }

    let full = build_thread(
        se_store::PermissionProfile::NamedFullBypass,
        Preset::Full,
        EffectiveSandbox::Bypass,
        true,
        true,
    )?;
    assert_eq!(full["sandbox"], "danger-full-access");
    assert!(
        full.get("developerInstructions").is_none(),
        "full access Codex must not get .git read-only note: {full}"
    );
    Ok(())
}

#[test]
fn codex_git_write_workspace_profile_omits_git_readonly_note() -> Check {
    let dir = std::env::current_dir()?;
    let request = HarnessRequest {
        permissions: LaunchPermissions {
            preset: Preset::Default,
            network: false,
            ..Default::default()
        },
        resolved: ResolvedProfile {
            name: "git-workspace".into(),
            sandbox: EffectiveSandbox::WorkspaceWrite,
            approval: Approval::OnRequest,
            network: false,
            bypass: false,
            preset: Preset::Default,
        },
        identity: SessionIdentity {
            project: se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            agent: se_types::AgentId::from_parts(1_700_000_000_000, [2; 10])?,
            session: se_types::SessionId::from_parts(1_700_000_000_000, [3; 10])?,
        },
        executable: NativePath::from_local(dir.join("codex"))?,
        cwd: NativePath::from_local(dir.clone())?,
        profile: se_store::Profile {
            provider_settings: Default::default(),
            provider: se_store::Provider::Codex,
            model: None,
            permission: se_store::PermissionProfile::WorkspaceWrite,
            harness: None,
            named_profile: "git-workspace".into(),
            effort: None,
            external: false,
        },
        policy: LaunchPolicy {
            containment: ContainmentRequirement::BestAvailable,
            writes: WritePolicy::Workspace {
                roots: vec![dir.clone(), dir.join(".git")],
                scratch: dir,
            },
            network: NetworkPolicy::Offline,
            hardening: OptionalHardening::Off,
        },
        mode: LaunchMode::Headless,
        resume: Read::Absent {
            checked: "fresh".into(),
        },
        transcript_roots: Vec::new(),
        #[cfg(feature = "listener")]
        replay: None,
        initial_input: Body::new("work")?,
        launch_credential: Secret::new(vec![1; 32])?,
        mcp_bearer: Secret::new(vec![2; 32])?,
        key: IdempotencyKey::new("codex-git-write")?,
        sign_in: None,
        agent_role: None,
        project_instructions: None,
    };
    let resolved = ResolvedProfile {
        name: "git-workspace".into(),
        sandbox: EffectiveSandbox::WorkspaceWrite,
        approval: Approval::Never,
        network: false,
        bypass: false,
        preset: Preset::Default,
    };
    let (_, params) = thread(&CodexLaunch {
        request: &request,
        resolved: &resolved,
        mcp_port: 21345,
        socket: None,
    })?;
    assert!(
        params.get("developerInstructions").is_none(),
        "explicit git-write profile must not get .git read-only note: {params}"
    );
    Ok(())
}
