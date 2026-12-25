#![cfg(feature = "listener")]
//! The Owner's private project instructions reach each harness through its
//! own persistent channel: Codex developer instructions on every thread
//! start, resume and fork, and the ACP first prompt after the seat prompt.
use se_config::config_policy::{Approval, EffectiveSandbox, ResolvedProfile};
use se_host::{HarnessRequest, SessionIdentity, codex_input, with_seat_prompt};
use se_proc::{
    ContainmentRequirement, LaunchMode, LaunchPolicy, NetworkPolicy, OptionalHardening, WritePolicy,
};
use se_types::{Body, IdempotencyKey, NativePath, ProviderSessionId, Read, Secret};

type Check = Result<(), Box<dyn std::error::Error>>;

const SECTION: &str = "## Project operator instructions\n\nRun the full gate before review.";

fn request(
    project_instructions: Option<&str>,
) -> Result<HarnessRequest, Box<dyn std::error::Error>> {
    let cwd = std::env::current_dir()?;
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
        launch_credential: Secret::new(b"sec1.fixture-pin".to_vec())?,
        mcp_bearer: Secret::new(b"sels-fixture-bearer".to_vec())?,
        key: IdempotencyKey::new("project-instructions")?,
        sign_in: None,
        agent_role: None,
        project_instructions: project_instructions.map(str::to_owned),
    })
}

fn thread(
    request: &HarnessRequest,
) -> Result<(&'static str, serde_json::Value), se_types::SeError> {
    let resolved = ResolvedProfile {
        name: "default".into(),
        sandbox: EffectiveSandbox::WorkspaceWrite,
        approval: Approval::Never,
        network: false,
        bypass: false,
        preset: Default::default(),
    };
    codex_input::thread(&codex_input::CodexLaunch {
        request,
        resolved: &resolved,
        mcp_port: 21345,
        socket: None,
    })
}

const SANDBOX_NOTE: &str = "Sandbox note: Codex keeps .git read-only in this mode, so git add and git commit will fail with permission denied. Leave your edits in the workspace for the owner to commit, and never clone the repo elsewhere or report a commit SHA you did not create.";

#[test]
fn codex_restates_project_instructions_as_developer_instructions_on_start_and_resume() -> Check {
    let mut configured = request(Some("\nRun the full gate before review.\n"))?;
    let expected = format!("{SECTION}\n\n{SANDBOX_NOTE}");
    let (method, params) = thread(&configured)?;
    assert_eq!(method, "thread/start");
    assert_eq!(params["developerInstructions"], expected);
    configured.resume = Read::Present {
        value: ProviderSessionId::new("019a0000-0000-7000-8000-000000000001")?,
    };
    let (method, params) = thread(&configured)?;
    assert_eq!(method, "thread/resume");
    assert_eq!(params["developerInstructions"], expected);

    for absent in [None, Some(" \n")] {
        let (_, params) = thread(&request(absent)?)?;
        assert_eq!(params["developerInstructions"], SANDBOX_NOTE);
    }

    // Full-bypass mode omits the read-only .git sandbox note on start and resume.
    let mut full = request(Some("\nRun the full gate before review.\n"))?;
    full.profile.named_profile = "full".into();
    full.profile.permission = se_store::PermissionProfile::NamedFullBypass;
    full.policy.writes = WritePolicy::NamedUnrestricted {
        profile: "full".into(),
    };
    full.policy.network = NetworkPolicy::Allow;
    let resolved_full = ResolvedProfile {
        name: "full".into(),
        sandbox: EffectiveSandbox::Bypass,
        approval: Approval::Never,
        network: true,
        bypass: true,
        preset: se_config::config_policy::Preset::Full,
    };
    let (_, full_params) = codex_input::thread(&codex_input::CodexLaunch {
        request: &full,
        resolved: &resolved_full,
        mcp_port: 21345,
        socket: None,
    })?;
    assert_eq!(full_params["developerInstructions"], SECTION);
    full.project_instructions = None;
    let (_, full_absent) = codex_input::thread(&codex_input::CodexLaunch {
        request: &full,
        resolved: &resolved_full,
        mcp_port: 21345,
        socket: None,
    })?;
    assert!(full_absent.get("developerInstructions").is_none());
    Ok(())
}

#[test]
fn the_first_prompt_carries_project_instructions_between_seat_prompt_and_task() {
    let seat = se_mcp::prompt::seat_operating_prompt(true);
    assert_eq!(
        with_seat_prompt(true, Some("Run the full gate before review.\n"), "Begin."),
        format!("{seat}\n\n{SECTION}\n\nBegin.")
    );
    assert_eq!(
        with_seat_prompt(true, None, "Begin."),
        format!("{seat}\n\nBegin.")
    );
}
