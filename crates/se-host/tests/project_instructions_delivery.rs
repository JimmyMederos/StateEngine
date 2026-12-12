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

#[test]
fn codex_restates_project_instructions_as_developer_instructions_on_start_and_resume() -> Check {
    let mut configured = request(Some("\nRun the full gate before review.\n"))?;
    let (method, params) = thread(&configured)?;
    assert_eq!(method, "thread/start");
    assert_eq!(params["developerInstructions"], SECTION);
    configured.resume = Read::Present {
        value: ProviderSessionId::new("019a0000-0000-7000-8000-000000000001")?,
    };
    let (method, params) = thread(&configured)?;
    assert_eq!(method, "thread/resume");
    assert_eq!(params["developerInstructions"], SECTION);

    for absent in [None, Some(" \n")] {
        let (_, params) = thread(&request(absent)?)?;
        assert!(params.get("developerInstructions").is_none());
    }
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
