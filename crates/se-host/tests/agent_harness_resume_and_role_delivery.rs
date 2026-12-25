#![cfg(feature = "listener")]
#[path = "support/wave2_host_fixture.rs"]
mod host;
use host::{fixture::*, *};
use se_config::config_policy::{
    Approval, ConfigFile, EffectiveSandbox, Preset, ResolvedProfile,
    harness::{Driver, HarnessDescriptor, PermissionChoice},
};
use se_core::{
    commit::Cx,
    dispatch::{CallFacts, Kernel},
    ops::{AgentLaunch, process_plan},
};
use se_host::*;
use se_mcp::prompt::{ManagedStartupHeader, StartupAssignments, StartupCount};
use se_proc::{
    ContainmentRequirement, LaunchMode, LaunchPolicy, NetworkPolicy, OptionalHardening, WritePolicy,
};
use se_store::*;
use se_types::{
    AgentId, Body, EventId, IdempotencyKey, NativePath, ProjectId, Read, ResumeSelection, Secret,
    SessionId,
};
use std::collections::BTreeMap;

fn test_config() -> ConfigFile {
    let mut cfg = ConfigFile::default();
    for (name, with_locked) in [("h1", true), ("h2", false)] {
        let mut permissions = BTreeMap::from([
            ("default".into(), PermissionChoice::default()),
            ("full".into(), PermissionChoice::default()),
        ]);
        if with_locked {
            permissions.insert("locked".into(), PermissionChoice::default());
        }
        cfg.harnesses.insert(
            name.into(),
            HarnessDescriptor {
                driver: Driver::AcpStdio,
                command: "sh".into(),
                arguments: vec!["-c".into(), "true".into()],
                model_arguments: Vec::new(),
                environment: Vec::new(),
                model_environment: None,
                unadvertised_http_mcp: false,
                permissions,
            },
        );
    }
    cfg
}

fn seed_rooted_agent(f: &Fixture) -> Result<(Admission, AgentId), Box<dyn std::error::Error>> {
    let repo_dir = f.home.join("repo");
    std::fs::create_dir_all(&repo_dir)?;
    let rooted_project = ProjectId::from_parts(1_700_000_000_777, [77; 10])?;
    let rooted_agent = AgentId::from_parts(1_700_000_000_778, [78; 10])?;
    let rooted_scope = f.admission(
        Scope::Project(rooted_project.clone()),
        Actor::Human(f.owner.clone()),
    );
    let (mut direct, lease) = direct(f)?;
    direct.append(
        f.batch(
            rooted_scope.clone(),
            Some(request("rooted-project")?),
            vec![
                EventBody::ProjectRegistered {
                    project: rooted_project,
                    name: "rooted".into(),
                    roots: vec![Root {
                        path: NativePath::from_local(repo_dir.clone())?,
                        canonical_key: repo_dir.to_string_lossy().into_owned().into_bytes(),
                    }],
                    owner: f.owner.clone(),
                    history_from: None,
                    expected: Expected::Absent,
                },
                EventBody::PrincipalRegistered {
                    principal: Actor::Agent(rooted_agent.clone()),
                    kind: PrincipalKind::Agent,
                    owner: f.owner.clone(),
                    created_by: None,
                    name: "switcher".into(),
                    role: "release engineer".into(),
                    ephemeral: None,
                    expected: Expected::Absent,
                },
            ],
        )?,
        &*lease,
    )?;
    direct.close()?;
    Ok((rooted_scope, rooted_agent))
}

struct SessionSeed<'a> {
    provider: Provider,
    harness: Option<&'a str>,
    native_ref: &'a str,
    salt: u8,
    key: &'a str,
}

fn seed_ended_session(
    f: &Fixture,
    scope: &Admission,
    agent: &AgentId,
    seed: SessionSeed<'_>,
) -> Result<SessionId, Box<dyn std::error::Error>> {
    let (mut direct, lease) = direct(f)?;
    let session = SessionId::from_parts(1_700_000_000_000 + u64::from(seed.salt), [seed.salt; 10])?;
    let events = vec![
        EventBody::SessionPrepared {
            session: session.clone(),
            agent: agent.clone(),
            provider: seed.provider,
            harness: seed.harness.map(str::to_owned),
            surface: Some(SessionSurface::Headless),
            native_ref: seed.native_ref.into(),
            consent: Consent::Suppressed,
            generation: 1,
            expected: Expected::Absent,
        },
        EventBody::SessionActivated {
            session: session.clone(),
            expected: Expected::Revision(se_store::Revision {
                value: std::num::NonZeroU64::MIN,
            }),
            incumbent: None,
            process: None,
            containment: ContainmentFact::NotLaunched,
            witnesses: vec![],
        },
        EventBody::SessionEnded {
            session: session.clone(),
            expected: Expected::Revision(se_store::Revision {
                value: std::num::NonZeroU64::new(2).ok_or("rev 2")?,
            }),
            reason: InputText::Inline("done".into()),
            final_turn: None,
            final_cursor: None,
        },
    ];
    direct.append(
        f.batch(scope.clone(), Some(request(seed.key)?), events)?,
        &*lease,
    )?;
    direct.close()?;
    Ok(session)
}

fn save_agent_profile(
    f: &Fixture,
    scope: &Admission,
    agent: &AgentId,
    provider: Provider,
    harness: Option<&str>,
    rev: Option<u64>,
    key: &str,
) -> Check {
    let (mut direct, lease) = direct(f)?;
    let expected = match rev {
        None => Expected::Absent,
        Some(v) => Expected::Revision(se_store::Revision {
            value: std::num::NonZeroU64::new(v).ok_or("rev")?,
        }),
    };
    let events = vec![EventBody::ProfileSaved {
        agent: agent.clone(),
        profile: Profile {
            provider_settings: Default::default(),
            provider,
            harness: harness.map(str::to_owned),
            model: None,
            permission: PermissionProfile::WorkspaceWrite,
            named_profile: "default".into(),
            effort: None,
            external: false,
        },
        expected,
    }];
    direct.append(
        f.batch(scope.clone(), Some(request(key)?), events)?,
        &*lease,
    )?;
    direct.close()?;
    Ok(())
}

struct ResumeIsolation<'a> {
    kernel: &'a Kernel,
    cfg: &'a ConfigFile,
    scope: &'a Admission,
    agent: &'a AgentId,
}

fn assert_switch_isolates_resume(
    f: &Fixture,
    ctx: &ResumeIsolation<'_>,
    old_session: SessionId,
    expected_harness: &str,
    prefix: &str,
) -> Check {
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut snap = reader.snapshot(ReadScope {
        admission: ctx.scope.clone(),
        visibility: Visibility::Owner,
    })?;
    let mut cx = Cx {
        admission: ctx.scope,
        read: &mut snap,
    };
    for (sel, suffix) in [
        (ResumeSelection::Latest(true), "resume-latest"),
        (ResumeSelection::Session(old_session), "resume-id"),
    ] {
        let err = process_plan::launch(
            ctx.kernel,
            AgentLaunch {
                target_agent_id: Some(ctx.agent.clone()),
                resume: Some(sel),
                model: None,
                task: None,
                detach: true,
                override_live: false,
                force_selection: None,
                expected_harness: Some(expected_harness.into()),
                expected_model: None,
                expected_profile: None,
                idempotency_key: IdempotencyKey::new(format!("{prefix}-{suffix}"))?,
                owner_agent: None,
                owner_provider: None,
            },
            ctx.cfg,
            &mut cx,
        )
        .err()
        .ok_or("expected refusal resuming old harness session")?;
        assert!(err.to_string().contains("harness changed"), "{err}");
    }
    let fresh = process_plan::launch(
        ctx.kernel,
        AgentLaunch {
            target_agent_id: Some(ctx.agent.clone()),
            resume: None,
            model: None,
            task: None,
            detach: true,
            override_live: false,
            force_selection: None,
            expected_harness: Some(expected_harness.into()),
            expected_model: None,
            expected_profile: None,
            idempotency_key: IdempotencyKey::new(format!("{prefix}-fresh"))?,
            owner_agent: None,
            owner_provider: None,
        },
        ctx.cfg,
        &mut cx,
    )?;
    assert!(matches!(fresh.conversation, Read::Absent { .. }));
    Ok(())
}

#[test]
fn next_launch_isolates_conversations_across_provider_and_acp_harness_switches() -> Check {
    let f = Fixture::new()?;
    seed(&f)?;
    let (scope, agent) = seed_rooted_agent(&f)?;
    let cfg = test_config();
    let kernel = Kernel::new(CallFacts {
        event: EventId::from_parts(2_000_000, [1; 10])?,
        message: se_types::MessageId::from_parts(2_000_000, [2; 10])?,
        agent: AgentId::from_parts(2_000_000, [3; 10])?,
        profile_event: EventId::from_parts(2_000_000, [4; 10])?,
        notification_event: EventId::from_parts(2_000_000, [5; 10])?,
        notification_message: se_types::MessageId::from_parts(2_000_000, [6; 10])?,
        occurred_at_us: 2_000_000,
        door: Door::Cli,
    })?
    .with_configuration(cfg.clone())?;
    let ctx = ResumeIsolation {
        kernel: &kernel,
        cfg: &cfg,
        scope: &scope,
        agent: &agent,
    };

    save_agent_profile(&f, &scope, &agent, Provider::Claude, None, None, "p-claude")?;
    let claude_sess = seed_ended_session(
        &f,
        &scope,
        &agent,
        SessionSeed {
            provider: Provider::Claude,
            harness: None,
            native_ref: "claude-thread-1",
            salt: 11,
            key: "s-claude",
        },
    )?;
    save_agent_profile(
        &f,
        &scope,
        &agent,
        Provider::Codex,
        None,
        Some(1),
        "p-codex",
    )?;
    assert_switch_isolates_resume(&f, &ctx, claude_sess, "codex", "codex")?;

    save_agent_profile(
        &f,
        &scope,
        &agent,
        Provider::Acp,
        Some("h1"),
        Some(2),
        "p-h1",
    )?;
    let h1_sess = seed_ended_session(
        &f,
        &scope,
        &agent,
        SessionSeed {
            provider: Provider::Acp,
            harness: Some("h1"),
            native_ref: "acp-h1-conv",
            salt: 22,
            key: "s-h1",
        },
    )?;
    save_agent_profile(
        &f,
        &scope,
        &agent,
        Provider::Acp,
        Some("h2"),
        Some(3),
        "p-h2",
    )?;
    assert_switch_isolates_resume(&f, &ctx, h1_sess, "h2", "h2")?;
    Ok(())
}

#[test]
fn role_delivered_in_start_instructions_with_and_without_project_instructions() -> Check {
    let with_role = ManagedStartupHeader {
        seat_name: "lead".into(),
        agent_id: AgentId::from_parts(1_700_000_000_000, [1; 10])?,
        project_name: "demo".into(),
        project_id: ProjectId::from_parts(1_700_000_000_000, [2; 10])?,
        role: Some("Backend reviewer".into()),
        unread_mail: StartupCount::Exact(0),
        assignments: StartupAssignments::Observed {
            scope: se_mcp::prompt::StartupAssignmentScope::Own,
            mine_open: 0,
            mine_working: 0,
            mine_blocked: 0,
            project_total: 0,
            complete: true,
        },
        chief: false,
    };
    let rendered = with_role.render();
    assert!(rendered.contains("Role: Backend reviewer"), "{rendered}");

    let cwd = NativePath::from_local(std::env::current_dir()?)?;
    let mut req = HarnessRequest {
        permissions: Default::default(),
        resolved: ResolvedProfile {
            name: "full".into(),
            sandbox: EffectiveSandbox::Bypass,
            approval: Approval::Never,
            network: true,
            bypass: true,
            preset: Preset::Full,
        },
        identity: SessionIdentity {
            project: ProjectId::from_parts(1_700_000_000_000, [3; 10])?,
            agent: AgentId::from_parts(1_700_000_000_000, [4; 10])?,
            session: SessionId::from_parts(1_700_000_000_000, [5; 10])?,
        },
        executable: cwd.clone(),
        cwd: cwd.clone(),
        profile: Profile {
            provider_settings: Default::default(),
            provider: Provider::Codex,
            harness: None,
            model: None,
            permission: PermissionProfile::NamedFullBypass,
            named_profile: "full".into(),
            effort: None,
            external: false,
        },
        policy: LaunchPolicy {
            containment: ContainmentRequirement::BestAvailable,
            writes: WritePolicy::NamedUnrestricted {
                profile: "full".into(),
            },
            network: NetworkPolicy::Allow,
            hardening: OptionalHardening::Off,
        },
        mode: LaunchMode::Headless,
        resume: Read::Absent {
            checked: "fresh".into(),
        },
        transcript_roots: Vec::new(),
        replay: None,
        initial_input: Body::new("Begin.")?,
        launch_credential: Secret::new(b"sec1.pin".to_vec())?,
        mcp_bearer: Secret::new(b"sels-bearer".to_vec())?,
        key: IdempotencyKey::new("role-codex-dev")?,
        sign_in: None,
        agent_role: Some("Rust FFI auditor".into()),
        project_instructions: None,
    };
    let (_, params_role_only) = codex_input::thread(&codex_input::CodexLaunch {
        request: &req,
        resolved: &req.resolved,
        mcp_port: 21345,
        socket: None,
    })?;
    assert_eq!(
        params_role_only["developerInstructions"],
        "## Agent role\n\nRust FFI auditor"
    );

    req.project_instructions = Some("Run all gates before review.".into());
    let (_, params_both) = codex_input::thread(&codex_input::CodexLaunch {
        request: &req,
        resolved: &req.resolved,
        mcp_port: 21345,
        socket: None,
    })?;
    assert_eq!(
        params_both["developerInstructions"],
        "## Agent role\n\nRust FFI auditor\n\n## Project operator instructions\n\nRun all gates before review."
    );

    let acp_prompt = with_seat_prompt_and_role(false, Some("Rust FFI auditor"), None, "Begin.");
    assert!(
        acp_prompt.contains("## Agent role\n\nRust FFI auditor"),
        "{acp_prompt}"
    );
    assert!(
        !acp_prompt.contains("## Project operator instructions"),
        "{acp_prompt}"
    );
    Ok(())
}
