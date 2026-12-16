use se_config::config_policy::{Approval, EffectiveSandbox, Preset, ResolvedProfile};
use se_core::ops::{
    AnyOutput, DelegateStartOutput, LaunchReply, LaunchResult,
    outputs::{Named, ProcessView, ResumeCommand},
};
use se_types::{
    AgentId, EventId, IdempotencyKey, LaunchId, LifecycleId, ProjectId, Provider,
    ProviderSessionId, Read, SessionId,
};

fn render_launch(
    provider: Provider,
    surface: &str,
    preset: Preset,
    approval: Approval,
    bypass: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    render_launch_capped(provider, surface, preset, approval, bypass, None)
}

fn render_launch_capped(
    provider: Provider,
    surface: &str,
    preset: Preset,
    approval: Approval,
    bypass: bool,
    max_preset: Option<Preset>,
) -> Result<String, Box<dyn std::error::Error>> {
    let sandbox = if bypass {
        EffectiveSandbox::Bypass
    } else if preset == Preset::Locked {
        EffectiveSandbox::ReadOnly
    } else {
        EffectiveSandbox::WorkspaceWrite
    };
    let reply = LaunchReply::Running(Box::new(LaunchResult {
        mail_notifications: Read::Absent {
            checked: "none".into(),
        },
        harness_policy_notice: None,
        grapt_binding: None,
        idempotency_key: IdempotencyKey::new("launch-note-test")?,
        event_id: EventId::from_parts(1_700_000_000_000, [4; 10])?,
        launch_id: LaunchId::from_parts(1_700_000_000_000, [5; 10])?,
        lifecycle_id: LifecycleId::from_parts(1_700_000_000_000, [3; 10])?,
        project: Named {
            id: ProjectId::from_parts(1_700_000_000_000, [6; 10])?,
            name: "demo".into(),
        },
        agent: Named {
            id: AgentId::from_parts(1_700_000_000_000, [1; 10])?,
            name: "main".into(),
        },
        session_id: SessionId::from_parts(1_700_000_000_000, [2; 10])?,
        provider,
        model: None,
        permission_profile: ResolvedProfile {
            name: preset.name().into(),
            sandbox,
            approval,
            network: false,
            bypass,
            preset,
        },
        max_preset,
        workspace: None,
        conversation_id: ProviderSessionId::new("01234567-89ab-4cde-8f01-23456789abcd")?,
        resumed: false,
        saved_conversation_age: Read::Absent {
            checked: "fresh".into(),
        },
        state: "running".into(),
        surface: surface.into(),
        process: ProcessView {
            pid: 4242,
            started_at: "2026-01-01T00:00:00Z".into(),
            exe: provider.id().into(),
            machine_id: "mch_test".into(),
        },
        containment: "contained".into(),
        containment_cause: None,
        resume: ResumeCommand {
            ready: false,
            mode: "fresh".into(),
            reason: None,
            command: None,
            argv: None,
        },
        replies: None,
        takeover: None,
    }));
    let output: AnyOutput = reply.into();
    let mut buf = Vec::new();
    se_render::output(&output, false, false, &mut buf)?;
    Ok(String::from_utf8(buf)?)
}

#[test]
fn headless_launch_notes_cover_every_provider_and_never_claim_on_request()
-> Result<(), Box<dyn std::error::Error>> {
    for provider in [
        Provider::Claude,
        Provider::Codex,
        Provider::Acp,
        Provider::Grapt,
    ] {
        for preset in [Preset::Locked, Preset::Default, Preset::Full] {
            // Even if a profile explicitly stored Approval::OnRequest, headless
            // surfaces must never print "on-request" where nothing can approve.
            let rendered = render_launch(provider, "headless", preset, Approval::OnRequest, false)?;
            assert!(
                !rendered.contains("on-request"),
                "{provider:?}/{preset:?} leaked on-request:\n{rendered}"
            );
            assert!(
                rendered.contains(&format!("preset {}", preset.name())),
                "{provider:?}/{preset:?} missing preset in profile line:\n{rendered}"
            );
            assert!(
                rendered.contains(&format!("Preset {}:", preset.name())),
                "{provider:?}/{preset:?} missing launch note:\n{rendered}"
            );
            assert!(
                rendered.contains("init --preset"),
                "{provider:?}/{preset:?} missing init --preset hint:\n{rendered}"
            );
            assert!(
                !rendered.contains("or set preset under [profiles."),
                "{provider:?}/{preset:?} must not advise editing preset alone under [profiles.*]:\n{rendered}"
            );
        }
        let bypass = render_launch(provider, "headless", Preset::Full, Approval::Never, true)?;
        assert!(!bypass.contains("on-request"));
        assert!(bypass.contains("without sandbox restrictions"));
    }

    let claude_default = render_launch(
        Provider::Claude,
        "headless",
        Preset::Default,
        Approval::Never,
        false,
    )?;
    assert!(claude_default.contains("Claude Code's native auto mode"));
    assert!(claude_default.contains("blocks WebFetch/WebSearch only"));
    assert!(!claude_default.contains("detected project test commands"));

    let codex_default = render_launch(
        Provider::Codex,
        "headless",
        Preset::Default,
        Approval::Never,
        false,
    )?;
    assert!(codex_default.contains("Codex's workspace-write OS sandbox"));
    assert!(
        codex_default.contains("Codex home note:")
            && codex_default.contains("trust_level")
            && codex_default.contains("config.toml"),
        "codex launch should disclose config.toml trust_level note:
{codex_default}"
    );
    assert!(
        codex_default.contains(
            "Process containment: contained (process-tree cleanup only, not an OS sandbox)"
        ),
        "containment label should clarify process-tree cleanup:
{codex_default}"
    );
    assert!(!claude_default.contains("Codex home note:"));

    let acp_default = render_launch(
        Provider::Acp,
        "headless",
        Preset::Default,
        Approval::Never,
        false,
    )?;
    assert!(acp_default.contains("harnesses that do not ask before editing and shell commands are not OS-confined to the workspace"));
    assert!(claude_default.contains("does not enforce a workspace-only file boundary on Claude"));

    let grapt_default = render_launch(
        Provider::Grapt,
        "headless",
        Preset::Default,
        Approval::Never,
        false,
    )?;
    assert!(grapt_default.contains("Grapt with no interactive prompts"));

    // Attended (windowed) launches still display their interactive approval mode.
    let window = render_launch(
        Provider::Claude,
        "window",
        Preset::Default,
        Approval::OnRequest,
        false,
    )?;
    assert!(window.contains("approval on-request"));
    assert!(!window.contains("Preset default:"));
    Ok(())
}

#[test]
fn codex_default_and_locked_disclose_git_readonly_while_full_can_commit()
-> Result<(), Box<dyn std::error::Error>> {
    for preset in [Preset::Default, Preset::Locked] {
        let rendered = render_launch(Provider::Codex, "headless", preset, Approval::Never, false)?;
        assert!(
            rendered.contains(".git") && rendered.contains("cannot commit"),
            "codex {preset:?} note must disclose .git read-only:\n{rendered}"
        );
    }
    let full = render_launch(
        Provider::Codex,
        "headless",
        Preset::Full,
        Approval::Never,
        true,
    )?;
    assert!(
        full.contains("danger-full-access") && full.contains("commit to git"),
        "codex full note must disclose full access and commit ability:\n{full}"
    );
    assert!(
        !full.contains("cannot commit"),
        "codex full note must not claim Codex cannot commit:\n{full}"
    );
    Ok(())
}

#[test]
fn codex_delegate_start_renders_git_readonly_and_codex_home_notes()
-> Result<(), Box<dyn std::error::Error>> {
    for preset in [Preset::Default, Preset::Full] {
        let output: AnyOutput = DelegateStartOutput {
            agent_id: AgentId::from_parts(1_700_000_000_000, [7; 10])?,
            name: "helper".into(),
            session_id: SessionId::from_parts(1_700_000_000_000, [8; 10])?,
            provider: Provider::Codex,
            model: None,
            profile: preset.name().into(),
            permission_profile: Some(ResolvedProfile {
                name: preset.name().into(),
                sandbox: EffectiveSandbox::WorkspaceWrite,
                approval: Approval::Never,
                network: false,
                bypass: false,
                preset,
            }),
            max_preset: None,
            ttl_seconds: 1800,
            handoff_included: false,
        }
        .into();
        let mut buf = Vec::new();
        se_render::output(&output, false, false, &mut buf)?;
        let rendered = String::from_utf8(buf)?;
        assert!(
            rendered.contains(".git read-only")
                && rendered.contains("cannot commit")
                && rendered.contains("Codex home note:")
                && rendered.contains("trust_level")
                && rendered.contains("`se delegate`")
                && !rendered.contains("se delegate start"),
            "codex delegate {preset:?} must show .git, Codex home, and real `se delegate` command:\n{rendered}"
        );
    }
    Ok(())
}

#[test]
fn non_main_and_custom_profile_notes_point_to_config_set() -> Result<(), Box<dyn std::error::Error>>
{
    let mut reply = LaunchResult {
        mail_notifications: Read::Absent {
            checked: "none".into(),
        },
        harness_policy_notice: None,
        grapt_binding: None,
        idempotency_key: IdempotencyKey::new("launch-note-worker")?,
        event_id: EventId::from_parts(1_700_000_000_000, [4; 10])?,
        launch_id: LaunchId::from_parts(1_700_000_000_000, [5; 10])?,
        lifecycle_id: LifecycleId::from_parts(1_700_000_000_000, [3; 10])?,
        project: Named {
            id: ProjectId::from_parts(1_700_000_000_000, [6; 10])?,
            name: "demo".into(),
        },
        agent: Named {
            id: AgentId::from_parts(1_700_000_000_000, [1; 10])?,
            name: "worker".into(),
        },
        session_id: SessionId::from_parts(1_700_000_000_000, [2; 10])?,
        provider: Provider::Acp,
        model: None,
        permission_profile: ResolvedProfile {
            name: "review".into(),
            sandbox: EffectiveSandbox::ReadOnly,
            approval: Approval::OnRequest,
            network: false,
            bypass: false,
            preset: Preset::Locked,
        },
        max_preset: None,
        workspace: None,
        conversation_id: ProviderSessionId::new("01234567-89ab-4cde-8f01-23456789abcd")?,
        resumed: false,
        saved_conversation_age: Read::Absent {
            checked: "fresh".into(),
        },
        state: "running".into(),
        surface: "headless".into(),
        process: ProcessView {
            pid: 4242,
            started_at: "2026-01-01T00:00:00Z".into(),
            exe: "acp".into(),
            machine_id: "mch_test".into(),
        },
        containment: "contained".into(),
        containment_cause: None,
        resume: ResumeCommand {
            ready: false,
            mode: "fresh".into(),
            reason: None,
            command: None,
            argv: None,
        },
        replies: None,
        takeover: None,
    };
    let output: AnyOutput = LaunchReply::Running(Box::new(reply.clone())).into();
    let mut buf = Vec::new();
    se_render::output(&output, false, false, &mut buf)?;
    let rendered = String::from_utf8(buf)?;
    assert!(rendered.contains("Profile review:"), "{rendered}");
    assert!(
        rendered.contains("config set agent.worker.profile default|full"),
        "{rendered}"
    );
    assert!(
        rendered.contains("define profiles under [profiles.<name>] in config.toml"),
        "{rendered}"
    );
    assert!(!rendered.contains("init --preset"), "{rendered}");

    reply.agent.name = "main".into();
    reply.permission_profile.name = "full".into();
    reply.permission_profile.preset = Preset::Full;
    reply.permission_profile.bypass = true;
    reply.permission_profile.sandbox = EffectiveSandbox::Bypass;
    let main_out: AnyOutput = LaunchReply::Running(Box::new(reply)).into();
    let mut main_buf = Vec::new();
    se_render::output(&main_out, false, false, &mut main_buf)?;
    let main_text = String::from_utf8(main_buf)?;
    assert!(
        main_text.contains("init --preset default|locked"),
        "{main_text}"
    );
    assert!(
        main_text.contains("config set agent.main.profile default|locked"),
        "{main_text}"
    );
    assert!(
        !main_text.contains("set preset under [profiles."),
        "{main_text}"
    );
    Ok(())
}

fn render_delegate_capped(
    provider: Provider,
    preset: Preset,
    max_preset: Option<Preset>,
) -> Result<String, Box<dyn std::error::Error>> {
    let sandbox = if preset == Preset::Locked {
        EffectiveSandbox::ReadOnly
    } else {
        EffectiveSandbox::WorkspaceWrite
    };
    let del: AnyOutput = DelegateStartOutput {
        agent_id: AgentId::from_parts(1_700_000_000_000, [7; 10])?,
        name: "helper".into(),
        session_id: SessionId::from_parts(1_700_000_000_000, [8; 10])?,
        provider,
        model: None,
        profile: preset.name().into(),
        permission_profile: Some(ResolvedProfile {
            name: preset.name().into(),
            sandbox,
            approval: Approval::Never,
            network: false,
            bypass: false,
            preset,
        }),
        max_preset,
        ttl_seconds: 1800,
        handoff_included: false,
    }
    .into();
    let mut buf = Vec::new();
    se_render::output(&del, false, false, &mut buf)?;
    Ok(String::from_utf8(buf)?)
}

#[test]
fn launch_and_delegate_notes_respect_max_preset_cap() -> Result<(), Box<dyn std::error::Error>> {
    let capped_default = render_launch_capped(
        Provider::Codex,
        "headless",
        Preset::Default,
        Approval::Never,
        false,
        Some(Preset::Default),
    )?;
    assert!(
        capped_default.contains("init --preset locked")
            && capped_default.contains("agent.main.profile locked")
            && !capped_default.contains("full|locked")
            && !capped_default.contains("use the full profile"),
        "max_preset=default must not suggest full:\n{capped_default}"
    );
    let capped_locked = render_launch_capped(
        Provider::Codex,
        "headless",
        Preset::Locked,
        Approval::Never,
        false,
        Some(Preset::Locked),
    )?;
    assert!(
        capped_locked.contains("Capped at locked by [delegation].max_preset.")
            && !capped_locked.contains("init --preset")
            && !capped_locked.contains("config set"),
        "max_preset=locked must state cap without invalid switch commands:\n{capped_locked}"
    );
    let del_text = render_delegate_capped(Provider::Codex, Preset::Default, Some(Preset::Default))?;
    assert!(
        del_text.contains("commit from your terminal")
            && !del_text.contains("use the full profile"),
        "codex delegate under max_preset=default must not suggest full:\n{del_text}"
    );
    let locked_del =
        render_delegate_capped(Provider::Claude, Preset::Locked, Some(Preset::Locked))?;
    assert!(
        locked_del.contains("Capped at locked by [delegation].max_preset.")
            && !locked_del.contains("Choose another profile"),
        "capped locked delegate must report max_preset cap:\n{locked_del}"
    );
    Ok(())
}

#[test]
fn launch_renders_workspace_when_present() -> Result<(), Box<dyn std::error::Error>> {
    let mut reply = LaunchResult {
        mail_notifications: Read::Absent {
            checked: "none".into(),
        },
        harness_policy_notice: None,
        grapt_binding: None,
        idempotency_key: IdempotencyKey::new("launch-ws-test")?,
        event_id: EventId::from_parts(1_700_000_000_000, [4; 10])?,
        launch_id: LaunchId::from_parts(1_700_000_000_000, [5; 10])?,
        lifecycle_id: LifecycleId::from_parts(1_700_000_000_000, [3; 10])?,
        project: Named {
            id: ProjectId::from_parts(1_700_000_000_000, [6; 10])?,
            name: "demo".into(),
        },
        agent: Named {
            id: AgentId::from_parts(1_700_000_000_000, [1; 10])?,
            name: "main".into(),
        },
        session_id: SessionId::from_parts(1_700_000_000_000, [2; 10])?,
        provider: Provider::Claude,
        model: None,
        permission_profile: ResolvedProfile {
            name: "full".into(),
            sandbox: EffectiveSandbox::Bypass,
            approval: Approval::Never,
            network: true,
            bypass: true,
            preset: Preset::Full,
        },
        max_preset: None,
        workspace: Some("/demo/main-checkout".into()),
        conversation_id: ProviderSessionId::new("01234567-89ab-4cde-8f01-23456789abcd")?,
        resumed: false,
        saved_conversation_age: Read::Absent {
            checked: "fresh".into(),
        },
        state: "running".into(),
        surface: "headless".into(),
        process: ProcessView {
            pid: 4242,
            started_at: "2026-01-01T00:00:00Z".into(),
            exe: "claude".into(),
            machine_id: "mch_test".into(),
        },
        containment: "contained".into(),
        containment_cause: None,
        resume: ResumeCommand {
            ready: false,
            mode: "fresh".into(),
            reason: None,
            command: None,
            argv: None,
        },
        replies: None,
        takeover: None,
    };
    let mut buf = Vec::new();
    se_render::output(
        &LaunchReply::Running(Box::new(reply.clone())).into(),
        false,
        false,
        &mut buf,
    )?;
    let rendered = String::from_utf8(buf)?;
    assert!(
        rendered.contains("Workspace: /demo/main-checkout\n"),
        "{rendered}"
    );

    reply.workspace = None;
    let mut buf = Vec::new();
    se_render::output(
        &LaunchReply::Running(Box::new(reply)).into(),
        false,
        false,
        &mut buf,
    )?;
    let omitted = String::from_utf8(buf)?;
    assert!(!omitted.contains("Workspace:"), "{omitted}");
    Ok(())
}
