use se_config::config_policy::{Approval, EffectiveSandbox, Preset, ResolvedProfile};
use se_core::ops::{
    AnyOutput, LaunchReply, LaunchResult,
    outputs::{Named, ProcessView, ResumeCommand},
};
use se_types::{
    AgentId, EventId, IdempotencyKey, LaunchId, LifecycleId, ProjectId, Provider,
    ProviderSessionId, Read, SessionId,
};

fn render_headless(preset: Preset, bypass: bool) -> Result<String, Box<dyn std::error::Error>> {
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
        provider: Provider::Claude,
        model: None,
        permission_profile: ResolvedProfile {
            name: preset.name().into(),
            sandbox,
            approval: Approval::Never,
            network: false,
            bypass,
            preset,
        },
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
    }));
    let output: AnyOutput = reply.into();
    let mut buf = Vec::new();
    se_render::output(&output, false, false, &mut buf)?;
    Ok(String::from_utf8(buf)?)
}

#[test]
fn headless_claude_launch_note_matches_active_preset() -> Result<(), Box<dyn std::error::Error>> {
    let default = render_headless(Preset::Default, false)?;
    assert!(default.contains(
        "Preset default: this headless agent edits files and runs only detected project test commands"
    ));
    assert!(default.contains("se init --preset full"));
    assert!(default.contains("[profiles.default]"));
    assert!(!default.contains(".claude/settings.json"));
    assert!(!default.contains("cargo test"));

    let locked = render_headless(Preset::Locked, false)?;
    assert!(locked.contains("Preset locked: this headless agent reads and searches only"));
    assert!(locked.contains("[profiles.locked]"));

    let full = render_headless(Preset::Full, false)?;
    assert!(full.contains("Preset full: this headless agent edits files and runs shell commands"));
    assert!(full.contains("[profiles.full]"));

    let bypass = render_headless(Preset::Full, true)?;
    assert!(!bypass.contains("Preset full:"));
    Ok(())
}
