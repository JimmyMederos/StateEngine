//! `se harness list` must not duplicate the `configured` tag when an entry's kind is `Configured`.
use se_core::ops::{
    AnyOutput, HarnessAvailability, HarnessEntryKind, HarnessListEntry, HarnessListOutput,
};
use se_types::Provider;

#[test]
fn configured_harness_renders_single_configured_tag() -> Result<(), Box<dyn std::error::Error>> {
    let output: AnyOutput = HarnessListOutput {
        configuration: Some("/tmp/example/config.toml".into()),
        harnesses: vec![
            HarnessListEntry {
                name: "claude".into(),
                title: "Claude Code".into(),
                kind: HarnessEntryKind::Builtin,
                provider: Provider::Claude,
                configured: true,
                status: HarnessAvailability::Available,
                executable: Some("/usr/bin/claude".into()),
                command: Some("claude".into()),
                arguments: Vec::new(),
                reason: None,
                setup_url: None,
                launch: Default::default(),
                host_supported: true,
                unsupported_reason: None,
            },
            HarnessListEntry {
                name: "opencode".into(),
                title: "OpenCode".into(),
                kind: HarnessEntryKind::Configured,
                provider: Provider::Acp,
                configured: true,
                status: HarnessAvailability::Available,
                executable: Some("/usr/bin/opencode".into()),
                command: Some("/usr/bin/opencode".into()),
                arguments: vec!["acp".into()],
                reason: None,
                setup_url: Some("https://opencode.ai/docs/cli/acp/".into()),
                launch: Default::default(),
                host_supported: true,
                unsupported_reason: None,
            },
            HarnessListEntry {
                name: "gemini".into(),
                title: "Gemini CLI".into(),
                kind: HarnessEntryKind::Preset,
                provider: Provider::Acp,
                configured: false,
                status: HarnessAvailability::NotFound,
                executable: None,
                command: Some("node".into()),
                arguments: vec!["--acp".into()],
                reason: Some("not found".into()),
                setup_url: Some("https://geminicli.com/docs/cli/acp-mode/".into()),
                launch: Default::default(),
                host_supported: true,
                unsupported_reason: None,
            },
        ],
    }
    .into();
    let mut rendered = Vec::new();
    se_render::output(&output, false, false, &mut rendered)?;
    let text = String::from_utf8(rendered)?;
    assert!(
        text.contains("claude (Claude Code) — [built-in, configured] available"),
        "{text}"
    );
    assert!(
        text.contains("opencode (OpenCode) — [configured] available"),
        "{text}"
    );
    assert!(
        !text.contains("[configured, configured]"),
        "duplicate configured tag appeared:\n{text}"
    );
    assert!(
        text.contains("gemini (Gemini CLI) — [preset] not-found"),
        "{text}"
    );
    Ok(())
}
