use se_core::ops::{GuideOutput, MetaGuide};
use se_types::{Result, SeError};

fn topic_body(name: &str) -> Result<String> {
    match se_cli_spec::guide::read(&MetaGuide {
        topic: Some(name.into()),
    })? {
        GuideOutput::Topic { body, .. } => Ok(body),
        GuideOutput::Index { .. } => Err(SeError::invalid("guide", "topic body")),
    }
}

#[test]
fn configuration_and_launch_guides_document_presets_tests_and_delegation() -> Result<()> {
    let config = topic_body("configuration")?;
    for snippet in [
        "locked",
        "default",
        "full",
        "OS workspace-write sandbox",
        "no OS workspace boundary",
        "wider preset than its parent",
        "se init --preset",
        r#"preset = "full""#,
        "[profiles.default]",
        "[delegation]",
        r#"allow = ["claude", "antigravity"]"#,
        r#"{ provider = "acp", profile = "protocol" }"#,
        "max_depth",
    ] {
        assert!(
            config.contains(snippet),
            "missing {snippet:?} in configuration guide"
        );
    }
    let launch = topic_body("launch")?;
    assert!(launch.contains("se init --preset"));
    let start = topic_body("getting-started")?;
    assert!(start.contains("--preset"));
    Ok(())
}

#[test]
fn init_help_states_full_is_default_on_new_home() -> Result<()> {
    let mut cmd = se_cli_spec::cli::cli_command();
    let init = cmd
        .find_subcommand_mut("init")
        .ok_or_else(|| SeError::invalid("cli", "init subcommand"))?;
    let help = init.render_long_help().to_string();
    assert!(
        help.contains("defaults to full on a new home"),
        "init --help must document default preset:\n{help}"
    );
    assert!(
        !help.contains("detected test commands"),
        "init --help must not retain stale detected test commands text:\n{help}"
    );
    Ok(())
}
