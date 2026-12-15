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
