//! Codex project instructions join the user's own `developer_instructions`:
//! a thread request's `developerInstructions` replaces the configured value,
//! so the effective configuration from `config/read` is kept ahead of them.
use se_harness::harness::codex_input::developer_instructions;
use se_mcp::prompt;
use serde_json::{Value, json};

type Check = std::result::Result<(), Box<dyn std::error::Error>>;

/// The thread request a Codex launch builds: `developerInstructions` carries
/// the project section exactly when instructions are configured.
fn codex_thread(project: Option<&str>) -> Value {
    let mut params = json!({"cwd": "/work"});
    if let Some(section) = prompt::project_instructions_section(project) {
        params["developerInstructions"] = json!(section);
    }
    params
}

fn codex_config(developer_instructions: Value) -> Value {
    json!({"config": {"developer_instructions": developer_instructions}, "origins": {}})
}

#[test]
fn codex_project_instructions_follow_the_users_own_developer_instructions() -> Check {
    let mut params = codex_thread(Some("Run the full gate before review."));
    let effective = codex_config(json!("Prefer small commits.\n"));
    developer_instructions(Some(&effective), &mut params)?;
    assert_eq!(
        params["developerInstructions"],
        "Prefer small commits.\n\n## Project operator instructions\n\nRun the full gate before review."
    );
    Ok(())
}

#[test]
fn codex_project_section_stands_alone_without_user_instructions_or_config_read() -> Check {
    let alone = codex_thread(Some("Run the full gate before review."));
    let absent = json!({"config": {}, "origins": {}});
    for effective in [
        Some(&absent),
        Some(&codex_config(Value::Null)),
        Some(&codex_config(json!(" \n\t"))),
        // Older Codex answers `config/read` with -32601.
        None,
    ] {
        let mut params = alone.clone();
        developer_instructions(effective, &mut params)?;
        assert_eq!(params, alone);
    }
    let mut params = alone.clone();
    let malformed = codex_config(json!(["not", "a", "string"]));
    assert!(developer_instructions(Some(&malformed), &mut params).is_err());
    Ok(())
}

#[test]
fn codex_threads_without_project_instructions_never_set_developer_instructions() -> Check {
    let effective = codex_config(json!("Prefer small commits."));
    for project in [None, Some(" \n")] {
        let mut params = codex_thread(project);
        developer_instructions(Some(&effective), &mut params)?;
        assert_eq!(params, json!({"cwd": "/work"}));
    }
    Ok(())
}
