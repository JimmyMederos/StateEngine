//! Grammar and decode tests for `se working-state get`.
use se_cli_spec::{CommonArgs, cli_command, from_matches, metadata_output};
use se_core::ops::{AnyOp, AnyOutput};

type Check = Result<(), Box<dyn std::error::Error>>;

#[test]
fn working_state_get_accepts_positional_flag_and_default_forms() -> Check {
    let cases: [(&[&str], Option<&str>); 5] = [
        (&["se", "working-state"], None),
        (&["se", "working-state", "--agent", "main"], Some("main")),
        (&["se", "working-state", "get"], None),
        (&["se", "working-state", "get", "main"], Some("main")),
        (
            &["se", "working-state", "get", "--agent", "main"],
            Some("main"),
        ),
    ];
    for (argv, expected_agent) in cases {
        let matches = cli_command().try_get_matches_from(argv)?;
        let common = CommonArgs::from_matches(&matches)?;
        assert_eq!(
            common.selections.agent.as_deref(),
            expected_agent,
            "unexpected agent for {argv:?}"
        );
        let op = from_matches(&matches)?;
        assert!(
            matches!(op, AnyOp::WorkingStateGet(_)),
            "expected WorkingStateGet for {argv:?}, got {op:?}"
        );
    }

    let conflict = cli_command().try_get_matches_from([
        "se",
        "working-state",
        "get",
        "main",
        "--agent",
        "other",
    ]);
    assert!(
        conflict.is_err(),
        "positional agent and --agent must conflict on working-state get"
    );
    Ok(())
}

#[test]
fn working_state_help_and_get_help_render_cleanly() -> Check {
    let parent_matches = cli_command().try_get_matches_from(["se", "working-state", "--help"])?;
    let parent_op = from_matches(&parent_matches)?;
    let Some(AnyOutput::MetaHelp(parent_help)) = metadata_output(&parent_op)? else {
        return Err("expected MetaHelp for working-state --help".into());
    };
    assert!(
        parent_help.value.usage.contains("get") && parent_help.value.usage.contains("set"),
        "working-state --help should list get and set:
{}",
        parent_help.value.usage
    );

    let get_matches =
        cli_command().try_get_matches_from(["se", "working-state", "get", "--help"])?;
    let get_op = from_matches(&get_matches)?;
    let Some(AnyOutput::MetaHelp(get_help)) = metadata_output(&get_op)? else {
        return Err("expected MetaHelp for working-state get --help".into());
    };
    assert!(
        get_help.value.usage.contains("[agent]")
            && get_help.value.usage.contains("--agent")
            && get_help.value.usage.contains("--project"),
        "working-state get --help missing expected options:
{}",
        get_help.value.usage
    );
    Ok(())
}
