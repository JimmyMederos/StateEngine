#![cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
//! Regression test: `se agent wake` recovery hints preserve `--home`.
use se_core::ops::AgentCommand;
use se_types::{AgentId, ProjectId};

type Check = Result<(), Box<dyn std::error::Error>>;

#[test]
fn unoffered_wake_hints_include_custom_home_for_stop_and_launch() -> Check {
    let project = ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
    let agent = AgentId::from_parts(1_700_000_000_001, [2; 10])?;
    let home = std::path::Path::new("/tmp/custom wake home");
    let expected_stop = AgentCommand::stop_in_home(&agent, home, &project)
        .ok_or("stop command")?
        .command;
    let expected_launch = AgentCommand::launch_in_home(&agent, home, &project, false)
        .ok_or("launch command")?
        .command;
    assert!(expected_stop.contains("--home"));
    assert!(expected_launch.contains("--home"));

    for (flight_offered, idle, failed) in [
        (Some(true), true, false),
        (None, false, false),
        (None, false, true),
    ] {
        let Some((detail, remedy)) =
            se_host::unoffered_wake_hint(&agent, &project, home, flight_offered, idle, failed)
        else {
            return Err("expected wake recovery hint".into());
        };
        if failed {
            assert!(
                detail.contains("failure"),
                "failed binding wake hint must report failure, not mid-turn: {detail}"
            );
            assert!(
                !detail.contains("middle of a turn"),
                "failed binding wake hint must not claim middle of a turn: {detail}"
            );
            assert!(
                !remedy.contains("`se status`"),
                "failed binding wake hint omitted --home from status check: {remedy}"
            );
        }
        assert!(
            remedy.contains(&expected_stop),
            "wake remedy missing stop with --home ({expected_stop}): {remedy}"
        );
        assert!(
            remedy.contains(&expected_launch),
            "wake remedy missing launch with --home ({expected_launch}): {remedy}"
        );
        assert!(
            !remedy.contains("`se --project"),
            "wake remedy omitted --home: {remedy}"
        );
    }
    Ok(())
}
