//! Reviewer acceptance judge for one-shot temporary agents on a real host,
//! driven through the public CLI and MCP with a native provider double.
#![cfg(target_os = "linux")]
#[path = "../../test-support/directory.rs"]
mod directory;

type Check = Result<(), Box<dyn std::error::Error>>;

fn run_case(case: &str) -> Check {
    run_judge("delegate_acceptance.py", case)
}

fn run_judge(judge: &str, case: &str) -> Check {
    let parent = directory::private_directory()?;
    let output = std::process::Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/judges/").to_owned() + judge)
        .arg("--se")
        .arg(env!("CARGO_BIN_EXE_se"))
        .arg("--output")
        .arg(parent.join("output"))
        .arg("--case")
        .arg(case)
        .output()?;
    assert!(
        output.status.success(),
        "delegation acceptance judge ({case}) failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// Protects: owner delegation through the public doors. A one-shot child
/// answers once and retires Completed with one atomic notice; same-key retries
/// return the original child; mail never starts a second turn; cancel and TTL
/// expiry keep their own retirement reasons; the cap holds under concurrent
/// starts; and a failed launch leaves no counted orphan.
#[test]
fn owner_delegated_temporary_agents_finish_once_and_keep_honest_outcomes() -> Check {
    run_case("owner")
}

/// Protects: agent delegation through the public doors. The allowlist gates
/// only delegation, never a saved child; a child delegates one more level and
/// that grandchild cannot go deeper; and a parent's end retires its running
/// child and grandchild ParentEnded with matching notices.
#[test]
fn agent_delegated_temporary_agents_enforce_allowlist_depth_and_parent_end() -> Check {
    run_case("agent")
}

/// Protects: a capture-disabled delegation notice never claims verified capture.
#[test]
fn capture_disabled_delegated_temporary_agent_reports_unverified_capture() -> Check {
    run_case("capture-off")
}

/// Protects: a worktree delegate starts at HEAD on its own branch inside the
/// data home; the primary checkout never changes; an untouched worktree goes
/// away with its branch; and a retry reuses the first one.
#[test]
fn untouched_delegate_worktrees_are_isolated_replayed_and_cleaned() -> Check {
    run_judge("delegate_worktree.py", "clean")
}

/// Protects: edits and commits are never deleted, and the completion, cancel
/// and expiry reports each name the kept folder, branch and witnessed changes.
#[test]
fn changed_delegate_worktrees_are_kept_and_reported() -> Check {
    run_judge("delegate_worktree.py", "kept")
}

/// Protects: a worktree is refused, with no agent, branch or folder left, for
/// a non-Git project, an unborn HEAD, a Git-write profile and a linked root.
#[test]
fn unsafe_delegate_worktrees_are_refused_before_anything_exists() -> Check {
    run_judge("delegate_worktree.py", "refused")
}

/// Protects: a host killed mid-task still settles the recorded worktree.
#[test]
fn a_restarted_host_settles_the_recorded_worktree() -> Check {
    run_judge("delegate_worktree.py", "restart")
}

#[test]
fn staying_helper_reports_its_first_reply_and_accepts_follow_up() -> Check {
    run_case("silent")
}

#[test]
fn staying_helper_direct_reply_suppresses_the_idle_notice() -> Check {
    run_case("reply")
}

#[test]
fn staying_helper_exit_wakes_the_waiting_launcher() -> Check {
    run_case("exit")
}

#[test]
fn failed_notice_allows_follow_up_mail_cleanup_and_relaunch() -> Check {
    run_case("collision")
}

#[test]
fn intentional_stop_sends_no_exit_notice() -> Check {
    run_case("stop")
}

#[test]
fn host_shutdown_sends_no_exit_notice() -> Check {
    run_case("shutdown")
}

#[test]
fn restart_reports_a_staying_helper_that_exited_during_the_outage() -> Check {
    run_case("recover")
}

#[test]
fn restart_does_not_repeat_an_idle_notice_after_exit() -> Check {
    run_case("dedupe")
}

#[test]
fn live_helper_exit_after_host_restart_notifies_its_launcher() -> Check {
    run_case("live")
}

#[test]
fn live_helper_keeps_its_requester_across_a_second_restart() -> Check {
    run_case("live-again")
}

#[test]
fn live_helper_exit_after_host_restart_does_not_repeat_an_idle_notice() -> Check {
    run_case("live-dedupe")
}
