//! External agents that start temporary helpers, on a real host, through the
//! public CLI and real `se mcp --stdio` bridges with a native provider double.
#![cfg(target_os = "linux")]
#[path = "../../test-support/directory.rs"]
mod directory;

type Check = Result<(), Box<dyn std::error::Error>>;

fn run_case(case: &str) -> Check {
    let parent = directory::private_directory()?;
    let output = std::process::Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/judges/external_agents.py"
        ))
        .arg("--se")
        .arg(env!("CARGO_BIN_EXE_se"))
        .arg("--output")
        .arg(parent.join("output"))
        .arg("--case")
        .arg(case)
        .output()?;
    assert!(
        output.status.success(),
        "external agent judge ({case}) failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// Protects: the Owner creates one temporary external agent with its grant in
/// one call; helpers and messages name the seat's session; a cancel pinned to
/// another session changes nothing; and revoking the seat or cancelling the
/// agent stops its helpers before the call returns.
#[test]
fn a_temporary_external_agent_and_its_helpers_end_with_their_owner() -> Check {
    run_case("lifecycle")
}

/// Protects: a seat that ends while its delegation is under way starts no
/// helper, whether or not the helper was already created.
#[test]
fn a_seat_that_ended_starts_no_helper() -> Check {
    run_case("race")
}

/// Protects: a helper created just before its caller lost its seat and its grant,
/// or was cancelled, is retired with the refusal instead of at its lifetime.
#[test]
fn a_helper_that_never_started_is_retired_whatever_its_caller_lost() -> Check {
    run_case("unstarted")
}

/// Protects: an allowlist entry for one named ACP harness never speaks for
/// another when delegating, creating or launching; `acp` still allows them all.
#[test]
fn a_named_harness_entry_allows_only_that_harness() -> Check {
    run_case("harness")
}

/// Protects: helpers survive a seat that reconnects within the grace, and stop
/// after it when the seat stays away.
#[test]
fn a_dropped_seat_keeps_its_helpers_only_for_the_reconnect_grace() -> Check {
    run_case("reconnect")
}

/// Protects: an idle lifetime counts only time without a live seat.
#[test]
fn an_idle_temporary_external_agent_expires_and_a_live_one_never_does() -> Check {
    run_case("idle")
}

/// Protects: a host that crashed while holding a seat leaves neither its
/// helpers nor its idle agent behind.
#[test]
fn a_restarted_host_settles_the_seats_its_predecessor_lost() -> Check {
    run_case("restart")
}

/// Protects: `stateengine_msg_wait` on a stdio seat waits, wakes and refuses.
#[test]
fn a_stdio_seat_waits_for_mail() -> Check {
    run_case("mail")
}

#[test]
fn a_crash_preserves_approval_policy_and_owner_revocation() -> Check {
    run_case("reclaim")
}

#[test]
fn an_expired_lease_records_its_own_ending() -> Check {
    run_case("expiry")
}

#[test]
fn a_mid_restart_call_preserves_reclaim_and_revocation_guidance() -> Check {
    run_case("restart-call")
}

#[test]
fn a_second_restart_during_reclaim_keeps_the_last_approved_generation() -> Check {
    run_case("double-restart")
}

#[test]
fn timer_expiry_ends_the_reclaim_watcher_promptly() -> Check {
    run_case("timer")
}
