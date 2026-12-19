use super::consent::*;
use super::*;
use se_store::remote::LaunchCandidate;
type Check = std::result::Result<(), Box<dyn std::error::Error>>;

#[test]
fn parse_init_envelope_refuses_unrecognized_outcomes() {
    let bad_project = br#"{"schema":"se.init/v1","outcome":"unexpected","project":{"id":"prj_01000000-0000-7000-8000-000000000001","name":"demo","root":"/srv/repo"},"agent":{"id":"ag_01000000-0000-7000-8000-000000000002","name":"w","outcome":"created"}}"#;
    assert!(parse_init_envelope(bad_project).is_err());

    let bad_agent = br#"{"schema":"se.init/v1","outcome":"created","project":{"id":"prj_01000000-0000-7000-8000-000000000001","name":"demo","root":"/srv/repo"},"agent":{"id":"ag_01000000-0000-7000-8000-000000000002","name":"w","outcome":"maybe"}}"#;
    assert!(parse_init_envelope(bad_agent).is_err());
}

fn failed_report(path: &str, detail: &str, remedy: &str) -> InitReport {
    InitReport {
        complete: false,
        alias: "box".into(),
        destination: "box".into(),
        remote_path: path.into(),
        remote_home: None,
        host: None,
        project: None,
        agent: None,
        launch_allowed: false,
        phases: vec![PhaseReport {
            phase: "init_remote_project",
            status: "failed",
            detail: detail.into(),
        }],
        error: None,
        remedy: Some(remedy.into()),
    }
}

fn record_progress(report: &mut InitReport) {
    report.phases.insert(
        0,
        PhaseReport {
            phase: "prepare_local",
            status: "ok",
            detail: "verified".into(),
        },
    );
}

#[test]
fn exit_code_is_two_on_partial_progress_and_one_without_progress() {
    let mut report = failed_report("/srv/repo", "boom", "fix it");
    assert_eq!(exit_code_for(&report), 1);
    record_progress(&mut report);
    assert_eq!(exit_code_for(&report), 2);
}

#[test]
fn human_output_escapes_control_chars_and_includes_remedy_and_rerun() -> io::Result<()> {
    let mut report = failed_report("/srv/repo", "peer \u{1b}[31mboom", "fix \u{1b}[1mnow");
    record_progress(&mut report);
    let mut out = Vec::new();
    write_human(&report, &mut out)?;
    let rendered = String::from_utf8_lossy(&out);
    assert!(
        !rendered.contains('\u{1b}'),
        "raw escape leaked: {rendered:?}"
    );
    assert!(rendered.contains("Remedy:"), "remedy missing: {rendered}");
    assert!(
        rendered.contains(
            "Next: resolve the reported error, then rerun your original `se remote init` command to continue from the completed phases."
        ),
        "rerun next step missing: {rendered}"
    );
    Ok(())
}

#[test]
fn human_output_rerun_uses_shell_safe_plain_instruction_for_windows_paths() -> io::Result<()> {
    let mut report = failed_report(r"C:\work\my repo", "timeout", "retry when reachable");
    record_progress(&mut report);
    let mut out = Vec::new();
    write_human(&report, &mut out)?;
    let rendered = String::from_utf8_lossy(&out);
    assert_eq!(
        rendered.lines().find(|line| line.starts_with("Next:")),
        Some(
            "Next: resolve the reported error, then rerun your original `se remote init` command to continue from the completed phases."
        )
    );
    Ok(())
}

fn target(order: u64) -> Result<RemoteTarget> {
    Ok(RemoteTarget {
        project: ProjectId::from_parts(1, [0; 10])?,
        agent: AgentId::from_parts(order, [0; 10])?,
    })
}

fn inventory_page(row: &RemoteTarget) -> serde_json::Value {
    serde_json::json!({
        "targets": [{
            "target": row, "project_name": "fixture", "agent_name": "worker",
            "profile": {"state": "absent", "checked": "fixture"},
            "permission": {"state": "absent", "checked": "fixture"}
        }],
        "more": true, "next": row
    })
}

fn deadline() -> Result<Deadline> {
    Deadline::new(LAUNCH_INVENTORY_TIMEOUT, Arc::default())
}

#[tokio::test]
async fn launch_inventory_refuses_repeated_and_decreasing_cursors() -> Check {
    for second in [1, 2] {
        let mut pages = [
            inventory_page(&target(2)?),
            inventory_page(&target(second)?),
        ]
        .into_iter();
        let error = find_launch_candidate(&target(9)?, &deadline()?, async |_, _| {
            pages
                .next()
                .ok_or_else(|| SeError::invalid("fixture", "at most two fetches"))
        })
        .await
        .err()
        .ok_or("inventory accepted a repeated or decreasing cursor")?;
        assert!(error.to_string().contains("strictly advancing"));
    }
    Ok(())
}

#[tokio::test]
async fn launch_inventory_stops_at_its_page_ceiling() -> Check {
    let mut pages = 0;
    let mut previous = None;
    let error = find_launch_candidate(&target(300)?, &deadline()?, async |after, _| {
        assert_eq!(after, previous);
        pages += 1;
        let row = target(pages)?;
        let page = inventory_page(&row);
        previous = Some(row);
        Ok(page)
    })
    .await
    .err()
    .ok_or("inventory fetched beyond its ceiling")?;
    assert_eq!(pages as usize, LAUNCH_INVENTORY_PAGES);
    assert!(error.to_string().contains("256-page limit"));
    Ok(())
}

#[tokio::test]
async fn launch_inventory_honors_cancellation_before_fetching() -> Check {
    let bound = deadline()?;
    bound.cancelled().store(true, Ordering::Release);
    let error = find_launch_candidate(&target(9)?, &bound, async |_, _| {
        panic!("cancelled inventory issued another request");
    })
    .await
    .err()
    .ok_or("cancelled inventory succeeded")?;
    assert_eq!(error.code(), se_types::Code::Cancelled);
    Ok(())
}

#[tokio::test]
async fn stalled_inventory_fetch_releases_the_caller_at_the_deadline() -> Result<()> {
    let bound = Deadline::new(Duration::from_millis(100), Arc::default())?;
    let stalled = std::cell::Cell::new(false);
    let target = target(9)?;
    let lookup = find_launch_candidate(&target, &bound, async |_, worker_bound: Deadline| {
        assert_eq!(worker_bound.at(), bound.at());
        stalled.set(true);
        std::future::pending().await
    });
    let result = tokio::time::timeout(Duration::from_secs(1), lookup)
        .await
        .map_err(|_| SeError::invalid("fixture", "a lookup that releases a stalled fetch"))?;
    assert!(stalled.get());
    assert!(bound.cancelled().load(Ordering::Acquire));
    assert!(matches!(result, Err(error) if error.code() == se_types::Code::DeadlineExceeded));
    Ok(())
}

#[test]
fn parse_remote_spec_accepts_unix_ipv6_and_windows_paths() {
    assert_eq!(
        parse_remote_spec("user@build-box:/srv/repo").ok(),
        Some(("user@build-box".into(), "/srv/repo".into()))
    );
    assert_eq!(
        parse_remote_spec("[::1]:/srv/repo").ok(),
        Some(("[::1]".into(), "/srv/repo".into()))
    );
    assert_eq!(
        parse_remote_spec("winhost:C:\\work\\repo").ok(),
        Some(("winhost".into(), "C:\\work\\repo".into()))
    );
}

#[test]
fn parse_remote_spec_refuses_injection_and_malformed_inputs() {
    for bad in [
        "missing-colon",
        ":/only-path",
        "host:",
        "-oProxyCommand=evil:/tmp",
        "host;id:/tmp",
        "host:/tmp/\0bad",
        "host:/tmp/\nnewline",
        "host:C:\\work\\has\"quote",
        "host:C:\\work\\trailing\\",
        "host:C:\\work\\space\\ dir",
    ] {
        assert!(parse_remote_spec(bad).is_err(), "must refuse {bad:?}");
    }
}

#[test]
fn derive_alias_sanitizes_user_and_host() {
    assert_eq!(
        derive_alias("dev@build-01.example.com").ok().as_deref(),
        Some("build-01-example-com")
    );
    assert_eq!(derive_alias("gpu-box").ok().as_deref(), Some("gpu-box"));
}

#[test]
fn validate_agent_name_rejects_shell_metacharacters() {
    assert!(validate_agent_name("worker_1-a").is_ok());
    for bad in [
        "",
        "-leading",
        "--flag",
        "a;rm -rf /",
        "$(whoami)",
        "has space",
        "a/b",
    ] {
        assert!(validate_agent_name(bad).is_err(), "must refuse {bad:?}");
    }
}

fn reviewed(network: bool) -> se_types::remote::LaunchReview {
    use se_types::remote::{LaunchAccess, LaunchPreset, LaunchReview, LaunchSandbox};
    LaunchReview {
        profile: 1,
        access: LaunchAccess {
            sandbox: LaunchSandbox::WorkspaceWrite,
            preset: LaunchPreset::Default,
            network,
            git_write: false,
        },
        digest: format!("digest-{network}"),
    }
}

fn candidate(
    allowed: bool,
    shown: Option<se_types::remote::LaunchReview>,
) -> Result<LaunchCandidate> {
    let target = target(1)?;
    Ok(LaunchCandidate {
        permission: Read::Present {
            value: se_store::remote::LaunchPermission {
                grant: se_types::RemoteGrantId::from_parts(1, [1; 10])?,
                target: target.clone(),
                allowed,
                revision: se_store::Revision {
                    value: std::num::NonZeroU64::MIN,
                },
                reviewed: shown,
            },
        },
        target,
        project_name: "fixture".into(),
        agent_name: "worker".into(),
        profile: Read::Absent {
            checked: "fixture".into(),
        },
        review: Some(reviewed(true)),
        saved: None,
    })
}

/// Protects: init never reports consent active when it covers an earlier
/// profile or permissions, which the destination writer refuses to launch.
#[test]
fn init_renews_consent_given_to_an_earlier_review() -> Check {
    for (shown, why) in [
        (Some(reviewed(false)), "consent to earlier permissions"),
        (None, "consent recorded before reviews"),
    ] {
        let allow = needed_allow(&candidate(true, shown)?)?
            .ok_or(format!("init reported {why} as active"))?;
        assert_eq!(allow.outcome, Consent::Renewed, "{why}");
        assert_eq!(allow.reviewed, reviewed(true), "{why}");
        assert_eq!(allow.expected_revision, Some(1), "{why}");
    }
    let revoked = needed_allow(&candidate(false, None)?)?.ok_or("revoked consent is active")?;
    assert_eq!(revoked.outcome, Consent::Granted);
    assert!(needed_allow(&candidate(true, Some(reviewed(true)))?)?.is_none());
    Ok(())
}
