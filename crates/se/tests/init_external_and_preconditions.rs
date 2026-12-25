//! End-to-end real-binary + native IPC verification for init options, external config, and preconditions:
//! - `se init --profile <P> --external --no-provider-mcp` (direct and live host)
//! - `config.set/get agent.<AGENT>.external` (Owner succeeds; managed agent refused with `owner-required`)
//! - `agent.stop` with `expected_session_id` (mismatch refuses with `state-conflict` leaving agent alive; match stops cleanly)
//! - `agent.launch` with `expected_harness` / `expected_model` / `expected_profile` (mismatches refuse with `state-conflict`; match launches cleanly)
#![cfg(target_os = "linux")]

#[path = "support/owner_ipc.rs"]
mod owner_ipc;

use owner_ipc::*;
use se_host::external::ExternalRequest;
use se_types::{Code, ProjectId, SessionId};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{Duration, Instant},
};

type Check = Result<(), Box<dyn std::error::Error>>;

fn write_mcp_trap_shim(
    bin: &Path,
    name: &str,
    marker: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let script = bin.join(name);
    let body = format!(
        "#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 42\n",
        marker.display()
    );
    fs::write(&script, body)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[test]
fn se_init_profile_external_and_no_provider_mcp() -> Check {
    let root = TempRoot::new("init-opts")?;
    let (home, bin) = (root.path().join("home"), root.path().join("bin"));
    let (repo1, repo2, repo3) = (
        root.path().join("repo1"),
        root.path().join("repo2"),
        root.path().join("repo3"),
    );
    for dir in [&bin, &repo1, &repo2, &repo3] {
        fs::create_dir_all(dir)?;
    }
    let claude_marker = root.path().join("claude-called.log");
    let codex_marker = root.path().join("codex-called.log");
    write_mcp_trap_shim(&bin, "claude", &claude_marker)?;
    write_mcp_trap_shim(&bin, "codex", &codex_marker)?;

    let init1 = run_se_json(
        root.path(),
        &home,
        &repo1,
        Some(&bin),
        &[
            "init",
            "--provider",
            "claude",
            "--profile",
            "locked",
            "--external",
            "--no-provider-mcp",
        ],
    )?;
    assert_eq!(init1["agent"]["permission_profile"]["name"], "locked");
    assert!(!claude_marker.exists());
    let cfg: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(home.join("config.toml"))?)?;
    assert_eq!(cfg.providers.claude.profile, "default");
    assert_eq!(
        run_se_json(
            root.path(),
            &home,
            &repo1,
            Some(&bin),
            &["config", "get", "agent.main.profile"]
        )?["value"]["value"],
        "locked"
    );
    assert_eq!(
        run_se_json(
            root.path(),
            &home,
            &repo1,
            Some(&bin),
            &["config", "get", "agent.main.external"]
        )?["value"]["value"],
        true
    );

    let _ = run_se_json(root.path(), &home, &repo1, Some(&bin), &["up"])?;
    let init2 = run_se_json(
        root.path(),
        &home,
        &repo2,
        Some(&bin),
        &[
            "init",
            "--provider",
            "codex",
            "--profile",
            "default",
            "--external",
            "--no-provider-mcp",
        ],
    )?;
    assert_eq!(init2["agent"]["permission_profile"]["name"], "default");
    assert!(!codex_marker.exists());
    assert_eq!(
        run_se_json(
            root.path(),
            &home,
            &repo2,
            Some(&bin),
            &["config", "get", "agent.main.external"]
        )?["value"]["value"],
        true
    );

    // Control oracle: omitting --no-provider-mcp invokes the fake claude shim.
    let _ = run_se_with_path(
        root.path(),
        &home,
        &repo3,
        Some(&bin),
        &["init", "--provider", "claude", "--json"],
    )?;
    assert!(claude_marker.exists());
    Ok(())
}

fn verify_owner_toggles_external(root: &Path, home: &Path, repo: &Path) -> Check {
    assert_eq!(
        run_se_json(
            root,
            home,
            repo,
            None,
            &["config", "get", "agent.main.external"]
        )?["value"]["value"],
        false
    );
    let set_true = run_se_json(
        root,
        home,
        repo,
        None,
        &["config", "set", "agent.main.external", "true"],
    )?;
    assert_eq!(set_true["value"], true);
    assert_eq!(set_true["previous"]["value"], false);
    assert_eq!(
        run_se_json(
            root,
            home,
            repo,
            None,
            &["config", "get", "agent.main.external"]
        )?["value"]["value"],
        true
    );
    let set_false = run_se_json(
        root,
        home,
        repo,
        None,
        &["config", "set", "agent.main.external", "false"],
    )?;
    assert_eq!(set_false["value"], false);
    assert_eq!(set_false["previous"]["value"], true);
    Ok(())
}

#[test]
fn config_set_agent_external_owner_and_managed_agent_refusal() -> Check {
    let root = TempRoot::new("agent-external-auth")?;
    let (home, bin, repo) = (
        root.path().join("home"),
        root.path().join("bin"),
        root.path().join("repo"),
    );
    for dir in [&bin, &repo] {
        fs::create_dir_all(dir)?;
    }
    let _ = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &["init", "--provider", "claude", "--no-provider-mcp"],
    )?;
    verify_owner_toggles_external(root.path(), &home, &repo)?;

    let results_path = root.path().join("probe-results.json");
    let probes = json!([
        { "args": ["config", "set", "agent.probe.external", "true"], "drop_session": false },
        { "args": ["config", "set", "agent.probe.external", "true"], "drop_session": true }
    ]);
    let stub = write_acp_stub(&bin, "probe-acp", &probes, Some(&results_path))?;
    let _ = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &[
            "harness",
            "add",
            "probe-acp",
            "--command",
            &stub.display().to_string(),
        ],
    )?;
    let _ = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &[
            "agent",
            "add",
            "probe",
            "--harness",
            "probe-acp",
            "--profile",
            "default",
        ],
    )?;
    let _ = run_se_json(root.path(), &home, &repo, None, &["up"])?;
    let _ = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &["launch", "probe", "--detach", "--task", "run probes"],
    )?;

    let deadline = Instant::now() + Duration::from_secs(20);
    let probe_rows: Vec<Value> = loop {
        if let Ok(text) = fs::read_to_string(&results_path)
            && let Ok(parsed) = serde_json::from_str::<Vec<Value>>(&text)
        {
            break parsed;
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for managed agent probe results".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(probe_rows.len(), 2);
    for row in &probe_rows {
        assert_ne!(row["returncode"].as_i64(), Some(0));
        let err_json: Value = serde_json::from_str(row["stdout"].as_str().unwrap_or(""))
            .or_else(|_| serde_json::from_str(row["stderr"].as_str().unwrap_or("")))?;
        assert_eq!(err_json["code"], "owner-required");
    }
    assert_eq!(
        run_se_json(
            root.path(),
            &home,
            &repo,
            None,
            &["config", "get", "agent.probe.external"]
        )?["value"]["value"],
        false
    );
    let _ = run_se_json(root.path(), &home, &repo, None, &["stop", "probe"])?;
    Ok(())
}

fn verify_launch_mismatches_refuse(
    root: &Path,
    home: &Path,
    repo: &Path,
    project_id: &str,
    worker_id: &str,
) -> Check {
    for (idx, bad_args) in [
        json!({ "target_agent_id": worker_id, "detach": true, "expected_harness": "claude", "idempotency_key": "l-bad-h" }),
        json!({ "target_agent_id": worker_id, "detach": true, "expected_model": "m-beta", "idempotency_key": "l-bad-m" }),
        json!({ "target_agent_id": worker_id, "detach": true, "expected_model": "", "idempotency_key": "l-bad-m-empty" }),
        json!({ "target_agent_id": worker_id, "detach": true, "expected_profile": "full", "idempotency_key": "l-bad-p" }),
    ]
    .into_iter()
    .enumerate()
    {
        let key = bad_args["idempotency_key"].as_str().ok_or("missing key")?.to_owned();
        let err = ipc_owner_op(home, Some(project_id), "agent.launch", bad_args, Some(&key))
            .err()
            .ok_or_else(|| format!("mismatch case {idx} must refuse"))?;
        assert_eq!(err.code(), Code::StateConflict);
    }
    let show = run_se_json(root, home, repo, None, &["agent", "show", "worker"])?;
    assert_eq!(show["agent"]["value"]["session"]["state"], "never-launched");
    Ok(())
}

fn verify_stop_session_preconditions(
    root: &Path,
    home: &Path,
    repo: &Path,
    project_id: &str,
    worker_id: &str,
    session_id: &str,
) -> Check {
    let wrong_session = SessionId::from_parts(1_700_000_000_000, [0x42; 10])?.to_string();
    assert_ne!(session_id, wrong_session);

    let stop_bad = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": worker_id,
            "expected_session_id": wrong_session,
            "idempotency_key": "s-bad-1"
        }),
        Some("s-bad-1"),
    )
    .err()
    .ok_or("stop with wrong expected_session_id must refuse")?;
    assert_eq!(stop_bad.code(), Code::StateConflict);

    let still_live = run_se_json(root, home, repo, None, &["agent", "show", "worker"])?;
    assert_eq!(
        still_live["agent"]["value"]["session"]["session_id"],
        session_id
    );
    assert_ne!(still_live["agent"]["value"]["session"]["state"], "ended");

    let stopped = run_se_json(
        root,
        home,
        repo,
        None,
        &["stop", "worker", "--expected-session", session_id],
    )?;
    assert_eq!(stopped["result"], "stopped");

    let already = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": worker_id,
            "expected_session_id": session_id,
            "idempotency_key": "s-already-1"
        }),
        Some("s-already-1"),
    )?;
    assert_eq!(already.value["result"], "already-stopped");

    let stale = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": worker_id,
            "expected_session_id": wrong_session,
            "idempotency_key": "s-stale-after-stop"
        }),
        Some("s-stale-after-stop"),
    )
    .err()
    .ok_or("stop after exit with wrong expected_session_id must refuse")?;
    assert_eq!(stale.code(), Code::StateConflict);
    Ok(())
}

fn setup_precondition_workers(
    root: &Path,
    home: &Path,
    bin: &Path,
    repo: &Path,
) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    for dir in [bin, repo] {
        fs::create_dir_all(dir)?;
    }
    let stub = write_acp_stub(bin, "worker-acp", &json!([]), None)?;
    let init = run_se_json(
        root,
        home,
        repo,
        None,
        &["init", "--provider", "claude", "--no-provider-mcp"],
    )?;
    let project_id = init["project"]["id"]
        .as_str()
        .ok_or("missing project id")?
        .to_owned();
    let _ = run_se_json(
        root,
        home,
        repo,
        None,
        &[
            "harness",
            "add",
            "worker-acp",
            "--command",
            &stub.display().to_string(),
        ],
    )?;
    let worker_id = run_se_json(
        root,
        home,
        repo,
        None,
        &[
            "agent",
            "add",
            "worker",
            "--harness",
            "worker-acp",
            "--model",
            "m-alpha",
            "--profile",
            "default",
        ],
    )?["agent"]["id"]
        .as_str()
        .ok_or("missing worker id")?
        .to_owned();
    let nomodel_id = run_se_json(
        root,
        home,
        repo,
        None,
        &[
            "agent",
            "add",
            "nomodel",
            "--harness",
            "worker-acp",
            "--profile",
            "default",
        ],
    )?["agent"]["id"]
        .as_str()
        .ok_or("missing nomodel id")?
        .to_owned();
    let _ = run_se_json(root, home, repo, None, &["up"])?;
    Ok((project_id, worker_id, nomodel_id))
}

#[test]
fn agent_launch_and_stop_optimistic_preconditions_real_host() -> Check {
    let root = TempRoot::new("launch-stop-precond")?;
    let (home, bin, repo) = (
        root.path().join("home"),
        root.path().join("bin"),
        root.path().join("repo"),
    );
    let (project_id, worker_id, nomodel_id) =
        setup_precondition_workers(root.path(), &home, &bin, &repo)?;
    verify_launch_mismatches_refuse(root.path(), &home, &repo, &project_id, &worker_id)?;

    let launched = ipc_owner_op(
        &home,
        Some(&project_id),
        "agent.launch",
        json!({
            "target_agent_id": worker_id,
            "detach": true,
            "expected_harness": "worker-acp",
            "expected_model": "m-alpha",
            "expected_profile": "default",
            "idempotency_key": "l-ok-1"
        }),
        Some("l-ok-1"),
    )?;
    let session_id = launched.value["session_id"]
        .as_str()
        .ok_or("missing session_id")?
        .to_owned();

    // Changing the saved profile must not break same-key launch idempotency replay.
    let _ = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &["config", "set", "agent.worker.profile", "locked"],
    )?;
    let replayed_launch = ipc_owner_op(
        &home,
        Some(&project_id),
        "agent.launch",
        json!({
            "target_agent_id": worker_id,
            "detach": true,
            "expected_harness": "worker-acp",
            "expected_model": "m-alpha",
            "expected_profile": "default",
            "idempotency_key": "l-ok-1"
        }),
        Some("l-ok-1"),
    )?;
    assert_eq!(replayed_launch.value["session_id"], session_id);
    let _ = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &["config", "set", "agent.worker.profile", "default"],
    )?;

    verify_stop_session_preconditions(
        root.path(),
        &home,
        &repo,
        &project_id,
        &worker_id,
        &session_id,
    )?;
    let s2 = verify_stop_same_key_replay(root.path(), &home, &repo, &project_id, &worker_id)?;
    verify_external_stop_after_managed(root.path(), &home, &repo, &project_id, &worker_id, &s2)?;

    let launched_nomodel = ipc_owner_op(
        &home,
        Some(&project_id),
        "agent.launch",
        json!({
            "target_agent_id": nomodel_id,
            "detach": true,
            "expected_harness": "worker-acp",
            "expected_model": "",
            "expected_profile": "default",
            "idempotency_key": "l-nomodel-ok"
        }),
        Some("l-nomodel-ok"),
    )?;
    let nomodel_session = launched_nomodel.value["session_id"]
        .as_str()
        .ok_or("missing nomodel session_id")?;
    let _ = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &["stop", "nomodel", "--expected-session", nomodel_session],
    )?;
    Ok(())
}

fn verify_stop_same_key_replay(
    root: &Path,
    home: &Path,
    repo: &Path,
    project_id: &str,
    worker_id: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    // Launch S1, stop S1 with explicit key K, then launch S2.
    let l1 = ipc_owner_op(
        home,
        Some(project_id),
        "agent.launch",
        json!({
            "target_agent_id": worker_id,
            "detach": true,
            "idempotency_key": "l-replay-s1"
        }),
        Some("l-replay-s1"),
    )?;
    let s1 = l1.value["session_id"]
        .as_str()
        .ok_or("missing s1 session_id")?
        .to_owned();
    let stop1 = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": worker_id,
            "expected_session_id": s1,
            "idempotency_key": "s-stop-s1-key"
        }),
        Some("s-stop-s1-key"),
    )?;
    assert_eq!(stop1.value["result"], "stopped");

    let l2 = ipc_owner_op(
        home,
        Some(project_id),
        "agent.launch",
        json!({
            "target_agent_id": worker_id,
            "detach": true,
            "idempotency_key": "l-replay-s2"
        }),
        Some("l-replay-s2"),
    )?;
    let s2 = l2.value["session_id"]
        .as_str()
        .ok_or("missing s2 session_id")?
        .to_owned();
    assert_ne!(s1, s2);

    // Same-key retry with expected_session_id: S1 must replay the original receipt (not state-conflict)
    // and leave S2 running.
    let replayed_stop = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": worker_id,
            "expected_session_id": s1,
            "idempotency_key": "s-stop-s1-key"
        }),
        Some("s-stop-s1-key"),
    )?;
    assert_eq!(replayed_stop.value["result"], "stopped");
    assert_eq!(replayed_stop.value["target"]["session_id"], s1);

    let show_s2 = run_se_json(root, home, repo, None, &["agent", "show", "worker"])?;
    assert_eq!(show_s2["agent"]["value"]["session"]["session_id"], s2);
    assert_ne!(show_s2["agent"]["value"]["session"]["state"], "ended");

    // A NEW key with expected_session_id: S1 must refuse with state-conflict and leave S2 alive.
    let new_key_err = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": worker_id,
            "expected_session_id": s1,
            "idempotency_key": "s-stop-s1-new-key"
        }),
        Some("s-stop-s1-new-key"),
    )
    .err()
    .ok_or("new key stop for old session S1 while S2 is live must refuse")?;
    assert_eq!(new_key_err.code(), Code::StateConflict);

    let still_s2 = run_se_json(root, home, repo, None, &["agent", "show", "worker"])?;
    assert_eq!(still_s2["agent"]["value"]["session"]["session_id"], s2);
    assert_ne!(still_s2["agent"]["value"]["session"]["state"], "ended");

    let stop2 = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": worker_id,
            "expected_session_id": s2,
            "idempotency_key": "s-stop-s2-key"
        }),
        Some("s-stop-s2-key"),
    )?;
    assert_eq!(stop2.value["result"], "stopped");

    Ok(s2)
}

fn verify_external_stop_after_managed(
    root: &Path,
    home: &Path,
    repo: &Path,
    project_id: &str,
    worker_id: &str,
    s2: &str,
) -> Check {
    // External session after prior managed sessions (latest_process belongs to S2).
    let _ = run_se_json(
        root,
        home,
        repo,
        None,
        &["config", "set", "agent.worker.external", "true"],
    )?;
    let parsed_project: ProjectId = project_id.parse()?;
    let (witness, seat) = open_external_seat_on_home(home, &parsed_project, "worker")?;
    let ext_session_str = seat.session_id.to_string();
    assert_ne!(ext_session_str, s2);

    // While live external seat matches expected_session_id, stop must NOT falsely refuse with
    // state-conflict from S2's stale latest_process.
    let live_ext_stop = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": worker_id,
            "expected_session_id": ext_session_str,
            "idempotency_key": "s-stop-live-ext"
        }),
        Some("s-stop-live-ext"),
    )?;
    assert_eq!(live_ext_stop.value["result"], "unwitnessed");

    // Revoke and disconnect the external seat, then stop with expected_session_id: ext_session ->
    // must return already-stopped cleanly (not a false state-conflict from S2's latest_process).
    let _ = ipc_owner_external(
        home,
        ExternalRequest::Revoke {
            project: Some(parsed_project),
            agent: "worker".into(),
        },
    )?;
    drop(witness);

    let ended_ext_stop = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": worker_id,
            "expected_session_id": ext_session_str,
            "idempotency_key": "s-stop-ended-ext"
        }),
        Some("s-stop-ended-ext"),
    )?;
    assert_eq!(ended_ext_stop.value["result"], "already-stopped");

    // Older managed session S2 is no longer the latest session and must refuse with state-conflict.
    let stale_s2 = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": worker_id,
            "expected_session_id": s2,
            "idempotency_key": "s-stop-stale-s2-after-ext"
        }),
        Some("s-stop-stale-s2-after-ext"),
    )
    .err()
    .ok_or("stop with stale managed session S2 after external session ended must refuse")?;
    assert_eq!(stale_s2.code(), Code::StateConflict);
    Ok(())
}
