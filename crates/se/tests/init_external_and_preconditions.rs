//! End-to-end real-binary + native IPC verification for init options, external config, and preconditions:
//! - `se init --profile <P> --external --no-provider-mcp` (direct and live host)
//! - `config.set/get agent.<AGENT>.external` (Owner succeeds; managed agent refused with `owner-required`)
//! - `agent.stop` with `expected_session_id` (mismatch refuses with `state-conflict` leaving agent alive; match stops cleanly)
//! - `agent.launch` with `expected_harness` / `expected_model` / `expected_profile` (mismatches refuse with `state-conflict`; match launches cleanly)
#![cfg(target_os = "linux")]

#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use se_host::{
    IpcEnvelope, IpcRequest, RawOperation,
    client::{
        BlockingIpcClient, ClientOptions, endpoint::decode_endpoint, lease::ClientCredential,
        presence::OwnerPresence, wire::DEFAULT_REPLY_BYTES,
    },
};
use se_types::{Code, IdempotencyKey, Secret, SessionId};
use serde_json::{Value, json};
use std::{
    fs,
    num::NonZeroU32,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Check = Result<(), Box<dyn std::error::Error>>;

struct TempRoot(PathBuf);
impl TempRoot {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!("se-{label}-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
        cmd.args(["--home", &self.0.join("home").display().to_string(), "down"]);
        provider_home::isolate(&mut cmd, &self.0);
        let _ = cmd.output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_se_with_path(
    root: &Path,
    home: &Path,
    cwd: &Path,
    extra_bin: Option<&Path>,
    args: &[&str],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.current_dir(cwd)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env_remove("STATEENGINE_HOME")
        .arg("--home")
        .arg(home)
        .args(args);
    provider_home::isolate(&mut cmd, root);
    if let Some(dir) = extra_bin {
        let current = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![dir.to_path_buf()];
        paths.extend(std::env::split_paths(&current));
        cmd.env("PATH", std::env::join_paths(paths)?);
    }
    let out = cmd.output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn run_se_json(
    root: &Path,
    home: &Path,
    cwd: &Path,
    extra_bin: Option<&Path>,
    args: &[&str],
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut full = args.to_vec();
    full.push("--json");
    let (ok, stdout, stderr) = run_se_with_path(root, home, cwd, extra_bin, &full)?;
    if !ok {
        return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
    }
    Ok(serde_json::from_str(&stdout)?)
}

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

fn write_acp_stub(
    dir: &Path,
    name: &str,
    probes: &Value,
    results: Option<&Path>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let script = dir.join(name);
    let results_str = results.map(|p| p.display().to_string()).unwrap_or_default();
    let body = format!(
        r#"#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path

SE_BIN = {se_bin:?}
RESULTS = {results_str:?}
COMMANDS = json.loads({commands:?})

def reply(mid, result):
    print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": result}}), flush=True)

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid, method = msg.get("id"), msg.get("method")
    if method == "initialize":
        reply(mid, {{"protocolVersion": 1, "agentCapabilities": {{"loadSession": False}},
                     "agentInfo": {{"name": "stub-acp", "version": "0.1.0"}}}})
    elif method == "session/new":
        reply(mid, {{"sessionId": "stub-sess-1"}})
    elif method == "session/prompt":
        if COMMANDS and RESULTS:
            out = []
            for probe in COMMANDS:
                env = dict(os.environ)
                if probe["drop_session"]:
                    env.pop("SE_SESSION", None)
                proc = subprocess.run([SE_BIN, "--home", os.environ["SE_HOME"], *probe["args"], "--json"],
                                      capture_output=True, text=True, timeout=30, env=env)
                out.append({{"args": probe["args"], "session": "SE_SESSION" in env,
                             "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}})
            Path(RESULTS).write_text(json.dumps(out))
        print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": "stub-sess-1",
            "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": "ready"}}}}}}}}), flush=True)
        reply(mid, {{"stopReason": "end_turn"}})
    elif mid is not None:
        reply(mid, {{}})
"#,
        se_bin = env!("CARGO_BIN_EXE_se"),
        results_str = results_str,
        commands = probes.to_string(),
    );
    fs::write(&script, body)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    Ok(script)
}

fn ipc_owner_op(
    home: &Path,
    project_id: Option<&str>,
    name: &str,
    arguments: Value,
    key: Option<&str>,
) -> se_types::Result<se_host::OperationOutput> {
    let endpoint = decode_endpoint(
        &fs::read(home.join("endpoint.json"))
            .map_err(|e| se_core::scope::unreadable("endpoint.json", &e.to_string()))?,
    )?;
    let cred = Secret::new(
        fs::read(home.join("credential"))
            .map_err(|e| se_core::scope::unreadable("credential", &e.to_string()))?,
    )?;
    let opts = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout: Duration::from_secs(20),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let reply_limit = NonZeroU32::new(DEFAULT_REPLY_BYTES)
        .ok_or_else(|| se_types::SeError::invalid("reply_limit", "non-zero"))?;
    let mut conn = BlockingIpcClient::connect_authenticated(
        &endpoint,
        ClientCredential::Machine(cred),
        reply_limit,
        &opts,
    )?;
    let peer = se_proc::native_ipc::observe_ipc_self()
        .map_err(|e| se_core::scope::unreadable("native peer", &e.to_string()))?;
    let owner = match peer.principal() {
        se_proc::native_ipc::IpcPrincipal::Unix { uid } => uid.to_string(),
        se_proc::native_ipc::IpcPrincipal::Windows { sid } => sid.clone(),
    };
    let presence: OwnerPresence = serde_json::from_value(json!({
        "os_owner": owner,
        "stdin_console": false,
        "stdout_console": false,
        "session_present": false,
        "provider_marker_present": false,
        "outside_agent_tree": true,
    }))
    .map_err(|e| se_core::scope::unreadable("presence", &e.to_string()))?;
    let cli_selections = project_id.map(|id| json!({ "project": id }));
    conn.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: endpoint.generation,
            authority: None,
            presence: Some(presence),
            cli_selections,
            request: IpcRequest::Operation(RawOperation {
                name: name.into(),
                arguments,
                key: key.map(IdempotencyKey::new).transpose()?,
            }),
        },
        &opts,
    )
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
        .ok_or("missing session_id")?;
    verify_stop_session_preconditions(
        root.path(),
        &home,
        &repo,
        &project_id,
        &worker_id,
        session_id,
    )?;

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
