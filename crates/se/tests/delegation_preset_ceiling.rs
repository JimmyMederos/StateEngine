//! Real-binary end-to-end verification for the delegation preset ceiling:
//! - Owner `se delegate --profile full` succeeds even when `main` is `locked`.
//! - A `locked` parent agent cannot delegate `default` or `full` (nor trigger
//!   uninitialized catalog harness creation in `config.toml` when attempting to
//!   escalate preset), while delegating `locked` succeeds.
//! - A `default` parent agent cannot delegate `full` or `agent add --profile full`,
//!   while delegating `default` or `locked` succeeds.
#![cfg(target_os = "linux")]
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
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

fn run_se(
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
    let (ok, stdout, stderr) = run_se(root, home, cwd, extra_bin, &full)?;
    if !ok {
        return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
    }
    Ok(serde_json::from_str(&stdout)?)
}

fn write_acp_worker_stub(dir: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let script = dir.join(name);
    let body = r#"#!/usr/bin/env python3
import json, sys

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": 1,
                "agentCapabilities": {"loadSession": False},
                "agentInfo": {"name": "worker-stub", "version": "0.1.0"},
            },
        }), flush=True)
    elif method == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "worker-sess-1"}}), flush=True)
    elif method == "session/prompt":
        print(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "worker-sess-1",
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "ok"}},
            },
        }), flush=True)
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}}), flush=True)
    elif mid is not None:
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}), flush=True)
"#;
    fs::write(&script, body)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    Ok(script)
}

fn write_parent_probe_stub(
    dir: &Path,
    name: &str,
    se_bin: &Path,
    result_file: &Path,
    commands: &[Vec<&str>],
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let script = dir.join(name);
    let commands_json = serde_json::to_string(commands)?;
    let body = format!(
        r#"#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path

SE_BIN = {se_bin:?}
RESULT_FILE = Path({result_file:?})
COMMANDS = json.loads({commands_json:?})

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{
                "protocolVersion": 1,
                "agentCapabilities": {{"loadSession": False}},
                "agentInfo": {{"name": "parent-probe", "version": "0.1.0"}},
            }},
        }}), flush=True)
    elif method == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"sessionId": "parent-sess-1"}}}}), flush=True)
    elif method == "session/prompt":
        results = []
        for args in COMMANDS:
            proc = subprocess.run(
                [SE_BIN, "--home", os.environ["SE_HOME"], *args, "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            results.append({{
                "args": args,
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
            }})
        RESULT_FILE.write_text(json.dumps(results))
        print(json.dumps({{
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {{
                "sessionId": "parent-sess-1",
                "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": "done"}}}},
            }},
        }}), flush=True)
        print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"stopReason": "end_turn"}}}}), flush=True)
    elif mid is not None:
        print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{}}}}), flush=True)
"#,
        se_bin = se_bin.display().to_string(),
        result_file = result_file.display().to_string(),
        commands_json = commands_json,
    );
    fs::write(&script, body)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    Ok(script)
}

fn wait_for_results(
    path: &Path,
    timeout: Duration,
) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(text) = fs::read_to_string(path)
            && let Ok(val) = serde_json::from_str::<Vec<Value>>(&text)
        {
            return Ok(val);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {}", path.display()).into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `se down` once the host admits it. A delegated worker's launch can still be
/// publishing or retiring its custody when the probes finish, and the host then
/// refuses stop with a retryable `state-conflict` naming that custody and a
/// retry-after; this honors exactly that refusal and nothing else.
fn down(env: &EnvPaths<'_>) -> Result<Value, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (ok, stdout, stderr) = run_se(
            env.root,
            env.home,
            env.repo,
            Some(env.bin),
            &["down", "--json"],
        )?;
        if ok {
            return Ok(serde_json::from_str(&stdout)?);
        }
        let refusal = serde_json::from_str::<Value>(&stdout).ok();
        let retry_after = refusal
            .as_ref()
            .filter(|refusal| {
                refusal["code"] == "state-conflict"
                    && refusal["detail"]["subject"] == "native launch custody"
                    && refusal["retry"]["kind"] == "after"
            })
            .and_then(|refusal| refusal["retry"]["value"].as_u64());
        match retry_after {
            Some(millis) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(millis));
            }
            _ => {
                return Err(format!("se down failed:\nstdout={stdout}\nstderr={stderr}").into());
            }
        }
    }
}

struct EnvPaths<'a> {
    root: &'a Path,
    home: &'a Path,
    repo: &'a Path,
    bin: &'a Path,
}

fn run_parent_probes(
    env: &EnvPaths<'_>,
    agent_name: &str,
    harness: &str,
    profile: &str,
    results_file: &Path,
) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    run_se_json(
        env.root,
        env.home,
        env.repo,
        Some(env.bin),
        &[
            "agent",
            "add",
            agent_name,
            "--harness",
            harness,
            "--profile",
            profile,
        ],
    )?;
    run_se_json(
        env.root,
        env.home,
        env.repo,
        Some(env.bin),
        &[
            "config",
            "set",
            &format!("agent.{agent_name}.can-create"),
            "true",
        ],
    )?;
    run_se_json(
        env.root,
        env.home,
        env.repo,
        Some(env.bin),
        &[
            "launch",
            agent_name,
            "--detach",
            "--task",
            "run ceiling probes",
        ],
    )?;
    wait_for_results(results_file, Duration::from_secs(30))
}

fn locked_probe_commands() -> Vec<Vec<&'static str>> {
    vec![
        vec![
            "delegate",
            "--harness",
            "opencode",
            "--profile",
            "default",
            "--task",
            "escalate-opencode",
        ],
        vec![
            "delegate",
            "--harness",
            "worker",
            "--profile",
            "default",
            "--task",
            "escalate-default",
        ],
        vec![
            "delegate",
            "--harness",
            "worker",
            "--profile",
            "full",
            "--task",
            "escalate-full",
        ],
        vec![
            "delegate",
            "--harness",
            "worker",
            "--profile",
            "locked",
            "--task",
            "same-locked",
        ],
        vec![
            "agent",
            "add",
            "too-wide-locked",
            "--harness",
            "worker",
            "--profile",
            "default",
        ],
    ]
}

fn default_probe_commands() -> Vec<Vec<&'static str>> {
    vec![
        vec![
            "delegate",
            "--harness",
            "worker",
            "--profile",
            "full",
            "--task",
            "escalate-full",
        ],
        vec![
            "agent",
            "add",
            "too-wide-default",
            "--harness",
            "worker",
            "--profile",
            "full",
        ],
        vec![
            "delegate",
            "--harness",
            "worker",
            "--profile",
            "default",
            "--task",
            "same-default",
        ],
        vec![
            "delegate",
            "--harness",
            "worker",
            "--profile",
            "locked",
            "--task",
            "narrow-locked",
        ],
    ]
}

fn configure_test_home(
    env: &EnvPaths<'_>,
    locked_results: &Path,
    default_results: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let se_bin = Path::new(env!("CARGO_BIN_EXE_se"));
    let worker = write_acp_worker_stub(env.bin, "worker-acp")?;
    write_acp_worker_stub(env.bin, "opencode")?;
    let parent_locked = write_parent_probe_stub(
        env.bin,
        "parent-locked",
        se_bin,
        locked_results,
        &locked_probe_commands(),
    )?;
    let parent_default = write_parent_probe_stub(
        env.bin,
        "parent-default",
        se_bin,
        default_results,
        &default_probe_commands(),
    )?;

    run_se_json(
        env.root,
        env.home,
        env.repo,
        Some(env.bin),
        &["init", "--name", "demo", "--preset", "locked"],
    )?;
    let config_path = env.home.join("config.toml");
    let mut parsed: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(&config_path)?)?;
    parsed.profiles.insert(
        "full".into(),
        se_config::config_policy::Profile {
            sandbox: se_config::config_policy::Sandbox::WorkspaceWrite,
            network: false,
            approval: None,
            bypass: false,
            git_write: false,
            preset: Some(se_config::config_policy::Preset::Full),
        },
    );
    let mut cfg = toml::to_string_pretty(&parsed)?;
    cfg.push_str(&format!(
        "\n[harnesses.parent-locked]\ncommand = {parent_locked:?}\ndriver = \"acp-stdio\"\npermissions = {{ locked = {{}}, default = {{}}, full = {{}} }}\n\n[harnesses.parent-default]\ncommand = {parent_default:?}\ndriver = \"acp-stdio\"\npermissions = {{ locked = {{}}, default = {{}}, full = {{}} }}\n\n[harnesses.worker]\ncommand = {worker:?}\ndriver = \"acp-stdio\"\npermissions = {{ locked = {{}}, default = {{}}, full = {{}} }}\n\n[delegation]\nallow = [\n  {{ provider = \"acp\", profile = \"locked\" }},\n  {{ provider = \"acp\", profile = \"default\" }},\n  {{ provider = \"acp\", profile = \"full\" }}\n]\n",
        parent_locked = parent_locked.display().to_string(),
        parent_default = parent_default.display().to_string(),
        worker = worker.display().to_string(),
    ));
    fs::write(&config_path, cfg)?;
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))?;
    Ok(config_path)
}

fn assert_probe_refused(probe: &Value, parent_preset: &str, label: &str) {
    assert_ne!(probe["returncode"], 0, "{label} must refuse: {probe:?}");
    let combined = format!(
        "{}{}",
        probe["stdout"].as_str().unwrap_or_default(),
        probe["stderr"].as_str().unwrap_or_default()
    );
    assert!(
        combined.contains("cannot use preset") && combined.contains(parent_preset),
        "{label} failed for unexpected reason: {combined}"
    );
}

#[test]
fn real_binary_enforces_delegation_preset_ceiling_and_allows_owner_full() -> Check {
    let root = TempRoot::new("delegation-preset-ceiling")?;
    let (home, repo, bin) = (
        root.path().join("home"),
        root.path().join("repo"),
        root.path().join("bin"),
    );
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(&bin)?;
    let env = EnvPaths {
        root: root.path(),
        home: &home,
        repo: &repo,
        bin: &bin,
    };

    let locked_results_file = root.path().join("locked-results.json");
    let default_results_file = root.path().join("default-results.json");
    let config_path = configure_test_home(&env, &locked_results_file, &default_results_file)?;

    run_se_json(env.root, env.home, env.repo, Some(env.bin), &["up"])?;
    let owner_full = run_se_json(
        env.root,
        env.home,
        env.repo,
        Some(env.bin),
        &[
            "delegate",
            "--harness",
            "worker",
            "--profile",
            "full",
            "--task",
            "owner full check",
        ],
    )?;
    assert_eq!(owner_full["profile"], "full");

    let locked_results = run_parent_probes(
        &env,
        "lead-locked",
        "parent-locked",
        "locked",
        &locked_results_file,
    )?;
    assert_eq!(locked_results.len(), 5, "results={locked_results:?}");
    for idx in [0, 1, 2, 4] {
        assert_probe_refused(
            &locked_results[idx],
            "locked",
            &format!("locked probe {idx}"),
        );
    }
    assert_eq!(
        locked_results[3]["returncode"], 0,
        "locked -> locked must succeed: {:?}",
        locked_results[3]
    );
    let cfg_after = fs::read_to_string(&config_path)?;
    assert!(
        !cfg_after.contains("[harnesses.opencode]"),
        "unauthorized preset escalation mutated config.toml:\n{cfg_after}"
    );

    let default_results = run_parent_probes(
        &env,
        "lead-default",
        "parent-default",
        "default",
        &default_results_file,
    )?;
    assert_eq!(default_results.len(), 4, "results={default_results:?}");
    for idx in [0, 1] {
        assert_probe_refused(
            &default_results[idx],
            "default",
            &format!("default probe {idx}"),
        );
    }
    for idx in [2, 3] {
        assert_eq!(
            default_results[idx]["returncode"], 0,
            "default probe {idx} must succeed: {:?}",
            default_results[idx]
        );
    }

    down(&env)?;
    Ok(())
}
