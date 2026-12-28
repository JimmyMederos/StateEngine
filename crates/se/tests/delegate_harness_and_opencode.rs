//! Real-binary end-to-end verification for:
//! - Owner-initiated `se delegate --harness opencode` when `opencode` is installed
//!   but not yet in `config.toml` (parity with `se agent add --harness opencode`).
//! - Agent-initiated `delegate.start` with an un-initialized catalog harness (`opencode`):
//!   refused when unauthorized without mutating `config.toml`, accepted when `can-create`
//!   and `[delegation].allow` permit it without escalating `providers.acp.profile`.
//! - OpenCode delegation writes zero files inside the workspace git repository.
//! - `se harness list` never prints duplicate `[configured, configured]`.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::{
    collections::BTreeSet,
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
        let _ = Command::new(env!("CARGO_BIN_EXE_se"))
            .args(["--home", &self.0.join("home").display().to_string(), "down"])
            .output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_se_with_path(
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

fn run_se_json_with_path(
    home: &Path,
    cwd: &Path,
    extra_bin: Option<&Path>,
    args: &[&str],
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut full = args.to_vec();
    full.push("--json");
    let (ok, stdout, stderr) = run_se_with_path(home, cwd, extra_bin, &full)?;
    if !ok {
        return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
    }
    Ok(serde_json::from_str(&stdout)?)
}

fn init_git_repo(repo: &Path) -> Check {
    fs::create_dir_all(repo)?;
    let run = |args: &[&str]| -> Check {
        let out = Command::new("git").current_dir(repo).args(args).output()?;
        if !out.status.success() {
            return Err(format!(
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(())
    };
    run(&["init", "-q"])?;
    run(&["config", "user.name", "Test User"])?;
    run(&["config", "user.email", "test@example.invalid"])?;
    fs::write(repo.join("README.md"), "# demo\n")?;
    run(&["add", "README.md"])?;
    run(&["commit", "-q", "-m", "init"])?;
    Ok(())
}

fn repo_worktree_entries(repo: &Path) -> Result<BTreeSet<PathBuf>, Box<dyn std::error::Error>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeSet<PathBuf>) -> std::io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            if rel
                .components()
                .next()
                .is_some_and(|c| c.as_os_str() == ".git")
            {
                continue;
            }
            out.insert(rel.to_path_buf());
            if entry.file_type()?.is_dir() {
                walk(base, &path, out)?;
            }
        }
        Ok(())
    }
    let mut entries = BTreeSet::new();
    walk(repo, repo, &mut entries)?;
    Ok(entries)
}

fn git_status_porcelain(repo: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .current_dir(repo)
        .args(["status", "--porcelain"])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn write_acp_opencode_stub(dir: &Path, startup: &str) -> Check {
    let script = dir.join("opencode");
    let body = r#"#!/usr/bin/env python3
import json, sys, time
# startup

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": 1,
                "agentCapabilities": {"loadSession": False},
                "agentInfo": {"name": "opencode-stub", "version": "0.1.0"},
            },
        }
        print(json.dumps(resp), flush=True)
    elif method == "session/new":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "oc-stub-sess-1"}}
        print(json.dumps(resp), flush=True)
    elif method == "session/prompt":
        notif = {
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "oc-stub-sess-1",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "opencode stub completed"},
                },
            },
        }
        print(json.dumps(notif), flush=True)
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}}
        print(json.dumps(resp), flush=True)
    elif mid is not None:
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}), flush=True)
"#;
    fs::write(&script, body.replace("# startup", startup))?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn write_parent_delegator_stub(
    dir: &Path,
    name: &str,
    se_bin: &Path,
    result_file: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let script = dir.join(name);
    let body = format!(
        r#"#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path

SE_BIN = {se_bin:?}
RESULT_FILE = Path({result_file:?})

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{
                "protocolVersion": 1,
                "agentCapabilities": {{"loadSession": False}},
                "agentInfo": {{"name": "parent-stub", "version": "0.1.0"}},
            }},
        }}
        print(json.dumps(resp), flush=True)
    elif method == "session/new":
        resp = {{"jsonrpc": "2.0", "id": mid, "result": {{"sessionId": "parent-sess-1"}}}}
        print(json.dumps(resp), flush=True)
    elif method == "session/prompt":
        proc = subprocess.run(
            [
                SE_BIN,
                "--home",
                os.environ["SE_HOME"],
                "delegate",
                "--harness",
                "opencode",
                "--task",
                "agent delegated opencode task",
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        RESULT_FILE.write_text(
            json.dumps({{
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
            }})
        )
        notif = {{
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {{
                "sessionId": "parent-sess-1",
                "update": {{
                    "sessionUpdate": "agent_message_chunk",
                    "content": {{"type": "text", "text": "parent delegation step done"}},
                }},
            }},
        }}
        print(json.dumps(notif), flush=True)
        resp = {{"jsonrpc": "2.0", "id": mid, "result": {{"stopReason": "end_turn"}}}}
        print(json.dumps(resp), flush=True)
    elif mid is not None:
        print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{}}}}), flush=True)
"#,
        se_bin = se_bin.display().to_string(),
        result_file = result_file.display().to_string(),
    );
    fs::write(&script, body)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    Ok(script)
}

fn wait_for_file(path: &Path, timeout: Duration) -> Result<Value, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(text) = fs::read_to_string(path)
            && let Ok(val) = serde_json::from_str::<Value>(&text)
        {
            return Ok(val);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {}", path.display()).into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_temp_agent_retired(
    home: &Path,
    repo: &Path,
    extra_bin: &Path,
    agent_id: &str,
    timeout: Duration,
) -> Check {
    let deadline = Instant::now() + timeout;
    loop {
        let listed = run_se_json_with_path(
            home,
            repo,
            Some(extra_bin),
            &["agent", "list", "--include-temp"],
        )?;
        let retired = listed["items"].as_array().is_some_and(|items| {
            items
                .iter()
                .any(|a| a["id"] == agent_id && a["retired"] == true)
        });
        if retired {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {agent_id} retirement: {listed}").into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn delegate_with_startup(startup: &str, succeeds: bool) -> Check {
    let root = TempRoot::new("delegate-startup")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    fs::create_dir_all(&bin)?;
    init_git_repo(&repo)?;
    write_acp_opencode_stub(&bin, startup)?;
    run_se_json_with_path(&home, &repo, Some(&bin), &["init", "--name", "demo"])?;
    run_se_json_with_path(&home, &repo, Some(&bin), &["up"])?;
    let started = Instant::now();
    let (ok, stdout, stderr) = run_se_with_path(
        &home,
        &repo,
        Some(&bin),
        &[
            "delegate",
            "--harness",
            "opencode",
            "--task",
            "test readiness",
            "--json",
        ],
    )?;
    let elapsed = started.elapsed();
    assert_eq!(ok, succeeds, "{elapsed:?}: {stdout} {stderr}");
    if succeeds {
        let reply: Value = serde_json::from_str(&stdout)?;
        assert!(reply["session_id"].is_string(), "{reply}");
        assert!(elapsed >= Duration::from_secs(31));
    } else {
        assert!(
            elapsed < Duration::from_secs(12),
            "{elapsed:?}: {stdout} {stderr}"
        );
        let failure: Value = serde_json::from_str(if stdout.trim().is_empty() {
            &stderr
        } else {
            &stdout
        })?;
        assert_eq!(failure["committed"], "yes", "{failure}");
    }
    Ok(())
}

#[test]
fn delegate_startup_outlasts_an_ordinary_ipc_call() -> Check {
    delegate_with_startup("time.sleep(31)", true)
}

#[test]
fn delegate_startup_observes_immediate_provider_exit() -> Check {
    delegate_with_startup("sys.exit(17)", false)
}

#[test]
fn owner_delegate_uninitialized_opencode_succeeds_and_writes_zero_repo_files() -> Check {
    let root = TempRoot::new("owner-delegate-opencode")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    fs::create_dir_all(&bin)?;
    init_git_repo(&repo)?;
    write_acp_opencode_stub(&bin, "")?;

    let before_entries = repo_worktree_entries(&repo)?;
    assert_eq!(git_status_porcelain(&repo)?, "");

    let _init = run_se_json_with_path(&home, &repo, Some(&bin), &["init", "--name", "demo"])?;
    let _up = run_se_json_with_path(&home, &repo, Some(&bin), &["up"])?;
    let host_pid =
        run_se_json_with_path(&home, &repo, Some(&bin), &["status"])?["runtime"]["process"]["pid"]
            .as_u64()
            .ok_or("missing host pid")?;

    let config_path = home.join("config.toml");
    let initial_cfg = fs::read_to_string(&config_path).unwrap_or_default();
    assert!(
        !initial_cfg.contains("[harnesses.opencode]"),
        "opencode should not be preconfigured yet: {initial_cfg}"
    );

    let delegated = run_se_json_with_path(
        &home,
        &repo,
        Some(&bin),
        &["delegate", "--harness", "opencode", "--task", "smoke check"],
    )?;
    let agent_id = delegated["agent_id"]
        .as_str()
        .ok_or_else(|| format!("missing delegated agent id: {delegated}"))?;
    assert_eq!(delegated["provider"], "acp", "{delegated}");

    wait_for_temp_agent_retired(&home, &repo, &bin, agent_id, Duration::from_secs(20))?;

    let status_after = run_se_json_with_path(&home, &repo, Some(&bin), &["status"])?;
    assert_eq!(
        status_after["runtime"]["process"]["pid"].as_u64(),
        Some(host_pid)
    );

    let (ok_list, human_list, stderr_list) =
        run_se_with_path(&home, &repo, Some(&bin), &["harness", "list"])?;
    assert!(ok_list, "harness list failed: {stderr_list}");
    assert!(
        human_list.contains("opencode (OpenCode) — [configured] available"),
        "expected single [configured] tag:\n{human_list}"
    );
    assert!(
        !human_list.contains("[configured, configured]"),
        "duplicate configured tag appeared:\n{human_list}"
    );

    let after_entries = repo_worktree_entries(&repo)?;
    assert_eq!(
        before_entries, after_entries,
        "OpenCode delegation created files inside the workspace repo!"
    );
    assert!(
        !repo.join(".stateengine").exists(),
        ".stateengine directory must never be created inside the user's repo"
    );
    assert_eq!(git_status_porcelain(&repo)?, "");
    Ok(())
}

struct ParentFixture {
    home: PathBuf,
    repo: PathBuf,
    bin: PathBuf,
    result_file: PathBuf,
    before_entries: BTreeSet<PathBuf>,
}

fn setup_parent_delegator(
    root: &TempRoot,
    allow_entry: &str,
) -> Result<ParentFixture, Box<dyn std::error::Error>> {
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    fs::create_dir_all(&bin)?;
    init_git_repo(&repo)?;
    write_acp_opencode_stub(&bin, "")?;

    let result_file = root.path().join("agent-delegate-result.json");
    let se_bin = PathBuf::from(env!("CARGO_BIN_EXE_se"));
    let parent_stub = write_parent_delegator_stub(&bin, "parent-acp", &se_bin, &result_file)?;

    let before_entries = repo_worktree_entries(&repo)?;
    let _init = run_se_json_with_path(&home, &repo, Some(&bin), &["init", "--name", "demo"])?;
    let _added = run_se_json_with_path(
        &home,
        &repo,
        Some(&bin),
        &[
            "harness",
            "add",
            "parent-acp",
            "--command",
            &parent_stub.display().to_string(),
        ],
    )?;
    let _agent = run_se_json_with_path(
        &home,
        &repo,
        Some(&bin),
        &["agent", "add", "alice", "--harness", "parent-acp"],
    )?;

    let config_path = home.join("config.toml");
    let mut cfg = fs::read_to_string(&config_path)?;
    cfg.push_str(&format!("\n[delegation]\nallow = [{allow_entry:?}]\n"));
    fs::write(&config_path, &cfg)?;
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))?;

    let _grant = run_se_json_with_path(
        &home,
        &repo,
        Some(&bin),
        &["config", "set", "agent.alice.can-create", "true"],
    )?;
    let _up = run_se_json_with_path(&home, &repo, Some(&bin), &["up"])?;
    Ok(ParentFixture {
        home,
        repo,
        bin,
        result_file,
        before_entries,
    })
}

#[test]
fn agent_delegate_uninitialized_opencode_enforces_allowlist_and_works_when_allowed() -> Check {
    let root = TempRoot::new("agent-delegate-opencode")?;
    let ParentFixture {
        home,
        repo,
        bin,
        result_file,
        before_entries,
    } = setup_parent_delegator(&root, "claude")?;
    let config_path = home.join("config.toml");

    let _launch1 = run_se_json_with_path(
        &home,
        &repo,
        Some(&bin),
        &[
            "launch",
            "alice",
            "--detach",
            "--task",
            "try unauthorized delegate",
        ],
    )?;
    let res1 = wait_for_file(&result_file, Duration::from_secs(20))?;
    assert_ne!(
        res1["returncode"].as_i64(),
        Some(0),
        "unauthorized agent delegation must fail: {res1}"
    );
    let combined1 = format!(
        "{}\n{}",
        res1["stdout"].as_str().unwrap_or(""),
        res1["stderr"].as_str().unwrap_or("")
    );
    assert!(
        combined1.contains("allow") || combined1.contains("delegation"),
        "refusal should cite delegation allowlist, not setup hint: {combined1}"
    );
    let cfg_after_refusal = fs::read_to_string(&config_path)?;
    assert!(
        !cfg_after_refusal.contains("[harnesses.opencode]"),
        "unauthorized agent must never cause config.toml writes: {cfg_after_refusal}"
    );

    let _ = run_se_with_path(&home, &repo, Some(&bin), &["down"])?;
    fs::remove_file(&result_file)?;
    let updated_cfg = cfg_after_refusal.replace("allow = [\"claude\"]", "allow = [\"opencode\"]");
    fs::write(&config_path, &updated_cfg)?;
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))?;
    let _up2 = run_se_json_with_path(&home, &repo, Some(&bin), &["up"])?;

    let _launch2 = run_se_json_with_path(
        &home,
        &repo,
        Some(&bin),
        &[
            "launch",
            "alice",
            "--detach",
            "--task",
            "try authorized delegate",
        ],
    )?;
    let res2 = wait_for_file(&result_file, Duration::from_secs(20))?;
    assert_eq!(
        res2["returncode"].as_i64(),
        Some(0),
        "authorized agent delegation to opencode should succeed: {res2}"
    );
    let child_reply: Value = serde_json::from_str(res2["stdout"].as_str().unwrap_or(""))?;
    let child_id = child_reply["agent_id"]
        .as_str()
        .ok_or_else(|| format!("missing child agent id: {child_reply}"))?;
    wait_for_temp_agent_retired(&home, &repo, &bin, child_id, Duration::from_secs(20))?;

    let cfg_after_ok = fs::read_to_string(&config_path)?;
    assert!(
        cfg_after_ok.contains("[harnesses.opencode]"),
        "opencode harness should now be configured: {cfg_after_ok}"
    );
    assert!(
        !cfg_after_ok.contains("approval = \"never\""),
        "agent delegation must not escalate approval to never: {cfg_after_ok}"
    );

    let after_entries = repo_worktree_entries(&repo)?;
    assert_eq!(
        before_entries, after_entries,
        "agent OpenCode delegation created files inside the workspace repo!"
    );
    assert_eq!(git_status_porcelain(&repo)?, "");
    Ok(())
}

fn write_acp_quota_stub(dir: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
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
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": 1,
                "agentCapabilities": {"loadSession": False},
                "agentInfo": {"name": "quota-stub", "version": "0.1.0"},
            },
        }
        print(json.dumps(resp), flush=True)
    elif method == "session/new":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "quota-stub-sess-1"}}
        print(json.dumps(resp), flush=True)
    elif method == "session/prompt":
        print("API error: RESOURCE_EXHAUSTED quota exceeded", file=sys.stderr, flush=True)
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}}
        print(json.dumps(resp), flush=True)
"#;
    fs::write(&script, body)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    Ok(script)
}

#[test]
fn one_shot_acp_delegate_settles_and_notifies_owner_after_quota_failure() -> Check {
    let root = TempRoot::new("quota-oneshot")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let fake_bin = root.path().join("bin");
    fs::create_dir_all(&fake_bin)?;
    init_git_repo(&repo)?;
    let _opencode = write_acp_quota_stub(&fake_bin, "opencode")?;

    let (ok, stdout, stderr) = run_se_with_path(
        &home,
        &repo,
        Some(&fake_bin),
        &["init", "--harness", "opencode"],
    )?;
    assert!(ok, "init failed:\nstdout={stdout}\nstderr={stderr}");

    let (ok, stdout, stderr) = run_se_with_path(&home, &repo, Some(&fake_bin), &["up"])?;
    assert!(ok, "se up failed:\nstdout={stdout}\nstderr={stderr}");

    let delegated = run_se_json_with_path(
        &home,
        &repo,
        Some(&fake_bin),
        &[
            "delegate",
            "--harness",
            "opencode",
            "--task",
            "Trigger quota failure on turn 1",
        ],
    )?;
    let agent_name = delegated
        .pointer("/name")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing delegate agent name: {delegated}"))?
        .to_owned();

    // Must settle and retire automatically (not hang waiting on stdin) and notify owner.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut noticed = false;
    while Instant::now() < deadline {
        let inbox = run_se_json_with_path(&home, &repo, Some(&fake_bin), &["msg", "inbox"])?;
        let text = inbox.to_string();
        if text.contains(&agent_name) {
            noticed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    assert!(
        noticed,
        "one-shot ACP delegate failed on quota without settling and notifying owner ({agent_name})"
    );
    Ok(())
}
