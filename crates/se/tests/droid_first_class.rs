//! End-to-end CLI tests for first-class Factory Droid (`droid`) support:
//! - `se init --harness droid --preset default --model auto`
//! - launches `droid acp` with `FACTORY_DROID_AUTO_UPDATE_ENABLED=false`
//! - authenticates non-interactively via `factory-api-key` when `FACTORY_API_KEY` is forwarded
//! - resets `auto-medium` / `auto-high` to `normal` on open and `session/load`
//! - applies model via `session/set_model` and `reasoning_effort` via `session/set_config_option`
//! - routes outside-workspace edits to Owner approval (`se approve`) and resumes cleanly
//! - `se init --harness droid --preset locked` fails closed
//! - unauthenticated `-32000` surfaces Droid login remedy gated on forwarded `FACTORY_API_KEY`
//! - `[delegation].allow = ["droid"]` shorthand resolves cleanly to ACP
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use se_config::config_policy::ConfigFile;
use se_types::Provider;
#[cfg(target_os = "linux")]
use serde_json::Value;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

type Check = Result<(), Box<dyn std::error::Error>>;

#[cfg(target_os = "linux")]
struct TempRoot(PathBuf);

#[cfg(target_os = "linux")]
impl TempRoot {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "se-droid-e2e-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(target_os = "linux")]
impl Drop for TempRoot {
    fn drop(&mut self) {
        let home = self.0.join("home");
        if home.exists() {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
            provider_home::for_state(&mut cmd, &home);
            let _ = cmd
                .env_remove("SE_SESSION")
                .env_remove("SE_HOME")
                .arg("--home")
                .arg(&home)
                .arg("down")
                .output();
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
const FAKE_DROID: &str = r#"#!/usr/bin/env python3
import json, os, sys

trace_path = os.environ.get("TEST_DROID_TRACE", "")
hist_path = os.environ.get("TEST_DROID_HISTORY", "")
outside = os.environ.get("TEST_DROID_OUTSIDE_FILE", "/tmp/droid-outside.txt")
require_auth_rpc = os.environ.get("TEST_DROID_REQUIRE_AUTH_RPC") == "1"

mode = "auto-medium"
model = "claude-opus-5-5"
effort = "medium"
authed = False
perm_id = 600

def record(kind, payload):
    if not trace_path:
        return
    with open(trace_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"kind": kind, "payload": payload}) + "\n")

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def modes_obj():
    return {
        "currentModeId": mode,
        "availableModes": [
            {"id": "normal", "name": "Auto (Off)"},
            {"id": "spec", "name": "Spec"},
            {"id": "auto-low", "name": "Auto (Low)"},
            {"id": "auto-medium", "name": "Auto (Medium)"},
            {"id": "auto-high", "name": "Auto (High)"},
        ],
    }

def config_opts():
    return [
        {
            "id": "autonomy_level",
            "name": "Autonomy Level",
            "category": "mode",
            "type": "select",
            "currentValue": mode,
            "options": [
                {"value": "normal", "name": "Auto (Off)"},
                {"value": "spec", "name": "Spec"},
                {"value": "auto-low", "name": "Auto (Low)"},
                {"value": "auto-medium", "name": "Auto (Medium)"},
                {"value": "auto-high", "name": "Auto (High)"},
            ],
        },
        {
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": model,
            "options": [
                {"value": "auto", "name": "Auto Model"},
                {"value": "claude-opus-5-5", "name": "Opus 5.5"},
            ],
        },
        {
            "id": "reasoning_effort",
            "name": "Reasoning Effort",
            "category": "thought_level",
            "type": "select",
            "currentValue": effort,
            "options": [
                {"value": "low", "name": "Low"},
                {"value": "medium", "name": "Medium"},
                {"value": "high", "name": "High"},
                {"value": "max", "name": "Max"},
            ],
        },
    ]

record("startup", {
    "argv": sys.argv[1:],
    "auto_update_env": os.environ.get("FACTORY_DROID_AUTO_UPDATE_ENABLED"),
    "has_api_key": bool(os.environ.get("FACTORY_API_KEY")),
    "require_folder_trust_env": os.environ.get("FACTORY_REQUIRE_FOLDER_TRUST"),
})

def ask_permission(sid, tool_call):
    global perm_id
    perm_id += 1
    pid = perm_id
    send({
        "jsonrpc": "2.0",
        "id": pid,
        "method": "session/request_permission",
        "params": {
            "sessionId": sid,
            "toolCall": tool_call,
            "options": [
                {"optionId": "allow_once", "kind": "allow_once", "name": "Allow once"},
                {"optionId": "reject_once", "kind": "reject_once", "name": "Deny"},
            ],
        },
    })
    while True:
        raw = sys.stdin.readline()
        if not raw:
            break
        raw = raw.strip()
        if not raw:
            continue
        msg = json.loads(raw)
        if msg.get("id") == pid:
            return msg.get("result", {}).get("outcome", {}).get("optionId")
    return None

cwd_bound = ""
while True:
    raw = sys.stdin.readline()
    if not raw:
        break
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    rid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": 1,
                "agentInfo": {"name": "@factory/cli", "title": "Factory Droid", "version": "1.37.0"},
                "agentCapabilities": {
                    "loadSession": True,
                    "mcpCapabilities": {"http": True, "sse": True},
                },
                "authMethods": [
                    {"id": "device-pairing", "name": "Device Pairing"},
                    {"id": "factory-api-key", "name": "Factory API Key"},
                ],
            },
        })
    elif method == "authenticate":
        mid = params.get("methodId")
        record("authenticate", {"methodId": mid})
        if mid == "factory-api-key" and os.environ.get("FACTORY_API_KEY"):
            authed = True
            send({"jsonrpc": "2.0", "id": rid, "result": {}})
        else:
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "Authentication required"}})
    elif method == "session/new":
        cwd_bound = params.get("cwd", "")
        if not os.environ.get("FACTORY_API_KEY") or (require_auth_rpc and not authed):
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "Authentication required: set FACTORY_API_KEY"}})
            continue
        servers = [s for s in (params.get("mcpServers") or []) if isinstance(s, dict)]
        record("session/new", {
            "mcp_servers": [
                {
                    "name": s.get("name"),
                    "type": s.get("type"),
                    "has_auth_header": any(
                        isinstance(h, dict) and str(h.get("name", "")).lower() == "authorization" and bool(h.get("value"))
                        for h in (s.get("headers") or [])
                    ),
                }
                for s in servers
            ],
        })
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "sessionId": "droid-session-1",
                "modes": modes_obj(),
                "configOptions": config_opts(),
            },
        })
    elif method == "session/load":
        cwd_bound = params.get("cwd", "")
        sid = params.get("sessionId")
        if not isinstance(sid, str) or not sid:
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid params: missing sessionId"}})
            continue
        if not os.environ.get("FACTORY_API_KEY") or (require_auth_rpc and not authed):
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "Authentication required: set FACTORY_API_KEY"}})
            continue
        servers = [s for s in (params.get("mcpServers") or []) if isinstance(s, dict)]
        record("session/load", {
            "sessionId": sid,
            "mcp_servers": [
                {
                    "name": s.get("name"),
                    "type": s.get("type"),
                    "has_auth_header": any(
                        isinstance(h, dict) and str(h.get("name", "")).lower() == "authorization" and bool(h.get("value"))
                        for h in (s.get("headers") or [])
                    ),
                }
                for s in servers
            ],
        })
        mode = "auto-high"
        saved = []
        if hist_path and os.path.exists(hist_path):
            with open(hist_path, "r", encoding="utf-8") as fh:
                saved = json.load(fh)
        for role, text in saved:
            upd = "user_message_chunk" if role == "user" else "agent_message_chunk"
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {"sessionId": sid, "update": {"sessionUpdate": upd, "content": {"type": "text", "text": text}}},
            })
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {"modes": modes_obj(), "configOptions": config_opts()},
        })
    elif method == "session/set_mode":
        mode = params.get("modeId", mode)
        record("session/set_mode", {"modeId": mode})
        send({"jsonrpc": "2.0", "id": rid, "result": {}})
    elif method == "session/set_model":
        model = params.get("modelId", model)
        record("session/set_model", {"modelId": model})
        send({"jsonrpc": "2.0", "id": rid, "result": {}})
    elif method == "session/set_config_option":
        cid = params.get("configId")
        val = params.get("value")
        if cid == "reasoning_effort":
            effort = val
        elif cid == "model":
            model = val
        elif cid == "autonomy_level":
            mode = val
        record("session/set_config_option", {"configId": cid, "value": val})
        send({"jsonrpc": "2.0", "id": rid, "result": {"configOptions": config_opts()}})
    elif method == "session/prompt":
        sid = params.get("sessionId", "droid-session-1")
        prompt_text = " ".join(b.get("text", "") for b in params.get("prompt", []) if b.get("type") == "text")
        if "approve-outside" in prompt_text:
            in_ws = os.path.join(cwd_bound, "inside.txt")
            o1 = ask_permission(sid, {"toolCallId": "tc-in", "kind": "edit", "title": "Edit inside.txt", "locations": [{"path": in_ws}]})
            o2 = ask_permission(sid, {"toolCallId": "tc-out", "kind": "edit", "title": "Edit outside.txt", "locations": [{"path": outside}]})
            record("perm_outcomes", {"inside": o1, "outside": o2})
            reply = f"perms:{o1},{o2}"
        else:
            reply = f"resumed:{mode}:{model}:{effort}"
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"sessionId": sid, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply}}},
        })
        if hist_path:
            saved = []
            if os.path.exists(hist_path):
                with open(hist_path, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
            saved.append(["user", prompt_text])
            saved.append(["assistant", reply])
            with open(hist_path, "w", encoding="utf-8") as fh:
                json.dump(saved, fh)
        send({"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}})
"#;

#[cfg(target_os = "linux")]
fn install_fake_droid(bin_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(bin_dir)?;
    let path = bin_dir.join("droid");
    fs::write(&path, FAKE_DROID)?;
    let mut perms = fs::metadata(&path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms)?;
    Ok(path)
}

#[cfg(target_os = "linux")]
fn init_git_repo(repo: &Path) -> Check {
    fs::create_dir_all(repo)?;
    for args in [
        &["init", "-q"][..],
        &["config", "user.name", "Test"],
        &["config", "user.email", "test@example.com"],
    ] {
        let out = Command::new("git").current_dir(repo).args(args).output()?;
        if !out.status.success() {
            return Err(format!("git {:?} failed", args).into());
        }
    }
    fs::write(repo.join("README.md"), "# test\n")?;
    for args in [&["add", "README.md"][..], &["commit", "-q", "-m", "init"]] {
        let out = Command::new("git").current_dir(repo).args(args).output()?;
        if !out.status.success() {
            return Err(format!("git {:?} failed", args).into());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_se(
    home: &Path,
    repo: &Path,
    bin_dir: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let base_path = std::env::var("PATH").unwrap_or_default();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    provider_home::for_state(&mut cmd, home);
    cmd.current_dir(repo)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env_remove("FACTORY_API_KEY")
        .env("PATH", format!("{}:{base_path}", bin_dir.display()));
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.arg("--home").arg(home).args(args);
    let out = cmd.output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn wait_for_pending_approval(
    home: &Path,
    repo: &Path,
    bin_dir: &Path,
    extra_env: &[(&str, &str)],
) -> Result<Value, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (ok, stdout, _) = run_se(home, repo, bin_dir, extra_env, &["approve", "--json"])?;
        if ok
            && let Ok(val) = serde_json::from_str::<Value>(&stdout)
            && let Some(entry) = val.pointer("/approvals/0")
            && entry.get("approval_id").and_then(Value::as_str).is_some()
        {
            return Ok(entry.clone());
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for pending approval; last: {stdout}").into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(target_os = "linux")]
fn wait_for_history_contains(
    home: &Path,
    repo: &Path,
    bin_dir: &Path,
    extra_env: &[(&str, &str)],
    needle: &str,
) -> Check {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (ok, stdout, _) = run_se(
            home,
            repo,
            bin_dir,
            extra_env,
            &["history", "--agent", "main", "--json"],
        )?;
        if ok && stdout.contains(needle) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for history {needle:?}; last: {stdout}").into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn droid_locked_preset_refuses_fail_closed() -> Check {
    let root = TempRoot::new("locked")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    init_git_repo(&repo)?;
    install_fake_droid(&bin)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[],
        &["init", "--harness", "droid", "--preset", "locked"],
    )?;
    assert!(!ok, "droid locked preset must fail closed");
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("locked") && combined.contains("droid"),
        "expected locked refusal naming droid, got: {combined}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn assert_droid_trace(trace: &Path) -> Check {
    let events: Vec<Value> = fs::read_to_string(trace)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let startup = events
        .iter()
        .find(|e| e["kind"] == "startup")
        .ok_or("missing startup event")?;
    assert_eq!(startup["payload"]["argv"], serde_json::json!(["acp"]));
    assert_eq!(startup["payload"]["auto_update_env"], "false");
    assert_eq!(startup["payload"]["has_api_key"], true);
    assert_eq!(startup["payload"]["require_folder_trust_env"], "1");
    let auths: Vec<&str> = events
        .iter()
        .filter(|e| e["kind"] == "authenticate")
        .filter_map(|e| e["payload"]["methodId"].as_str())
        .collect();
    assert_eq!(auths, vec!["factory-api-key", "factory-api-key"]);
    let new_ev = events
        .iter()
        .find(|e| e["kind"] == "session/new")
        .ok_or("missing session/new event")?;
    let has_http_se = |ev: &Value| {
        ev["payload"]["mcp_servers"].as_array().is_some_and(|arr| {
            arr.iter().any(|s| {
                s["name"]
                    .as_str()
                    .and_then(|n| n.strip_prefix("stateengine_"))
                    .is_some_and(|h| h.len() == 8 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                    && s["type"] == "http"
                    && s["has_auth_header"] == true
            })
        })
    };
    assert!(
        has_http_se(new_ev),
        "expected authenticated HTTP stateengine MCP on session/new: {new_ev}"
    );
    let load_ev = events
        .iter()
        .find(|e| e["kind"] == "session/load")
        .ok_or("missing session/load event on resume")?;
    assert_eq!(load_ev["payload"]["sessionId"], "droid-session-1");
    assert!(
        has_http_se(load_ev),
        "expected authenticated HTTP stateengine MCP on session/load: {load_ev}"
    );
    let modes: Vec<&str> = events
        .iter()
        .filter(|e| e["kind"] == "session/set_mode")
        .filter_map(|e| e["payload"]["modeId"].as_str())
        .collect();
    assert_eq!(modes, vec!["normal", "normal"]);
    let models: Vec<&str> = events
        .iter()
        .filter(|e| e["kind"] == "session/set_model")
        .filter_map(|e| e["payload"]["modelId"].as_str())
        .collect();
    assert_eq!(models, vec!["auto", "auto"]);
    let efforts: Vec<(&str, &str)> = events
        .iter()
        .filter(|e| e["kind"] == "session/set_config_option")
        .filter_map(|e| {
            Some((
                e["payload"]["configId"].as_str()?,
                e["payload"]["value"].as_str()?,
            ))
        })
        .collect();
    assert_eq!(
        efforts,
        vec![("reasoning_effort", "high"), ("reasoning_effort", "high")]
    );
    let perms = events
        .iter()
        .find(|e| e["kind"] == "perm_outcomes")
        .ok_or("missing perm_outcomes")?;
    assert_eq!(perms["payload"]["inside"], "allow_once");
    assert_eq!(perms["payload"]["outside"], "allow_once");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn droid_first_class_init_launch_model_reasoning_approve_and_resume() -> Check {
    let root = TempRoot::new("e2e")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let trace = root.path().join("trace.jsonl");
    let hist = root.path().join("history.json");
    let outside = root.path().join("outside.txt");
    init_git_repo(&repo)?;
    install_fake_droid(&bin)?;
    let trace_s = trace.to_string_lossy().into_owned();
    let hist_s = hist.to_string_lossy().into_owned();
    let outside_s = outside.to_string_lossy().into_owned();
    let env = [
        ("TEST_DROID_TRACE", trace_s.as_str()),
        ("TEST_DROID_HISTORY", hist_s.as_str()),
        ("TEST_DROID_OUTSIDE_FILE", outside_s.as_str()),
        ("TEST_DROID_REQUIRE_AUTH_RPC", "1"),
        ("FACTORY_API_KEY", "fk-e2e-test"),
        ("FACTORY_REQUIRE_FOLDER_TRUST", "1"),
    ];
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &env,
        &[
            "init",
            "--harness",
            "droid",
            "--preset",
            "default",
            "--model",
            "auto",
        ],
    )?;
    assert!(ok, "init failed: {out}{err}");
    // Allow test-harness trace/fixture env vars through the saved droid descriptor.
    let cfg_path = home.join("config.toml");
    let cfg_raw = fs::read_to_string(&cfg_path)?;
    let extra = "\"FACTORY_SESSIONS_HOME\", \"TEST_DROID_TRACE\", \"TEST_DROID_HISTORY\", \"TEST_DROID_OUTSIDE_FILE\", \"TEST_DROID_REQUIRE_AUTH_RPC\"";
    let patched = cfg_raw.replacen("\"FACTORY_SESSIONS_HOME\"", extra, 1);
    assert_ne!(
        cfg_raw, patched,
        "expected FACTORY_SESSIONS_HOME in saved config.toml"
    );
    fs::write(&cfg_path, patched)?;
    let (ok, out, err) = run_se(&home, &repo, &bin, &env, &["down"])?;
    assert!(ok, "down failed: {out}{err}");
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &env,
        &["config", "set", "agent.main.reasoning_effort", "high"],
    )?;
    assert!(ok, "set reasoning_effort failed: {out}{err}");
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &env,
        &["launch", "main", "--task", "approve-outside", "--detach"],
    )?;
    assert!(ok, "launch failed: {out}{err}");
    let approval = wait_for_pending_approval(&home, &repo, &bin, &env)?;
    assert_eq!(approval.get("tool").and_then(Value::as_str), Some("edit"));
    let summary = approval
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        summary.contains(&outside_s),
        "expected pending approval summary to name outside path {outside_s:?}, got: {summary:?}"
    );
    let req_id = approval
        .get("approval_id")
        .and_then(Value::as_str)
        .ok_or("missing approval_id")?;
    let (ok, out, err) = run_se(&home, &repo, &bin, &env, &["approve", req_id])?;
    assert!(ok, "approve failed: {out}{err}");
    wait_for_history_contains(&home, &repo, &bin, &env, "perms:allow_once,allow_once")?;
    let (ok, out, err) = run_se(&home, &repo, &bin, &env, &["stop", "main"])?;
    assert!(ok, "stop failed: {out}{err}");
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &env,
        &[
            "launch",
            "main",
            "--resume",
            "--task",
            "after-resume",
            "--detach",
        ],
    )?;
    assert!(ok, "resume failed: {out}{err}");
    wait_for_history_contains(&home, &repo, &bin, &env, "resumed:normal:auto:high")?;
    assert_droid_trace(&trace)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn droid_unauthenticated_32000_surfaces_remedy_gated_on_forwarded_env() -> Check {
    let root = TempRoot::new("unauth")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    init_git_repo(&repo)?;
    install_fake_droid(&bin)?;
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &[],
        &["init", "--harness", "droid", "--preset", "default"],
    )?;
    assert!(ok, "init failed: {out}{err}");
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &[],
        &["launch", "main", "--task", "hello", "--detach"],
    )?;
    assert!(!ok, "unauthenticated droid launch must fail");
    let combined = format!("{out}{err}");
    assert!(
        combined.contains("`droid`") && combined.contains("FACTORY_API_KEY"),
        "expected droid login and FACTORY_API_KEY remedy, got: {combined}"
    );
    // Strip FACTORY_API_KEY from [harnesses.droid].environment and verify remedy omits it.
    let cfg_path = home.join("config.toml");
    let raw_cfg = fs::read_to_string(&cfg_path)?;
    let mut cfg: ConfigFile = toml::from_str(&raw_cfg)?;
    let droid_env = &mut cfg
        .harnesses
        .get_mut("droid")
        .ok_or("missing droid harness in config.toml")?
        .environment;
    let before = droid_env.len();
    droid_env.retain(|v| v != "FACTORY_API_KEY");
    assert_eq!(
        droid_env.len() + 1,
        before,
        "expected FACTORY_API_KEY in droid env"
    );
    assert!(
        droid_env.iter().any(|v| v == "FACTORY_API_BASE_URL"),
        "removing FACTORY_API_KEY must preserve other forwarded env vars"
    );
    let updated = toml::to_string(&cfg)?;
    fs::write(&cfg_path, updated)?;
    let (ok, out, err) = run_se(&home, &repo, &bin, &[], &["down"])?;
    assert!(ok, "down failed: {out}{err}");
    let (ok2, out2, err2) = run_se(
        &home,
        &repo,
        &bin,
        &[],
        &["launch", "main", "--task", "hello", "--detach"],
    )?;
    assert!(
        !ok2,
        "unauthenticated droid launch without key env must fail"
    );
    let combined2 = format!("{out2}{err2}");
    assert!(
        combined2.contains("`droid`") && !combined2.contains("FACTORY_API_KEY"),
        "expected droid login without FACTORY_API_KEY when unforwarded, got: {combined2}"
    );
    Ok(())
}

#[test]
fn droid_delegation_shorthand_resolves_to_acp() -> Check {
    let raw = r#"
version = 1

[delegation]
allow = ["droid"]
"#;
    let cfg: ConfigFile = toml::from_str(raw)?;
    assert!(
        cfg.delegation
            .is_allowed(Provider::Acp, Some("droid"), "default")
    );
    Ok(())
}
