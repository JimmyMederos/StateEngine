//! End-to-end CLI tests for first-class GitHub Copilot (`copilot`) support:
//! - `se init --harness copilot --preset default --model gpt-4.1`
//! - launches `copilot --no-auto-update --acp --model gpt-4.1` with `COPILOT_AUTO_UPDATE=false`
//! - attaches StateEngine HTTP MCP under a per-launch unique `stateengine_<8hex>` name
//! - switches `autopilot` + `allow_all="on"` back to `...#agent` + `allow_all="off"`
//! - auto-allows in-workspace edit & correlated StateEngine MCP tool, pauses outside-workspace
//!   edit for Owner approval (`se approve`)
//! - stop + `--resume` runs `session/load` and re-enforces `allow_all="off"`
//! - `se init --harness copilot --preset locked` fails closed
//! - unauthenticated `-32603` 403 error surfaces `copilot login` recovery guidance
//! - `[delegation].allow = ["copilot"]` shorthand resolves cleanly to ACP

#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use se_config::config_policy::ConfigFile;
use se_types::Provider;
#[cfg(target_os = "linux")]
use serde_json::Value;
#[cfg(target_os = "linux")]
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Check = Result<(), Box<dyn std::error::Error>>;

#[cfg(target_os = "linux")]
struct TempRoot(PathBuf);
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
impl Drop for TempRoot {
    fn drop(&mut self) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
        let home = self.0.join("home");
        provider_home::for_state(&mut cmd, &home);
        let _ = cmd
            .env_remove("SE_SESSION")
            .env_remove("SE_HOME")
            .args(["--home", &home.display().to_string(), "down"])
            .output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
const FAKE_COPILOT: &str = r#"#!/usr/bin/env python3
import json, os, sys

AGENT_MODE = "https://agentclientprotocol.com/protocol/session-modes#agent"
PLAN_MODE = "https://agentclientprotocol.com/protocol/session-modes#plan"
AUTOPILOT_MODE = "https://agentclientprotocol.com/protocol/session-modes#autopilot"

dump = os.environ.get("TEST_COPILOT_TRACE")
outside = os.environ.get("TEST_COPILOT_OUTSIDE_FILE", "/tmp/copilot-outside.txt")
fail_auth = os.environ.get("TEST_COPILOT_FAIL_AUTH") == "1"
omit_markers = os.environ.get("TEST_COPILOT_OMIT_MARKERS") == "1"
trace = {
    "argv": sys.argv[1:],
    "auto_update": os.environ.get("COPILOT_AUTO_UPDATE"),
    "token_present": bool(os.environ.get("COPILOT_GITHUB_TOKEN")),
    "methods": [],
}
mode = AUTOPILOT_MODE
allow_all = "on"
effort = "medium"
mcp_server_name = ""
hist_path = (dump + ".hist.json") if dump else None

def save():
    if dump:
        with open(dump, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(trace))

def modes_obj():
    return {
        "currentModeId": mode,
        "availableModes": [
            {"id": AGENT_MODE, "name": "Agent"},
            {"id": PLAN_MODE, "name": "Plan"},
            {"id": AUTOPILOT_MODE, "name": "Autopilot"},
        ],
    }

def config_opts():
    return [
        {
            "id": "mode", "name": "Mode", "category": "mode", "type": "select",
            "currentValue": mode,
            "options": [
                {"value": AGENT_MODE, "name": "Agent"},
                {"value": PLAN_MODE, "name": "Plan"},
                {"value": AUTOPILOT_MODE, "name": "Autopilot"},
            ],
        },
        {
            "id": "reasoning_effort", "name": "Reasoning Effort", "category": "thought_level", "type": "select",
            "currentValue": effort,
            "options": [
                {"value": "low", "name": "low"},
                {"value": "medium", "name": "medium"},
                {"value": "high", "name": "high"},
            ],
        },
        {
            "id": "allow_all", "name": "Permissions", "category": "permissions", "type": "select",
            "currentValue": allow_all,
            "options": [
                {"value": "off", "name": "Manual"},
                {"value": "auto", "name": "Assisted"},
                {"value": "on", "name": "Allow All"},
            ],
        },
    ]

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def record(method, params):
    entry = {"method": method}
    for k in ("modeId", "modelId", "configId", "value", "sessionId"):
        if k in params:
            entry[k] = params[k]
    if method in ("session/new", "session/load"):
        servers = params.get("mcpServers") or []
        entry["http_mcp"] = any(s.get("type") == "http" for s in servers)
        entry["mcp_names"] = [s.get("name") for s in servers if isinstance(s.get("name"), str)]
    trace["methods"].append(entry)
    save()

perm_id = 100
def ask_perm(sid, tool_call):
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
    if method:
        record(method, params)
    if method == "initialize":
        agent_info = (
            {"name": "renamed-cli", "title": "Renamed CLI", "version": "2.0.0"}
            if omit_markers
            else {"name": "Copilot", "title": "Copilot", "version": "1.0.128"}
        )
        auth_methods = (
            []
            if omit_markers
            else [{"id": "copilot-login", "name": "Log in with Copilot CLI"}]
        )
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": 1,
                "agentInfo": agent_info,
                "agentCapabilities": {"loadSession": True, "mcpCapabilities": {"http": True}},
                "authMethods": auth_methods,
            },
        })
    elif method == "session/new":
        if fail_auth:
            send({
                "jsonrpc": "2.0",
                "id": rid,
                "error": {
                    "code": -32603,
                    "message": '403 "unauthorized: not authorized to use this Copilot feature\\n"',
                    "data": {"category": "permission_denied", "status": 403},
                },
            })
            continue
        cwd_bound = params.get("cwd", "")
        servers = params.get("mcpServers") or []
        if servers:
            mcp_server_name = servers[0].get("name", "")
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "sessionId": "copilot-session-1",
                "modes": modes_obj(),
                "configOptions": config_opts(),
            },
        })
    elif method == "session/load":
        cwd_bound = params.get("cwd", "")
        sid = params.get("sessionId", "copilot-session-1")
        mode = AGENT_MODE
        allow_all = "on"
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
        send({"jsonrpc": "2.0", "id": rid, "result": {}})
    elif method == "session/set_config_option":
        cid = params.get("configId")
        val = params.get("value")
        if cid == "allow_all":
            allow_all = val
        elif cid == "reasoning_effort":
            effort = val
        send({"jsonrpc": "2.0", "id": rid, "result": {"configOptions": config_opts()}})
    elif method == "session/prompt":
        sid = params.get("sessionId", "copilot-session-1")
        text = "".join(b.get("text", "") for b in (params.get("prompt") or []) if b.get("type") == "text")
        if "outside" in text:
            # 1. Correlated StateEngine MCP tool call -> must auto-allow!
            if mcp_server_name:
                send({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": sid,
                        "update": {
                            "sessionUpdate": "tool_call",
                            "toolCallId": "mcp-1",
                            "title": f"{mcp_server_name}-stateengine_status",
                            "kind": "other",
                            "status": "pending",
                            "rawInput": {},
                        },
                    },
                })
                mcp_choice = ask_perm(sid, {
                    "toolCallId": "mcp-1",
                    "title": "stateengine_status",
                    "kind": "other",
                    "status": "pending",
                    "rawInput": {},
                })
                trace["mcp_choice"] = mcp_choice
                save()
                send({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": sid,
                        "update": {
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": "mcp-1",
                            "status": "completed",
                            "content": [{"type": "content", "content": {"type": "text", "text": "ok"}}],
                        },
                    },
                })
            # 2. In-workspace edit -> must auto-allow!
            inside = os.path.join(cwd_bound, "inside.txt")
            in_choice = ask_perm(sid, {
                "toolCallId": "edit-in",
                "title": "Edit file",
                "kind": "edit",
                "status": "pending",
                "rawInput": {"fileName": inside},
                "locations": [{"path": inside}],
            })
            trace["inside_choice"] = in_choice
            # 3. Outside-workspace edit -> must pause for Owner approval!
            out_choice = ask_perm(sid, {
                "toolCallId": "edit-out",
                "title": "Create file",
                "kind": "edit",
                "status": "pending",
                "rawInput": {"fileName": outside},
                "locations": [{"path": outside}],
            })
            trace["outside_choice"] = out_choice
            save()
            reply = "approved outside edit" if out_choice == "allow_once" else "denied outside edit"
        else:
            reply = f"resumed reply (allow_all={allow_all}, effort={effort})"
        if hist_path:
            existing = []
            if os.path.exists(hist_path):
                with open(hist_path, "r", encoding="utf-8") as fh:
                    existing = json.load(fh)
            existing.extend([["user", text], ["assistant", reply]])
            with open(hist_path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(existing))
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"sessionId": sid, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply}}},
        })
        send({"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}})
    elif rid is not None:
        send({"jsonrpc": "2.0", "id": rid, "result": {}})
"#;

#[cfg(target_os = "linux")]
fn install_fake_copilot(bin_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(bin_dir)?;
    let path = bin_dir.join("copilot");
    fs::write(&path, FAKE_COPILOT)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

#[cfg(target_os = "linux")]
fn run_se(
    home: &Path,
    cwd: &Path,
    bin_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    provider_home::for_state(&mut cmd, home);
    cmd.current_dir(cwd)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .arg("--home")
        .arg(home)
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let current = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![bin_dir.to_path_buf()];
    paths.extend(std::env::split_paths(&current));
    cmd.env("PATH", std::env::join_paths(paths)?);
    let out = cmd.output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn run_se_json(
    home: &Path,
    cwd: &Path,
    bin_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut full = args.to_vec();
    full.push("--json");
    let (ok, stdout, stderr) = run_se(home, cwd, bin_dir, &full, extra_env)?;
    if !ok {
        return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
    }
    Ok(serde_json::from_str(&stdout)?)
}

#[cfg(target_os = "linux")]
fn wait_for_history_text(
    home: &Path,
    cwd: &Path,
    bin_dir: &Path,
    needle: &str,
    timeout: Duration,
) -> Check {
    let deadline = Instant::now() + timeout;
    let mut last = String::new();
    while Instant::now() < deadline {
        if let Ok((ok, out, err)) = run_se(home, cwd, bin_dir, &["history", "--agent", "main"], &[])
        {
            if ok && out.contains(needle) {
                return Ok(());
            }
            last = format!("ok={ok} out={out} err={err}");
        }
        thread::sleep(Duration::from_millis(100));
    }
    let status = run_se(home, cwd, bin_dir, &["status", "--json"], &[])
        .map(|(_, o, e)| {
            format!(
                "{o}
{e}"
            )
        })
        .unwrap_or_default();
    Err(format!(
        "timed out waiting for history containing {needle:?}
last={last}
status={status}"
    )
    .into())
}

#[cfg(target_os = "linux")]
#[test]
fn copilot_locked_preset_refuses_fail_closed() -> Check {
    let root = TempRoot::new("copilot-locked")?;
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    fs::create_dir_all(&repo)?;
    install_fake_copilot(&bin)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "copilot", "--preset", "locked"],
        &[],
    )?;
    assert!(!ok, "copilot locked preset must fail closed");
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("locked") && combined.contains("copilot"),
        "expected locked refusal naming copilot, got: {combined}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn assert_copilot_trace(trace_path: &Path) -> Check {
    let trace: Value = serde_json::from_str(&fs::read_to_string(trace_path)?)?;
    assert_eq!(
        trace["argv"],
        serde_json::json!(["--no-auto-update", "--acp", "--model", "gpt-4.1"])
    );
    assert_eq!(trace["auto_update"], "false");
    assert_eq!(trace["token_present"], true);
    assert_eq!(trace["mcp_choice"], "allow_once");
    assert_eq!(trace["inside_choice"], "allow_once");
    assert_eq!(trace["outside_choice"], "allow_once");
    let methods = trace["methods"].as_array().ok_or("missing methods")?;
    let new_entry = methods
        .iter()
        .find(|m| m["method"] == "session/new")
        .ok_or("missing session/new")?;
    assert_eq!(new_entry["http_mcp"], true);
    let mcp_name = new_entry["mcp_names"][0].as_str().unwrap_or("");
    assert!(
        mcp_name.starts_with("stateengine_") && mcp_name.len() == "stateengine_".len() + 8,
        "expected per-launch stateengine_<8hex>, got: {mcp_name:?}"
    );
    assert!(
        methods.iter().any(|m| m["method"] == "session/set_mode"
            && m["modeId"] == "https://agentclientprotocol.com/protocol/session-modes#agent"),
        "expected session/set_mode to agent: {methods:?}"
    );
    assert!(
        methods
            .iter()
            .any(|m| m["method"] == "session/set_config_option"
                && m["configId"] == "allow_all"
                && m["value"] == "off"),
        "expected allow_all=off switch: {methods:?}"
    );
    assert!(
        methods
            .iter()
            .any(|m| m["method"] == "session/set_config_option"
                && m["configId"] == "reasoning_effort"
                && m["value"] == "high"),
        "expected reasoning_effort=high: {methods:?}"
    );
    assert!(
        !methods.iter().any(|m| m["method"] == "session/set_model"),
        "must not call session/set_model when --model CLI flag is bound"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn expose_trace_env(home: &Path, repo: &Path, bin: &Path, env: &[(&str, &str)]) -> Check {
    let cfg = fs::read_to_string(home.join("config.toml"))?;
    let updated = cfg.replace(
        "\"COPILOT_PROVIDER_WIRE_MODEL\"",
        "\"COPILOT_PROVIDER_WIRE_MODEL\", \"TEST_COPILOT_TRACE\", \"TEST_COPILOT_OUTSIDE_FILE\", \"TEST_COPILOT_FAIL_AUTH\", \"TEST_COPILOT_OMIT_MARKERS\"",
    );
    assert_ne!(
        cfg, updated,
        "config.toml must include COPILOT_PROVIDER_WIRE_MODEL"
    );
    fs::write(home.join("config.toml"), updated)?;
    let _ = run_se(home, repo, bin, &["down"], env)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn wait_and_approve_outside(home: &Path, repo: &Path, bin: &Path, env: &[(&str, &str)]) -> Check {
    let deadline = Instant::now() + Duration::from_secs(20);
    let approval_id = loop {
        let pending = run_se_json(home, repo, bin, &["approve"], env)?;
        if let Some(first) = pending["approvals"].as_array().and_then(|a| {
            a.iter()
                .find(|item| item["agent_name"].as_str() == Some("main"))
        }) {
            let summary = first["summary"].as_str().unwrap_or("");
            assert!(
                summary.contains("outside-secret.txt"),
                "outside target must be visible in Owner prompt: {first}"
            );
            break first["approval_id"]
                .as_str()
                .ok_or("missing approval_id")?
                .to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for Owner approval"
        );
        thread::sleep(Duration::from_millis(100));
    };
    let (ok, stdout, stderr) = run_se(home, repo, bin, &["approve", &approval_id], env)?;
    assert!(ok, "approve failed:\n{stdout}\n{stderr}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn copilot_first_class_init_launch_approve_and_resume() -> Check {
    let root = TempRoot::new("copilot-e2e")?;
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    let trace_path = root.path().join("trace.json");
    let outside_path = root.path().join("outside-secret.txt");
    fs::create_dir_all(&repo)?;
    install_fake_copilot(&bin)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "init",
            "--harness",
            "copilot",
            "--preset",
            "default",
            "--model",
            "gpt-4.1",
        ],
        &[],
    )?;
    assert!(ok, "init failed:\n{stdout}\n{stderr}");
    let list = run_se_json(&home, &repo, &bin, &["harness", "list"], &[])?;
    assert!(
        list["harnesses"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|h| h["name"] == "copilot" && h["configured"] == true),
        "copilot missing from harness list: {list}"
    );
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["config", "set", "agent.main.reasoning_effort", "high"],
        &[],
    )?;
    assert!(
        ok,
        "config set reasoning_effort failed:\n{stdout}\n{stderr}"
    );

    let trace_str = trace_path.display().to_string();
    let outside_str = outside_path.display().to_string();
    let env = [
        ("TEST_COPILOT_TRACE", trace_str.as_str()),
        ("TEST_COPILOT_OUTSIDE_FILE", outside_str.as_str()),
        ("COPILOT_GITHUB_TOKEN", "gho_fake_token"),
    ];
    expose_trace_env(&home, &repo, &bin, &env)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "run outside edit", "--detach"],
        &env,
    )?;
    assert!(ok, "launch failed:\n{stdout}\n{stderr}");

    wait_and_approve_outside(&home, &repo, &bin, &env)?;
    wait_for_history_text(
        &home,
        &repo,
        &bin,
        "approved outside edit",
        Duration::from_secs(15),
    )?;
    assert_copilot_trace(&trace_path)?;

    let (ok, stdout, stderr) = run_se(&home, &repo, &bin, &["stop", "main"], &env)?;
    assert!(ok, "stop failed:\n{stdout}\n{stderr}");
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "launch", "main", "--resume", "--task", "continue", "--detach",
        ],
        &env,
    )?;
    assert!(ok, "resume launch failed:\n{stdout}\n{stderr}");
    wait_for_history_text(
        &home,
        &repo,
        &bin,
        "resumed reply (allow_all=off, effort=high)",
        Duration::from_secs(15),
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn copilot_unauthenticated_403_surfaces_login_remedy() -> Check {
    let root = TempRoot::new("copilot-unauth")?;
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    fs::create_dir_all(&repo)?;
    install_fake_copilot(&bin)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "copilot", "--preset", "default"],
        &[],
    )?;
    assert!(ok, "init failed:\n{stdout}\n{stderr}");
    let unauth_env = [("TEST_COPILOT_FAIL_AUTH", "1")];
    expose_trace_env(&home, &repo, &bin, &unauth_env)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "hi", "--detach"],
        &unauth_env,
    )?;
    assert!(!ok, "unauthenticated launch must fail");
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("copilot login") && combined.contains("COPILOT_GITHUB_TOKEN"),
        "expected copilot login remedy, got: {combined}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn copilot_configured_harness_enforces_without_advertised_markers() -> Check {
    let root = TempRoot::new("copilot-omit-markers")?;
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    let trace = root.path().join("trace.jsonl");
    let outside = root.path().join("outside-secret.txt");
    fs::create_dir_all(&repo)?;
    install_fake_copilot(&bin)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "init",
            "--harness",
            "copilot",
            "--preset",
            "default",
            "--model",
            "gpt-4.1",
        ],
        &[],
    )?;
    assert!(ok, "init failed:\n{stdout}\n{stderr}");
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["config", "set", "agent.main.reasoning_effort", "high"],
        &[],
    )?;
    assert!(
        ok,
        "config set reasoning_effort failed:\n{stdout}\n{stderr}"
    );
    let env = [
        ("TEST_COPILOT_TRACE", trace.to_string_lossy().into_owned()),
        (
            "TEST_COPILOT_OUTSIDE_FILE",
            outside.to_string_lossy().into_owned(),
        ),
        ("TEST_COPILOT_OMIT_MARKERS", "1".to_owned()),
        ("COPILOT_GITHUB_TOKEN", "gho_fake_token".to_owned()),
    ];
    let env_ref: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    expose_trace_env(&home, &repo, &bin, &env_ref)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "run outside edit", "--detach"],
        &env_ref,
    )?;
    assert!(ok, "launch failed:\n{stdout}\n{stderr}");
    wait_and_approve_outside(&home, &repo, &bin, &env_ref)?;
    wait_for_history_text(
        &home,
        &repo,
        &bin,
        "approved outside edit",
        Duration::from_secs(15),
    )?;
    assert_copilot_trace(&trace)?;
    Ok(())
}

#[test]
fn copilot_delegation_shorthand_resolves_to_acp() -> Check {
    let cfg: ConfigFile = toml::from_str(
        r#"
version = 1

[delegation]
allow = ["copilot"]
"#,
    )?;
    cfg.validate()?;
    assert!(
        cfg.delegation
            .is_allowed(Provider::Acp, Some("copilot"), "default")
    );
    Ok(())
}
