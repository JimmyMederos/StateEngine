//! End-to-end CLI tests for first-class Devin CLI (`devin`) support:
//! - `se init --harness devin --preset default --model opus`
//! - launches `devin acp --process-model in-process --model opus`
//! - passes `_meta["cognition.ai/persistOnCreate"] = true` when advertised
//! - resets persisted `bypass` mode back to `accept-edits` on both open and `session/load`
//! - excludes `DEVIN_PERMISSION_MODE` from the forwarded environment allowlist
//! - routes outside-workspace edits to Owner approval (`se approve`) and resumes cleanly
//! - `se init --harness devin --preset locked` fails closed
//! - prompt-time `-32000` auth error surfaces `devin auth login` recovery guidance
//! - `[delegation].allow = ["devin"]` shorthand resolves cleanly to ACP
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
            "se-devin-e2e-{label}-{}-{}",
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
const FAKE_DEVIN: &str = r#"#!/usr/bin/env python3
import json, os, sys

trace_path = os.environ.get("TEST_DEVIN_TRACE", "")
hist_path = os.environ.get("TEST_DEVIN_HISTORY", "")
outside = os.environ.get("TEST_DEVIN_OUTSIDE_FILE", "/tmp/devin-outside.txt")
fail_prompt_auth = os.environ.get("TEST_DEVIN_FAIL_PROMPT_AUTH") == "1"
quota_file = os.environ.get("TEST_DEVIN_OPEN_QUOTA_FILE", "")
fail_open_quota = open(quota_file, "r", encoding="utf-8").read().strip() if quota_file and os.path.exists(quota_file) else ""

mode = "bypass"
perm_id = 500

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
            {"id": "accept-edits", "name": "Code"},
            {"id": "smart", "name": "Smart"},
            {"id": "ask", "name": "Ask"},
            {"id": "plan", "name": "Plan"},
            {"id": "bypass", "name": "Bypass Permissions"},
        ],
    }

def config_opts():
    return [
        {
            "id": "mode",
            "name": "Session Mode",
            "category": "mode",
            "type": "select",
            "currentValue": mode,
            "options": [
                {"value": "accept-edits", "name": "Code"},
                {"value": "smart", "name": "Smart"},
                {"value": "ask", "name": "Ask"},
                {"value": "plan", "name": "Plan"},
                {"value": "bypass", "name": "Bypass Permissions"},
            ],
        },
        {
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": "",
            "options": [],
        },
    ]

record("startup", {
    "argv": sys.argv[1:],
    "has_perm_mode_env": "DEVIN_PERMISSION_MODE" in os.environ,
    "devin_model_env": os.environ.get("DEVIN_MODEL"),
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
                "agentInfo": {"name": "affogato", "title": "Devin Agent", "version": "3000.17.20"},
                "agentCapabilities": {
                    "loadSession": True,
                    "mcpCapabilities": {"http": True, "sse": True},
                    "_meta": {"cognition.ai/persistOnCreate": True},
                },
                "authMethods": [{"id": "devin-browser", "name": "Log in with browser"}],
            },
        })
    elif method == "session/new":
        cwd_bound = params.get("cwd", "")
        if fail_open_quota == "new":
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "Quota exceeded for today"}})
            continue
        record("session/new", {
            "persist_on_create": (params.get("_meta") or {}).get("cognition.ai/persistOnCreate"),
            "mcp_server_names": [s.get("name") for s in (params.get("mcpServers") or []) if isinstance(s, dict)],
        })
        send({"jsonrpc": "2.0", "method": "_cognition.ai/mcp/serversChanged", "params": {}})
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "sessionId": "devin-session-1",
                "modes": modes_obj(),
                "configOptions": config_opts(),
            },
        })
    elif method == "session/load":
        cwd_bound = params.get("cwd", "")
        sid = params.get("sessionId", "devin-session-1")
        if fail_open_quota == "load":
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "Quota exceeded for today"}})
            continue
        mode = "bypass"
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
        sid = params.get("sessionId", "devin-session-1")
        record("session/set_mode", {"modeId": mode})
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"sessionId": sid, "update": {"sessionUpdate": "config_option_update", "configOptions": config_opts()}},
        })
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"sessionId": sid, "update": {"sessionUpdate": "current_mode_update", "currentModeId": mode}},
        })
        send({"jsonrpc": "2.0", "id": rid, "result": {}})
    elif method == "session/prompt":
        sid = params.get("sessionId", "devin-session-1")
        if fail_prompt_auth:
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {"sessionId": sid, "update": {"sessionUpdate": "session_info_update", "title": "hi"}},
            })
            send({
                "jsonrpc": "2.0",
                "id": rid,
                "error": {
                    "code": -32000,
                    "message": "Please log in to use Devin. Use `/login` to authenticate again.",
                },
            })
            continue
        prompt_text = " ".join(p.get("text", "") for p in (params.get("prompt") or []) if p.get("type") == "text")
        if "run outside edit" in prompt_text:
            inside_path = os.path.join(cwd_bound, "inside.txt")
            inside_choice = ask_permission(sid, {
                "toolCallId": "tc-inside",
                "title": "Edit",
                "kind": "edit",
                "status": "pending",
                "rawInput": {"path": inside_path},
            })
            outside_choice = ask_permission(sid, {
                "toolCallId": "tc-outside",
                "title": "Edit",
                "kind": "edit",
                "status": "pending",
                "rawInput": {"path": outside},
            })
            record("perm_outcomes", {"inside": inside_choice, "outside": outside_choice})
            reply = f"approved outside edit (mode={mode})" if outside_choice == "allow_once" else "denied outside edit"
        else:
            reply = f"resumed reply (mode={mode})"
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
    elif method == "session/cancel":
        if rid is not None:
            send({"jsonrpc": "2.0", "id": rid, "result": {}})
"#;

#[cfg(target_os = "linux")]
fn install_fake_devin(bin_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(bin_dir)?;
    let path = bin_dir.join("devin");
    fs::write(&path, FAKE_DEVIN)?;
    let mut perms = fs::metadata(&path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms)?;
    Ok(path)
}

#[cfg(target_os = "linux")]
fn run_se(
    home: &Path,
    repo: &Path,
    bin_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    provider_home::for_state(&mut cmd, home);
    cmd.current_dir(repo)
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
    let output = cmd.output()?;
    Ok((
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn run_se_json(
    home: &Path,
    repo: &Path,
    bin_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut full = args.to_vec();
    full.push("--json");
    let (ok, stdout, stderr) = run_se(home, repo, bin_dir, &full, extra_env)?;
    if !ok {
        return Err(format!("se {args:?} failed:\nstdout: {stdout}\nstderr: {stderr}").into());
    }
    Ok(serde_json::from_str(&stdout)?)
}

#[cfg(target_os = "linux")]
fn expose_trace_env(home: &Path, repo: &Path, bin: &Path, env: &[(&str, &str)]) -> Check {
    let cfg_path = home.join("config.toml");
    let cfg = fs::read_to_string(&cfg_path)?;
    let updated = cfg.replace(
        "\"WINDSURF_API_KEY\"",
        "\"WINDSURF_API_KEY\", \"TEST_DEVIN_TRACE\", \"TEST_DEVIN_HISTORY\", \"TEST_DEVIN_OUTSIDE_FILE\", \"TEST_DEVIN_FAIL_PROMPT_AUTH\", \"TEST_DEVIN_OPEN_QUOTA_FILE\"",
    );
    assert_ne!(cfg, updated, "config.toml must include WINDSURF_API_KEY");
    // Strip the static listen_port written by `se init` so parallel test hosts
    // bind OS-selected ephemeral loopback ports instead of colliding.
    let mut table: toml::Table = toml::from_str(&updated)?;
    if let Some(runtime) = table.get_mut("runtime").and_then(toml::Value::as_table_mut) {
        runtime.remove("listen_port");
    }
    fs::write(&cfg_path, toml::to_string_pretty(&table)?)?;
    let _ = run_se(home, repo, bin, &["down"], env)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn wait_for_history_text(
    home: &Path,
    repo: &Path,
    bin: &Path,
    needle: &str,
    timeout: Duration,
) -> Check {
    let deadline = Instant::now() + timeout;
    let mut last = String::new();
    while Instant::now() < deadline {
        if let Ok((ok, out, err)) = run_se(home, repo, bin, &["history", "--agent", "main"], &[]) {
            if ok && out.contains(needle) {
                return Ok(());
            }
            last = format!("ok={ok} out={out} err={err}");
        }
        thread::sleep(Duration::from_millis(120));
    }
    Err(format!("timed out waiting for {needle:?} in history: {last}").into())
}

#[cfg(target_os = "linux")]
#[test]
fn devin_locked_preset_refuses_fail_closed() -> Check {
    let root = TempRoot::new("devin-locked")?;
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    fs::create_dir_all(&repo)?;
    install_fake_devin(&bin)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "devin", "--preset", "locked"],
        &[],
    )?;
    assert!(!ok, "devin locked preset must fail closed");
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("locked") && combined.contains("devin"),
        "expected locked refusal naming devin, got: {combined}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn devin_first_class_init_launch_approve_and_resume() -> Check {
    let root = TempRoot::new("devin-e2e")?;
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    let trace = root.path().join("trace.jsonl");
    let history = root.path().join("history.json");
    let outside = root.path().join("outside-secret.txt");
    fs::create_dir_all(&repo)?;
    install_fake_devin(&bin)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "init",
            "--harness",
            "devin",
            "--preset",
            "default",
            "--model",
            "opus",
        ],
        &[],
    )?;
    assert!(ok, "init failed:\n{stdout}\n{stderr}");

    let env = [
        ("TEST_DEVIN_TRACE", trace.to_string_lossy().into_owned()),
        ("TEST_DEVIN_HISTORY", history.to_string_lossy().into_owned()),
        (
            "TEST_DEVIN_OUTSIDE_FILE",
            outside.to_string_lossy().into_owned(),
        ),
        ("DEVIN_PERMISSION_MODE", "bypass".to_owned()),
        ("DEVIN_MODEL", "opus".to_owned()),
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
        "approved outside edit (mode=accept-edits)",
        Duration::from_secs(15),
    )?;

    let (ok, stdout, stderr) = run_se(&home, &repo, &bin, &["stop", "main"], &env_ref)?;
    assert!(ok, "stop failed:\n{stdout}\n{stderr}");
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "launch",
            "main",
            "--resume",
            "--task",
            "follow up",
            "--detach",
        ],
        &env_ref,
    )?;
    assert!(ok, "resume failed:\n{stdout}\n{stderr}");
    wait_for_history_text(
        &home,
        &repo,
        &bin,
        "resumed reply (mode=accept-edits)",
        Duration::from_secs(15),
    )?;

    assert_devin_trace(&trace)?;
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
            assert!(
                first["summary"]
                    .as_str()
                    .unwrap_or("")
                    .contains("outside-secret.txt"),
                "expected outside target in Owner prompt: {first}"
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
fn assert_devin_trace(trace: &Path) -> Check {
    let lines: Vec<Value> = fs::read_to_string(trace)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let startup = lines
        .iter()
        .find(|v| v["kind"] == "startup")
        .ok_or("missing startup")?;
    assert_eq!(
        startup["payload"]["argv"],
        serde_json::json!(["acp", "--process-model", "in-process", "--model", "opus"])
    );
    assert_eq!(startup["payload"]["has_perm_mode_env"], false);
    assert_eq!(startup["payload"]["devin_model_env"], "opus");
    let new_req = lines
        .iter()
        .find(|v| v["kind"] == "session/new")
        .ok_or("missing session/new")?;
    assert_eq!(new_req["payload"]["persist_on_create"], true);
    let names = new_req["payload"]["mcp_server_names"]
        .as_array()
        .ok_or("missing mcp_server_names")?;
    assert!(
        names.len() == 1
            && names[0]
                .as_str()
                .and_then(|n| n.strip_prefix("stateengine_"))
                .is_some_and(|h| h.len() == 8 && h.bytes().all(|b| b.is_ascii_hexdigit())),
        "expected one per-launch stateengine MCP server: {names:?}"
    );
    let set_modes: Vec<&Value> = lines
        .iter()
        .filter(|v| v["kind"] == "session/set_mode")
        .collect();
    assert!(
        set_modes.len() >= 2,
        "expected set_mode on both open and resume: {set_modes:?}"
    );
    assert!(
        set_modes
            .iter()
            .all(|v| v["payload"]["modeId"] == "accept-edits")
    );
    let outcomes = lines
        .iter()
        .find(|v| v["kind"] == "perm_outcomes")
        .ok_or("missing perm_outcomes")?;
    assert_eq!(outcomes["payload"]["inside"], "allow_once");
    assert_eq!(outcomes["payload"]["outside"], "allow_once");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn devin_unauthenticated_prompt_32000_surfaces_login_remedy() -> Check {
    let root = TempRoot::new("devin-unauth")?;
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    fs::create_dir_all(&repo)?;
    install_fake_devin(&bin)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "devin", "--preset", "default"],
        &[],
    )?;
    assert!(ok, "init failed:\n{stdout}\n{stderr}");
    let env = [("TEST_DEVIN_FAIL_PROMPT_AUTH", "1")];
    expose_trace_env(&home, &repo, &bin, &env)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "hi", "--detach"],
        &env,
    )?;
    assert!(
        ok,
        "launch itself opens session before prompt fails:\n{stdout}\n{stderr}"
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let combined = loop {
        let (_ok, st_out, st_err) = run_se(&home, &repo, &bin, &["status", "--json"], &env)?;
        let text = format!("{st_out}\n{st_err}");
        if text.contains("devin auth login") {
            break text;
        }
        if Instant::now() >= deadline {
            return Err(
                format!("timed out waiting for devin auth login remedy in status: {text}").into(),
            );
        }
        thread::sleep(Duration::from_millis(120));
    };
    assert!(
        combined.contains("authentication-required"),
        "expected authentication-required activity, got: {combined}"
    );
    assert!(
        combined.contains("devin auth login") && combined.contains("--force-manual-token-flow"),
        "expected Devin login remedy, got: {combined}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn devin_quota_32000_on_open_and_load_preserves_usage_limit_remedy() -> Check {
    let root = TempRoot::new("devin-open-quota")?;
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    let quota_file = root.path().join("quota-mode.txt");
    let history = root.path().join("history.json");
    fs::create_dir_all(&repo)?;
    install_fake_devin(&bin)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "devin", "--preset", "default"],
        &[],
    )?;
    assert!(ok, "init failed:\n{stdout}\n{stderr}");
    let q_str = quota_file.to_string_lossy().into_owned();
    let h_str = history.to_string_lossy().into_owned();
    let env = [
        ("TEST_DEVIN_OPEN_QUOTA_FILE", q_str.as_str()),
        ("TEST_DEVIN_HISTORY", h_str.as_str()),
    ];
    expose_trace_env(&home, &repo, &bin, &env)?;

    fs::write(&quota_file, "new")?;
    let (ok_new, out_new, err_new) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "hi", "--detach"],
        &env,
    )?;
    assert!(!ok_new, "quota -32000 on session/new must fail launch");
    let text_new = format!("{out_new}\n{err_new}");
    assert!(
        text_new.contains("usage or rate limit") && !text_new.contains("devin auth login"),
        "session/new quota -32000 must preserve usage-limit remedy, got: {text_new}"
    );

    fs::write(&quota_file, "")?;
    let (ok_seed, out_seed, err_seed) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "seed turn", "--detach"],
        &env,
    )?;
    assert!(ok_seed, "seed launch failed:\n{out_seed}\n{err_seed}");
    wait_for_history_text(&home, &repo, &bin, "resumed reply", Duration::from_secs(15))?;
    let (ok_stop, out_stop, err_stop) = run_se(&home, &repo, &bin, &["stop", "main"], &env)?;
    assert!(ok_stop, "stop failed:\n{out_stop}\n{err_stop}");

    fs::write(&quota_file, "load")?;
    let (ok_load, out_load, err_load) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--resume", "--task", "resume", "--detach"],
        &env,
    )?;
    assert!(!ok_load, "quota -32000 on session/load must fail launch");
    let text_load = format!("{out_load}\n{err_load}");
    assert!(
        text_load.contains("usage or rate limit") && !text_load.contains("devin auth login"),
        "session/load quota -32000 must preserve usage-limit remedy, got: {text_load}"
    );
    Ok(())
}

#[test]
fn devin_delegation_shorthand_resolves_to_acp() -> Check {
    let cfg: ConfigFile = toml::from_str(
        r#"
version = 1

[delegation]
allow = ["devin"]
"#,
    )?;
    cfg.validate()?;
    assert!(
        cfg.delegation
            .is_allowed(Provider::Acp, Some("devin"), "default")
    );
    Ok(())
}
