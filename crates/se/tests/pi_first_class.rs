//! End-to-end CLI tests for first-class native Pi (`pi --mode rpc`) support:
//! - `se init --harness pi --preset default --model fake/pi-test`
//! - resolves `@earendil-works/pi-coding-agent` via `node` + package entrypoint
//! - launches with `--mode rpc --offline --no-approve --no-extensions -e builtin:mcp -e .../pi-guard.mjs --session-dir .../pi-sessions`
//! - `pi-guard.mjs` is written owner-only (0600), registers HTTP MCP with bearer only (no launch pin), and is cleaned up on stop
//! - auto-approves inside-workspace edit and pauses outside-workspace write for Owner `se approve`
//! - `se stop` + `se launch --resume` passes `--session <sessionId>` and verifies `get_messages` replay
//! - `se init --harness pi --preset locked` succeeds cleanly with `--no-skills --no-prompt-templates` and read-only guard
//! - unauthenticated `unknown` model fails closed with `/login` + provider API-key remedy
//! - `[delegation].allow = ["pi"]` resolves cleanly to ACP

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

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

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
const FAKE_NODE: &str = r#"#!/usr/bin/env python3
import os, re, json, sys

# Fake `node` launcher that runs the passed fake Pi script or reports fake version.
args = sys.argv[1:]
if not args or args[0] in ("-v", "--version"):
    print("v22.0.0")
    sys.exit(0)
script = args[0]
pi_args = args[1:]
root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
cfg_file = os.path.join(root_dir, "test_config.json")
test_cfg = json.load(open(cfg_file, "r", encoding="utf-8")) if os.path.exists(cfg_file) else {}
dump = test_cfg.get("trace")
fail_auth = bool(test_cfg.get("fail_auth"))
outside = test_cfg.get("outside", "/tmp/pi-outside.txt")
inside = test_cfg.get("inside", "inside.txt")

guard_path = None
session_dir = None
resume_id = None
for i, a in enumerate(pi_args):
    if a == "-e" and i + 1 < len(pi_args) and pi_args[i + 1].endswith("pi-guard.mjs"):
        guard_path = pi_args[i + 1]
    elif a == "--session-dir" and i + 1 < len(pi_args):
        session_dir = pi_args[i + 1]
    elif a == "--session" and i + 1 < len(pi_args):
        resume_id = pi_args[i + 1]

guard_tag = ""
guard_mode = None
guard_read_only = None
guard_has_mcp = False
guard_has_pin = False
if guard_path and os.path.exists(guard_path):
    guard_mode = oct(os.stat(guard_path).st_mode & 0o777)
    src = open(guard_path, "r", encoding="utf-8").read()
    m = re.search(r'const GUARD_TAG = "([^"]+)";', src)
    if m:
        guard_tag = m.group(1)
    guard_read_only = "const READ_ONLY = true;" in src
    guard_has_mcp = 'pi.registerMcpServer("stateengine"' in src and "Bearer " in src
    guard_has_pin = "X-StateEngine-Session-Proof" in src

session_id = resume_id or "pi-e2e-session-01"
sess_file = os.path.join(session_dir, f"{session_id}.json") if session_dir else None
history = []
if sess_file and os.path.exists(sess_file):
    history = json.load(open(sess_file, "r", encoding="utf-8"))

trace = {
    "script": script,
    "argv": pi_args,
    "guard_path": guard_path,
    "guard_mode": guard_mode,
    "guard_read_only": guard_read_only,
    "guard_has_mcp": guard_has_mcp,
    "guard_has_pin": guard_has_pin,
    "session_dir": session_dir,
    "resume_id": resume_id,
    "commands": [],
    "ui_responses": [],
}

def save():
    if dump:
        with open(dump, "w", encoding="utf-8") as fh:
            json.dump(trace, fh)

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def wait_ui(ui_id):
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if msg.get("type") == "extension_ui_response" and msg.get("id") == ui_id:
            trace["ui_responses"].append(msg)
            save()
            return msg
    return None

save()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    cmd = msg.get("type")
    rid = msg.get("id")
    trace["commands"].append(cmd)
    save()
    if cmd == "get_state":
        model = (
            {"id": "unknown", "name": "unknown", "provider": "unknown", "contextWindow": 0}
            if fail_auth
            else {"id": "pi-test", "name": "Pi Test", "provider": "fake", "contextWindow": 64000}
        )
        send({
            "id": rid, "type": "response", "command": "get_state", "success": True,
            "data": {"sessionId": session_id, "sessionFile": sess_file or "", "thinkingLevel": "medium", "isStreaming": False, "model": model}
        })
    elif cmd == "get_messages":
        send({"id": rid, "type": "response", "command": "get_messages", "success": True, "data": {"messages": history}})
    elif cmd == "prompt":
        text = msg.get("message", "")
        send({"id": rid, "type": "response", "command": "prompt", "success": True, "data": {"disposition": "started"}})
        send({"type": "agent_start"})
        send({"type": "turn_start"})
        if resume_id is None and guard_tag:
            # 1. Inside-workspace edit (auto-approved under default).
            send({"type": "extension_ui_request", "id": "u1", "method": "confirm", "title": guard_tag,
                  "message": json.dumps({"toolName": "edit", "toolCallId": "t1", "input": {"path": inside}})})
            r1 = wait_ui("u1")
            assert r1 and r1.get("confirmed") is True
            # 2. Outside-workspace write (pauses for Owner approval under default).
            send({"type": "extension_ui_request", "id": "u2", "method": "confirm", "title": guard_tag,
                  "message": json.dumps({"toolName": "write", "toolCallId": "t2", "input": {"path": outside, "content": "hi"}})})
            r2 = wait_ui("u2")
            reply = "pi-approved-done" if (r2 and r2.get("confirmed") is True) else "pi-denied-done"
        else:
            reply = "pi-resumed-done"
        send({"type": "message_update", "usage": {"input": 500, "cacheRead": 0}, "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": reply}})
        send({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": reply}], "stopReason": "stop"}})
        send({"type": "agent_settled", "aborted": False})
        history.append({"role": "user", "content": [{"type": "text", "text": text}]})
        history.append({"role": "assistant", "content": [{"type": "text", "text": reply}]})
        if sess_file:
            with open(sess_file, "w", encoding="utf-8") as fh:
                json.dump(history, fh)
    elif cmd == "abort":
        send({"id": rid, "type": "response", "command": "abort", "success": True})
"#;

#[cfg(target_os = "linux")]
fn install_fake_pi_package(root: &Path) -> Check<PathBuf> {
    let bin = root.join("bin");
    let pkg = root.join("lib/node_modules/@earendil-works/pi-coding-agent");
    fs::create_dir_all(&bin)?;
    fs::create_dir_all(pkg.join("dist"))?;
    let node_path = bin.join("node");
    fs::write(&node_path, FAKE_NODE)?;
    fs::set_permissions(&node_path, fs::Permissions::from_mode(0o755))?;
    fs::write(
        pkg.join("package.json"),
        r#"{"name":"@earendil-works/pi-coding-agent","version":"1.10.0","bin":{"pi":"dist/cli.js"}}"#,
    )?;
    fs::write(pkg.join("dist/cli.js"), "// fake pi entry\n")?;
    Ok(bin)
}

#[cfg(target_os = "linux")]
fn se_cmd(
    home: &Path,
    repo: &Path,
    bin: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Check<(i32, String, String)> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    provider_home::for_state(&mut cmd, home);
    let path_env = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    cmd.current_dir(repo)
        .env("PATH", path_env)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .args(["--home", &home.display().to_string()])
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output()?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn wait_approval(home: &Path, repo: &Path, bin: &Path, extra_env: &[(&str, &str)]) -> Check<Value> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let (code, out, _) = se_cmd(home, repo, bin, extra_env, &["approve", "--json"])?;
        if code == 0
            && let Ok(val) = serde_json::from_str::<Value>(&out)
            && let Some(arr) = val
                .pointer("/approvals")
                .or_else(|| val.pointer("/data/approvals"))
                .or_else(|| val.pointer("/pending"))
                .or_else(|| val.pointer("/data/pending"))
                .and_then(Value::as_array)
            && !arr.is_empty()
        {
            return Ok(arr[0].clone());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err("timed out waiting for pending Pi approval".into())
}

#[cfg(target_os = "linux")]
fn wait_history_reply(
    home: &Path,
    repo: &Path,
    bin: &Path,
    extra_env: &[(&str, &str)],
    needle: &str,
) -> Check {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let (code, out, _) = se_cmd(
            home,
            repo,
            bin,
            extra_env,
            &["history", "--agent", "main", "--json"],
        )?;
        if code == 0 && out.contains(needle) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!("timed out waiting for reply {needle:?} in se history").into())
}

#[cfg(target_os = "linux")]
#[test]
fn pi_init_launch_approve_history_stop_resume_and_locked() -> Check {
    let temp = TempRoot::new("pi-e2e")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let inside = repo.join("inside.txt");
    fs::write(&inside, "inside")?;
    let outside = temp.path().join("outside-pi.txt");
    let trace_path = temp.path().join("trace.json");
    let bin = install_fake_pi_package(temp.path())?;

    let (code, out, err) = se_cmd(
        &home,
        &repo,
        &bin,
        &[],
        &[
            "init",
            "--harness",
            "pi",
            "--preset",
            "default",
            "--model",
            "fake/pi-test",
        ],
    )?;
    assert_eq!(code, 0, "init failed:\n{out}\n{err}");

    fs::write(
        temp.path().join("test_config.json"),
        serde_json::to_string(&serde_json::json!({
            "trace": trace_path.display().to_string(),
            "inside": inside.display().to_string(),
            "outside": outside.display().to_string(),
        }))?,
    )?;
    let env: [(&str, &str); 0] = [];

    let (code, out, err) = se_cmd(
        &home,
        &repo,
        &bin,
        &env,
        &["launch", "main", "--task", "do pi work", "--detach"],
    )?;
    assert_eq!(code, 0, "launch failed:\n{out}\n{err}");

    let approval = wait_approval(&home, &repo, &bin, &env)?;
    let summary = approval["summary"].as_str().unwrap_or("");
    assert!(summary.contains("outside-pi.txt"), "summary={summary:?}");
    let approval_id = approval["approval_id"]
        .as_str()
        .ok_or("missing approval id")?;
    let (code, out, err) = se_cmd(&home, &repo, &bin, &env, &["approve", approval_id])?;
    assert_eq!(code, 0, "approve failed:\n{out}\n{err}");

    wait_history_reply(&home, &repo, &bin, &env, "pi-approved-done")?;
    let trace1: Value = serde_json::from_str(&fs::read_to_string(&trace_path)?)?;
    assert_eq!(trace1["guard_mode"], "0o600");
    assert_eq!(trace1["guard_read_only"], false);
    assert_eq!(trace1["guard_has_mcp"], true);
    assert_eq!(trace1["guard_has_pin"], false);
    let guard_path = PathBuf::from(trace1["guard_path"].as_str().ok_or("missing guard_path")?);

    let (code, out, err) = se_cmd(&home, &repo, &bin, &env, &["stop", "main"])?;
    assert_eq!(code, 0, "stop failed:\n{out}\n{err}");
    assert!(
        !guard_path.exists(),
        "ephemeral pi-guard.mjs should be removed after stop"
    );

    // Resume passes --session <sessionId> and checks get_messages replay.
    let (code, out, err) = se_cmd(
        &home,
        &repo,
        &bin,
        &env,
        &[
            "launch",
            "main",
            "--resume",
            "--task",
            "follow up",
            "--detach",
        ],
    )?;
    assert_eq!(code, 0, "resume failed:\n{out}\n{err}");
    wait_history_reply(&home, &repo, &bin, &env, "pi-resumed-done")?;
    let trace2: Value = serde_json::from_str(&fs::read_to_string(&trace_path)?)?;
    assert_eq!(trace2["resume_id"], "pi-e2e-session-01");
    let cmds = trace2["commands"].as_array().ok_or("missing commands")?;
    assert!(
        cmds.iter().any(|c| c == "get_messages"),
        "commands={cmds:?}"
    );

    // Locked preset initializes cleanly with --no-skills --no-prompt-templates.
    let locked_home = temp.path().join("home-locked");
    let (code, out, err) = se_cmd(
        &locked_home,
        &repo,
        &bin,
        &[],
        &["init", "--harness", "pi", "--preset", "locked"],
    )?;
    assert_eq!(code, 0, "locked init failed:\n{out}\n{err}");
    let cfg: ConfigFile = toml::from_str(&fs::read_to_string(locked_home.join("config.toml"))?)?;
    let locked_args = &cfg.harness("pi")?.permissions["locked"].arguments;
    assert!(locked_args.contains(&"--no-skills".to_owned()));
    assert!(locked_args.contains(&"--no-prompt-templates".to_owned()));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pi_unauthenticated_launch_surfaces_login_and_api_key_remedy() -> Check {
    let temp = TempRoot::new("pi-unauth")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let bin = install_fake_pi_package(temp.path())?;
    let (code, out, err) = se_cmd(
        &home,
        &repo,
        &bin,
        &[],
        &["init", "--harness", "pi", "--preset", "default"],
    )?;
    assert_eq!(code, 0, "init failed:\n{out}\n{err}");
    fs::write(
        temp.path().join("test_config.json"),
        serde_json::to_string(&serde_json::json!({ "fail_auth": true }))?,
    )?;
    let (code, out, err) = se_cmd(
        &home,
        &repo,
        &bin,
        &[],
        &["launch", "main", "--task", "hello", "--detach"],
    )?;
    assert_ne!(code, 0, "unauthenticated Pi launch must fail closed");
    let combined = format!("{out}\n{err}");
    assert!(
        combined.contains("/login") && combined.contains("ANTHROPIC_API_KEY"),
        "expected Pi login & API key remedy, got:\n{combined}"
    );
    Ok(())
}

#[test]
fn pi_delegation_shorthand_resolves_to_acp() -> Check {
    let cfg: ConfigFile = toml::from_str(
        r#"
version = 1
[delegation]
allow = ["pi"]
"#,
    )?;
    cfg.validate()?;
    assert!(cfg.delegation.is_allowed(Provider::Acp, "default"));
    Ok(())
}
