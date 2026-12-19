#![cfg(target_os = "linux")]
//! End-to-end CLI tests for first-class Grok Build (`grok`) support:
//! - `se init --harness grok --preset default --model grok-4.6`
//! - `se config set agent.main.reasoning_effort high`
//! - `--no-auto-update --permission-mode default agent --no-leader stdio` argv on both `default` and `full`
//! - unadvertised `"xai.api_key"` `authenticate` retry on `-32000` (new & resume)
//! - `session/set_model`, `thought_level` (`reasoning_effort`), StateEngine MCP auto-allow,
//!   outside-workspace `SearchReplace` paused for Owner approval on `default`
//! - non-bypass `full` (`network = false`) still routes through ACP permissions:
//!   edits auto-approve while off-network `fetch` pauses for Owner approval
//! - `se init --harness grok --preset locked` fails closed
//! - unauthenticated / failed auth surfaces `grok login` / `XAI_API_KEY` remedy

#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    thread,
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

const FAKE_GROK: &str = r#"#!/usr/bin/env python3
import json, os, sys

dump = os.environ.get("TEST_GROK_TRACE")
outside = os.environ.get("TEST_GROK_OUTSIDE_FILE", "/tmp/grok-outside-sentinel.txt")
trace = {"argv": sys.argv[1:], "methods": []}
authed = False
se_server = ""
history = []

def save():
    if dump:
        with open(dump, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(trace))

def record_method(method, params):
    # Record only non-secret fields under test; never dump mcpServers or auth headers.
    entry = {"method": method}
    for key in ("methodId", "modelId", "configId", "value", "sessionId"):
        if key in params:
            entry[key] = params[key]
    trace["methods"].append(entry)
    save()

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def wait_response(req_id):
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if msg.get("id") == req_id:
            return msg
    return None

def request_perm(req_id, sid, tool_call):
    send({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "session/request_permission",
        "params": {
            "sessionId": sid,
            "toolCall": tool_call,
            "options": [
                {"optionId": "allow_once", "name": "Allow once", "kind": "allow_once"},
                {"optionId": "reject_once", "name": "Reject", "kind": "reject_once"},
            ],
        },
    })
    return wait_response(req_id)

save()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    record_method(method, params)
    if method in ("session/new", "session/load"):
        se_server = next((s.get("name", "") for s in params.get("mcpServers") or [] if isinstance(s, dict)), se_server)
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": 1,
                "agentCapabilities": {
                    "loadSession": True,
                    "mcpCapabilities": {"http": True, "sse": True},
                },
                "authMethods": [
                    {"id": "grok.com", "name": "Grok", "description": "Sign in with Grok"},
                ],
            },
        })
    elif method == "authenticate":
        key = os.environ.get("XAI_API_KEY", "")
        if params.get("methodId") == "xai.api_key" and key and key != "invalid-key":
            authed = True
            send({"jsonrpc": "2.0", "id": req_id, "result": {}})
        else:
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "Invalid API key"}})
    elif method == "session/new":
        if not authed:
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "Authentication required", "data": "no auth method id provided"}})
        else:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "sessionId": "grok-session-1",
                    "modes": None,
                    "configOptions": [{
                        "id": "reasoning_effort",
                        "category": "thought_level",
                        "type": "select",
                        "currentValue": "medium",
                        "options": [
                            {"value": "low", "name": "Low"},
                            {"value": "medium", "name": "Medium"},
                            {"value": "high", "name": "High"},
                            {"value": "xhigh", "name": "Extra High"},
                        ],
                    }],
                },
            })
    elif method == "session/load":
        if not authed:
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "Authentication required", "data": "no auth method id provided"}})
        else:
            replay_file = os.environ.get("TEST_GROK_HISTORY")
            saved = json.loads(open(replay_file, encoding="utf-8").read()) if replay_file and os.path.exists(replay_file) else []
            for role, text in saved:
                upd = "user_message_chunk" if role == "user" else "agent_message_chunk"
                send({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": params.get("sessionId"),
                        "update": {"sessionUpdate": upd, "content": {"type": "text", "text": text}},
                    },
                })
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "modes": None,
                    "configOptions": [{
                        "id": "reasoning_effort",
                        "category": "thought_level",
                        "type": "select",
                        "currentValue": "high",
                        "options": [
                            {"value": "low", "name": "Low"},
                            {"value": "medium", "name": "Medium"},
                            {"value": "high", "name": "High"},
                        ],
                    }],
                },
            })
    elif method == "session/set_model":
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
    elif method == "session/set_config_option":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "configOptions": [{
                    "id": "reasoning_effort",
                    "category": "thought_level",
                    "type": "select",
                    "currentValue": params.get("value", "medium"),
                    "options": [
                        {"value": "low", "name": "Low"},
                        {"value": "medium", "name": "Medium"},
                        {"value": "high", "name": "High"},
                        {"value": "xhigh", "name": "Extra High"},
                    ],
                }],
            },
        })
    elif method == "session/prompt":
        sid = params.get("sessionId")
        prompt_text = "".join(b.get("text", "") for b in (params.get("prompt") or []) if b.get("type") == "text")
        if "trigger-permissions" in prompt_text:
            trace["mcp_perm_outcome"] = request_perm("perm-mcp", sid, {
                "toolCallId": "tc-mcp",
                "kind": "other",
                "title": f"mcp__{se_server}__stateengine_status",
                "rawInput": {"variant": "UseTool", "tool_name": f"mcp__{se_server}__stateengine_status", "tool_input": {}},
                "_meta": {"x.ai/tool": {"version": 1, "name": "use_tool", "kind": "use_tool"}},
            })
            save()
            trace["edit_perm_outcome"] = request_perm("perm-outside", sid, {
                "toolCallId": "tc-edit",
                "kind": "edit",
                "title": f"Edit `{outside}`",
                "rawInput": {"variant": "SearchReplace", "file_path": outside, "old_string": "a", "new_string": "b"},
            })
            save()
        elif "trigger-full-offline" in prompt_text:
            trace["edit_perm_outcome"] = request_perm("perm-full-edit", sid, {
                "toolCallId": "tc-full-edit",
                "kind": "edit",
                "title": f"Edit `{outside}`",
                "rawInput": {"variant": "SearchReplace", "file_path": outside, "old_string": "a", "new_string": "b"},
            })
            save()
            trace["fetch_perm_outcome"] = request_perm("perm-full-fetch", sid, {
                "toolCallId": "tc-full-fetch",
                "kind": "fetch",
                "title": "Fetch https://example.com",
                "rawInput": {"url": "https://example.com"},
            })
            save()
        reply = "grok-done"
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply}},
            },
        })
        history.extend([("user", prompt_text), ("assistant", reply)])
        replay_file = os.environ.get("TEST_GROK_HISTORY")
        if replay_file:
            with open(replay_file, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(history))
        send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
    elif req_id is not None:
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
"#;

const EXPECTED_GROK_ARGV: [&str; 6] = [
    "--no-auto-update",
    "--permission-mode",
    "default",
    "agent",
    "--no-leader",
    "stdio",
];

fn install_fake_grok(bin_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(bin_dir)?;
    let path = bin_dir.join("grok");
    fs::write(&path, FAKE_GROK)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

fn run_se(
    home: &Path,
    cwd: &Path,
    bin_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    remove_env: &[&str],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    provider_home::for_state(&mut cmd, home);
    cmd.current_dir(cwd)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env_remove("TEST_GROK_TRACE")
        .env_remove("TEST_GROK_HISTORY")
        .env_remove("TEST_GROK_OUTSIDE_FILE")
        .arg("--home")
        .arg(home)
        .args(args);
    for key in remove_env {
        cmd.env_remove(key);
    }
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

fn wait_trace_json(
    path: &Path,
    pred: impl Fn(&Value) -> bool,
) -> Result<Value, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(path)
            && let Ok(val) = serde_json::from_str::<Value>(&text)
            && pred(&val)
        {
            return Ok(val);
        }
        thread::sleep(Duration::from_millis(50));
    }
    let last = fs::read_to_string(path).unwrap_or_default();
    Err(format!("timed out waiting for trace predicate; last={last}").into())
}

fn wait_pending_approval(
    home: &Path,
    repo: &Path,
    bin: &Path,
    env: &[(&str, &str)],
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        let (ok, out, _) = run_se(home, repo, bin, &["approve", "--json"], env, &[])?;
        if ok
            && let Ok(v) = serde_json::from_str::<Value>(&out)
            && let Some(items) = v["approvals"].as_array()
            && let Some(first) = items
                .iter()
                .find(|a| a["agent_name"].as_str() == Some("main"))
            && let Some(id) = first["approval_id"].as_str()
        {
            let summary = first["summary"].as_str().unwrap_or("").to_owned();
            return Ok((id.to_owned(), summary));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err("expected pending Owner approval".into())
}

fn wait_captured_reply(
    home: &Path,
    repo: &Path,
    bin: &Path,
    env: &[(&str, &str)],
    needle: &str,
) -> Check {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        let (ok, out, _) = run_se(home, repo, bin, &["history", "--agent", "main"], env, &[])?;
        if ok && out.contains(needle) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!("expected captured reply containing {needle:?}").into())
}

fn expose_trace_env(home: &Path, repo: &Path, bin: &Path, env: &[(&str, &str)]) -> Check {
    let cfg = fs::read_to_string(home.join("config.toml"))?;
    let updated = cfg.replace(
        "\"GROK_OIDC_CLIENT_ID\"",
        "\"GROK_OIDC_CLIENT_ID\", \"TEST_GROK_TRACE\", \"TEST_GROK_HISTORY\", \"TEST_GROK_OUTSIDE_FILE\"",
    );
    fs::write(home.join("config.toml"), updated)?;
    let _ = run_se(home, repo, bin, &["down"], env, &[])?;
    Ok(())
}

#[test]
fn grok_init_locked_fails_closed() -> Check {
    let temp = TempRoot::new("grok-locked")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_grok(&bin)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "grok", "--preset", "locked"],
        &[],
        &["XAI_API_KEY"],
    )?;
    assert!(
        !ok,
        "grok locked must fail closed; stdout={stdout} stderr={stderr}"
    );
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("locked") && combined.contains("grok"),
        "expected clear locked refusal, got: {combined}"
    );
    Ok(())
}

fn verify_stop_and_resume(
    home: &Path,
    repo: &Path,
    bin: &Path,
    trace: &Path,
    env: &[(&str, &str)],
) -> Check {
    let (ok, stdout, stderr) = run_se(home, repo, bin, &["stop", "main"], env, &[])?;
    assert!(ok, "stop failed: stdout={stdout} stderr={stderr}");
    let _ = fs::remove_file(trace);

    let (ok, stdout, stderr) = run_se(
        home,
        repo,
        bin,
        &[
            "launch",
            "main",
            "--resume",
            "--task",
            "follow-up",
            "--detach",
        ],
        env,
        &[],
    )?;
    assert!(ok, "resume failed: stdout={stdout} stderr={stderr}");
    let resumed = wait_trace_json(trace, |v| {
        v["methods"]
            .as_array()
            .is_some_and(|m| m.iter().any(|x| x["method"] == "session/prompt"))
    })?;
    let methods: Vec<&str> = resumed["methods"]
        .as_array()
        .ok_or("methods")?
        .iter()
        .filter_map(|m| m["method"].as_str())
        .collect();
    assert!(
        methods.contains(&"authenticate"),
        "resume methods={methods:?}"
    );
    assert!(
        methods.contains(&"session/load"),
        "resume methods={methods:?}"
    );
    Ok(())
}

fn init_grok_default_with_effort(
    home: &Path,
    repo: &Path,
    bin: &Path,
    env: &[(&str, &str)],
) -> Check {
    let (ok, stdout, stderr) = run_se(
        home,
        repo,
        bin,
        &[
            "init",
            "--harness",
            "grok",
            "--preset",
            "default",
            "--model",
            "grok-4.6",
        ],
        env,
        &[],
    )?;
    assert!(ok, "init failed: stdout={stdout} stderr={stderr}");
    let cfg = fs::read_to_string(home.join("config.toml"))?;
    for flag in EXPECTED_GROK_ARGV {
        assert!(
            cfg.contains(&format!("\"{flag}\"")),
            "missing {flag} in {cfg}"
        );
    }
    assert!(
        !cfg.contains("bypassPermissions"),
        "full must not use bypassPermissions: {cfg}"
    );
    assert!(
        !cfg.contains("[harnesses.grok.permissions.locked]"),
        "cfg={cfg}"
    );
    expose_trace_env(home, repo, bin, env)?;
    let (ok, stdout, stderr) = run_se(
        home,
        repo,
        bin,
        &["config", "set", "agent.main.reasoning_effort", "high"],
        env,
        &[],
    )?;
    assert!(ok, "config set failed: stdout={stdout} stderr={stderr}");
    Ok(())
}

#[test]
fn grok_first_class_auth_retry_permissions_effort_and_resume() -> Check {
    let temp = TempRoot::new("grok-e2e")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    let trace = temp.path().join("trace.json");
    let history = temp.path().join("history.json");
    let outside = temp.path().join("outside-target.txt");
    fs::create_dir_all(&repo)?;
    fs::write(&outside, "secret\n")?;
    install_fake_grok(&bin)?;

    let env = [
        ("XAI_API_KEY", "xai-test-key"),
        ("TEST_GROK_TRACE", trace.to_str().ok_or("utf8")?),
        ("TEST_GROK_HISTORY", history.to_str().ok_or("utf8")?),
        ("TEST_GROK_OUTSIDE_FILE", outside.to_str().ok_or("utf8")?),
    ];
    init_grok_default_with_effort(&home, &repo, &bin, &env)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "launch",
            "main",
            "--task",
            "trigger-permissions",
            "--detach",
        ],
        &env,
        &[],
    )?;
    assert!(ok, "launch failed: stdout={stdout} stderr={stderr}");

    let t = wait_trace_json(&trace, |v| v.get("mcp_perm_outcome").is_some())?;
    assert_eq!(t["argv"], serde_json::json!(EXPECTED_GROK_ARGV));
    assert_eq!(
        t["mcp_perm_outcome"]["result"]["outcome"]["optionId"],
        "allow_once"
    );
    let methods: Vec<&str> = t["methods"]
        .as_array()
        .ok_or("methods")?
        .iter()
        .filter_map(|m| m["method"].as_str())
        .collect();
    assert!(methods.contains(&"authenticate"), "methods={methods:?}");
    assert!(
        methods.contains(&"session/set_model"),
        "methods={methods:?}"
    );
    assert!(
        methods.contains(&"session/set_config_option"),
        "methods={methods:?}"
    );

    let (approval_id, summary) = wait_pending_approval(&home, &repo, &bin, &env)?;
    assert!(
        summary.contains("outside-target.txt"),
        "summary={summary:?}"
    );
    let (ok, stdout, stderr) = run_se(&home, &repo, &bin, &["approve", &approval_id], &env, &[])?;
    assert!(ok, "approve failed: stdout={stdout} stderr={stderr}");
    let t2 = wait_trace_json(&trace, |v| v.get("edit_perm_outcome").is_some())?;
    assert_eq!(
        t2["edit_perm_outcome"]["result"]["outcome"]["optionId"],
        "allow_once"
    );

    wait_captured_reply(&home, &repo, &bin, &env, "grok-done")?;
    verify_stop_and_resume(&home, &repo, &bin, &trace, &env)
}

#[test]
fn grok_non_bypass_full_enforces_acp_network_policy_without_bypass_flag() -> Check {
    let temp = TempRoot::new("grok-full")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    let trace = temp.path().join("trace.json");
    let outside = temp.path().join("outside-target.txt");
    fs::create_dir_all(&repo)?;
    fs::write(&outside, "secret\n")?;
    install_fake_grok(&bin)?;

    let env = [
        ("XAI_API_KEY", "xai-test-key"),
        ("TEST_GROK_TRACE", trace.to_str().ok_or("utf8")?),
        ("TEST_GROK_OUTSIDE_FILE", outside.to_str().ok_or("utf8")?),
    ];
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "grok", "--preset", "default"],
        &env,
        &[],
    )?;
    assert!(ok, "init failed: stdout={stdout} stderr={stderr}");
    expose_trace_env(&home, &repo, &bin, &env)?;

    // Configure a non-bypass `full` profile with network off and Owner approval.
    let mut cfg = fs::read_to_string(home.join("config.toml"))?;
    cfg.push_str(
        r#"
[profiles.full_offline]
sandbox = "workspace-write"
network = false
bypass = false
approval = "on-request"
preset = "full"
"#,
    );
    fs::write(home.join("config.toml"), cfg)?;
    let _ = run_se(&home, &repo, &bin, &["down"], &env, &[])?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["config", "set", "agent.main.profile", "full_offline"],
        &env,
        &[],
    )?;
    assert!(
        ok,
        "config set profile failed: stdout={stdout} stderr={stderr}"
    );

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "launch",
            "main",
            "--task",
            "trigger-full-offline",
            "--detach",
        ],
        &env,
        &[],
    )?;
    assert!(ok, "launch full failed: stdout={stdout} stderr={stderr}");

    // Non-bypass `full` must still launch with `--permission-mode default` so ACP policy runs:
    // the edit auto-approves via allow_once, while off-network `fetch` pauses for Owner approval.
    let t = wait_trace_json(&trace, |v| v.get("edit_perm_outcome").is_some())?;
    assert_eq!(t["argv"], serde_json::json!(EXPECTED_GROK_ARGV));
    assert_eq!(
        t["edit_perm_outcome"]["result"]["outcome"]["optionId"],
        "allow_once"
    );

    let (approval_id, summary) = wait_pending_approval(&home, &repo, &bin, &env)?;
    assert!(
        summary.contains("example.com"),
        "expected fetch approval summary, got {summary:?}"
    );
    let (ok, stdout, stderr) = run_se(&home, &repo, &bin, &["deny", &approval_id], &env, &[])?;
    assert!(ok, "deny failed: stdout={stdout} stderr={stderr}");
    let t2 = wait_trace_json(&trace, |v| v.get("fetch_perm_outcome").is_some())?;
    assert_eq!(
        t2["fetch_perm_outcome"]["result"]["outcome"]["optionId"],
        "reject_once"
    );
    Ok(())
}

#[test]
fn grok_unauthenticated_and_invalid_key_surface_remedy() -> Check {
    for (label, key) in [("missing-key", None), ("invalid-key", Some("invalid-key"))] {
        let temp = TempRoot::new(&format!("grok-auth-{label}"))?;
        let home = temp.path().join("home");
        let repo = temp.path().join("repo");
        let bin = temp.path().join("bin");
        fs::create_dir_all(&repo)?;
        install_fake_grok(&bin)?;

        let mut env = Vec::new();
        let mut remove = Vec::new();
        if let Some(k) = key {
            env.push(("XAI_API_KEY", k));
        } else {
            remove.push("XAI_API_KEY");
        }
        let (ok, stdout, stderr) = run_se(
            &home,
            &repo,
            &bin,
            &["init", "--harness", "grok", "--preset", "default"],
            &env,
            &remove,
        )?;
        assert!(ok, "{label} init failed: stdout={stdout} stderr={stderr}");
        let (ok, stdout, stderr) = run_se(
            &home,
            &repo,
            &bin,
            &["launch", "main", "--task", "hello", "--detach"],
            &env,
            &remove,
        )?;
        assert!(
            !ok,
            "{label} launch must fail; stdout={stdout} stderr={stderr}"
        );
        let combined = format!("{stdout}\n{stderr}");
        assert!(
            combined.contains("grok login") && combined.contains("XAI_API_KEY"),
            "{label}: expected grok login / XAI_API_KEY remedy, got: {combined}"
        );
    }
    Ok(())
}

#[test]
fn grok_legacy_catalog_argv_upgrades_automatically_while_custom_argv_is_preserved() -> Check {
    use se_config::config_policy::ConfigFile;
    let legacy: ConfigFile = toml::from_str(
        r#"
version = 1

[harnesses.grok]
driver = "acp-stdio"
command = "grok"
arguments = ["--no-auto-update", "agent", "stdio"]

[harnesses.grok.permissions.default]
arguments = []
mode = ""

[harnesses.grok.permissions.full]
arguments = []
mode = ""

[profiles.full]
sandbox = "workspace-write"
preset = "full"
"#,
    )?;
    assert_eq!(
        legacy.acp_settings(Some("grok"), "default")?.arguments,
        EXPECTED_GROK_ARGV
    );
    assert_eq!(
        legacy.acp_settings(Some("grok"), "full")?.arguments,
        EXPECTED_GROK_ARGV
    );

    let split_custom: ConfigFile = toml::from_str(
        r#"
version = 1

[harnesses.grok]
driver = "acp-stdio"
command = "grok"
arguments = ["--no-auto-update"]

[harnesses.grok.permissions.default]
arguments = ["agent", "stdio"]
mode = ""
"#,
    )?;
    assert_eq!(
        split_custom
            .acp_settings(Some("grok"), "default")?
            .arguments,
        vec!["--no-auto-update", "agent", "stdio"]
    );

    let custom: ConfigFile = toml::from_str(
        r#"
version = 1

[harnesses.grok]
driver = "acp-stdio"
command = "grok"
arguments = ["--no-auto-update", "agent", "--debug", "stdio"]

[harnesses.grok.permissions.default]
arguments = []
mode = ""
"#,
    )?;
    assert_eq!(
        custom.acp_settings(Some("grok"), "default")?.arguments,
        vec!["--no-auto-update", "agent", "--debug", "stdio"]
    );
    Ok(())
}
