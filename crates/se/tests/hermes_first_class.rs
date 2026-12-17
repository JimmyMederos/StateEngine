#![cfg(target_os = "linux")]
//! End-to-end CLI tests for first-class Hermes Agent (`hermes acp`) support:
//! - `se init --harness hermes --preset default --model anthropic/claude-sonnet-4`
//! - `se config set agent.main.reasoning_effort high`
//! - `modes` (`default`/`accept_edits`/`dont_ask`) + disjoint `configOptions`
//!   (`edit_approval_policy`: `ask`/`workspace_session`/`session`)
//! - `session/set_model`, `session/set_config_option("reasoning_effort", "high")`,
//!   multi-file V4A patch outside workspace pausing for Owner approval
//! - non-bypass `full` (`network = false`, `approval = "on-request"`) keeps `mode = "default"`
//! - `se init --harness hermes --preset locked` fails closed
//! - legacy unmodified stock `[harnesses.hermes]` upgrades automatically while custom entries stay intact
//! - unauthenticated launch surfaces `hermes model` / `hermes acp --setup` remedy

#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use se_config::config_policy::ConfigFile;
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

const FAKE_HERMES: &str = r#"#!/usr/bin/env python3
import json, os, sys

dump = os.environ.get("TEST_HERMES_TRACE")
outside = os.environ.get("TEST_HERMES_OUTSIDE_FILE", "/tmp/hermes-outside.txt")
inside = os.environ.get("TEST_HERMES_INSIDE_FILE", "inside.txt")
fail_auth = os.environ.get("TEST_HERMES_FAIL_AUTH") == "1"
trace = {"argv": sys.argv[1:], "methods": []}
mode = "default"
policy_map = {"default": "ask", "accept_edits": "workspace_session", "dont_ask": "session"}
effort = "default"
history = []

def save():
    if dump:
        with open(dump, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(trace))

def record_method(method, params):
    entry = {"method": method}
    for key in ("modeId", "modelId", "configId", "value", "sessionId"):
        if key in params:
            entry[key] = params[key]
    if method in ("session/new", "session/load"):
        servers = params.get("mcpServers") or []
        entry["http_mcp"] = any(s.get("type") == "http" for s in servers)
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

def modes_obj():
    return {
        "currentModeId": mode,
        "availableModes": [
            {"id": "default", "name": "Default"},
            {"id": "accept_edits", "name": "Accept Edits"},
            {"id": "dont_ask", "name": "Don't Ask"},
        ],
    }

def config_options_obj():
    return [
        {
            "id": "edit_approval_policy",
            "name": "Edits",
            "category": "mode",
            "type": "select",
            "currentValue": policy_map[mode],
            "options": [
                {"value": "ask", "name": "Default"},
                {"value": "workspace_session", "name": "Accept Edits"},
                {"value": "session", "name": "Don't Ask"},
            ],
        },
        {
            "id": "reasoning_effort",
            "name": "Reasoning effort",
            "category": "thought_level",
            "type": "select",
            "currentValue": effort,
            "options": [
                {"value": "default", "name": "default"},
                {"value": "low", "name": "low"},
                {"value": "medium", "name": "medium"},
                {"value": "high", "name": "high"},
                {"value": "xhigh", "name": "xhigh"},
            ],
        },
    ]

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
    if method == "initialize":
        auth_methods = [{"id": "hermes-setup", "name": "Configure Hermes provider", "type": "terminal"}]
        if not fail_auth:
            auth_methods.insert(0, {"id": "openrouter", "name": "openrouter runtime credentials"})
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": 1,
                "agentCapabilities": {"loadSession": True},
                "authMethods": auth_methods,
            },
        })
    elif method == "session/new":
        if fail_auth:
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "Authentication required"}})
        else:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "sessionId": "hermes-session-1",
                    "modes": modes_obj(),
                    "configOptions": config_options_obj(),
                },
            })
    elif method == "session/load":
        mode = "dont_ask"
        replay_file = os.environ.get("TEST_HERMES_HISTORY")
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
            "result": {"modes": modes_obj(), "configOptions": config_options_obj()},
        })
    elif method == "session/set_mode":
        mode = params.get("modeId", mode)
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
    elif method == "session/set_model":
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
    elif method == "session/set_config_option":
        if params.get("configId") == "reasoning_effort":
            effort = params.get("value", effort)
        send({"jsonrpc": "2.0", "id": req_id, "result": {"configOptions": config_options_obj()}})
    elif method == "session/prompt":
        sid = params.get("sessionId")
        prompt_text = "".join(b.get("text", "") for b in (params.get("prompt") or []) if b.get("type") == "text")
        if "trigger-v4a-outside" in prompt_text:
            patch_body = f"*** Update File: {inside}\n@@\n-a\n+b\n*** Add File: {outside}\n+escaped\n"
            send({
                "jsonrpc": "2.0",
                "id": "perm-v4a",
                "method": "session/request_permission",
                "params": {
                    "sessionId": sid,
                    "toolCall": {
                        "toolCallId": "edit-approval-1",
                        "kind": "edit",
                        "title": f"Approve edit: {inside}, {outside}",
                        "content": [{"type": "diff", "path": f"{inside}, {outside}", "oldText": None, "newText": patch_body}],
                        "rawInput": {"tool": "patch", "arguments": {"mode": "patch", "patch": patch_body}},
                    },
                    "options": [
                        {"optionId": "allow_once", "name": "Allow edit", "kind": "allow_once"},
                        {"optionId": "deny", "name": "Deny", "kind": "reject_once"},
                    ],
                },
            })
            trace["edit_perm_outcome"] = wait_response("perm-v4a")
            save()
        reply = "hermes-done"
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply}},
            },
        })
        history.extend([("user", prompt_text), ("assistant", reply)])
        replay_file = os.environ.get("TEST_HERMES_HISTORY")
        if replay_file:
            with open(replay_file, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(history))
        send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
    elif req_id is not None:
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
"#;

fn install_fake_hermes(bin_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(bin_dir)?;
    let path = bin_dir.join("hermes");
    fs::write(&path, FAKE_HERMES)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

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
        .env_remove("TEST_HERMES_TRACE")
        .env_remove("TEST_HERMES_HISTORY")
        .env_remove("TEST_HERMES_INSIDE_FILE")
        .env_remove("TEST_HERMES_OUTSIDE_FILE")
        .env_remove("TEST_HERMES_FAIL_AUTH")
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
        let (ok, out, _) = run_se(home, repo, bin, &["approve", "--json"], env)?;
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
        let (ok, out, _) = run_se(home, repo, bin, &["history", "--agent", "main"], env)?;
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
        "\"XAI_API_KEY\"",
        "\"XAI_API_KEY\", \"TEST_HERMES_TRACE\", \"TEST_HERMES_HISTORY\", \"TEST_HERMES_INSIDE_FILE\", \"TEST_HERMES_OUTSIDE_FILE\", \"TEST_HERMES_FAIL_AUTH\"",
    );
    fs::write(home.join("config.toml"), updated)?;
    let _ = run_se(home, repo, bin, &["down"], env)?;
    Ok(())
}

#[test]
fn hermes_init_locked_fails_closed() -> Check {
    let temp = TempRoot::new("hermes-locked")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_hermes(&bin)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "hermes", "--preset", "locked"],
        &[],
    )?;
    assert!(
        !ok,
        "hermes locked must fail closed; stdout={stdout} stderr={stderr}"
    );
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("locked") && combined.contains("hermes"),
        "expected clear locked refusal, got: {combined}"
    );
    Ok(())
}

fn verify_stop_and_resume_resets_mode(
    home: &Path,
    repo: &Path,
    bin: &Path,
    trace: &Path,
    env: &[(&str, &str)],
) -> Check {
    let (ok, stdout, stderr) = run_se(home, repo, bin, &["stop", "main"], env)?;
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
        methods.contains(&"session/load"),
        "resume methods={methods:?}"
    );
    assert!(
        methods.contains(&"session/set_mode"),
        "resuming a session in dont_ask must enforce mode=default: {methods:?}"
    );
    Ok(())
}

#[test]
fn hermes_first_class_disjoint_modes_model_effort_v4a_approval_and_resume() -> Check {
    let temp = TempRoot::new("hermes-e2e")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    let trace = temp.path().join("trace.json");
    let history = temp.path().join("history.json");
    let inside = repo.join("inside.txt");
    let outside = temp.path().join("outside-target.txt");
    fs::create_dir_all(&repo)?;
    fs::write(&inside, "a\n")?;
    install_fake_hermes(&bin)?;

    let env = [
        ("TEST_HERMES_TRACE", trace.to_str().ok_or("utf8")?),
        ("TEST_HERMES_HISTORY", history.to_str().ok_or("utf8")?),
        ("TEST_HERMES_INSIDE_FILE", inside.to_str().ok_or("utf8")?),
        ("TEST_HERMES_OUTSIDE_FILE", outside.to_str().ok_or("utf8")?),
    ];
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "init",
            "--harness",
            "hermes",
            "--preset",
            "default",
            "--model",
            "anthropic/claude-sonnet-4",
        ],
        &env,
    )?;
    assert!(ok, "init failed: stdout={stdout} stderr={stderr}");
    let cfg = fs::read_to_string(home.join("config.toml"))?;
    assert!(
        !cfg.contains("model_environment = \"HERMES_MODEL\""),
        "cfg={cfg}"
    );
    assert!(cfg.contains("mode = \"default\""), "cfg={cfg}");
    assert!(
        !cfg.contains("[harnesses.hermes.permissions.locked]"),
        "cfg={cfg}"
    );

    expose_trace_env(&home, &repo, &bin, &env)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["config", "set", "agent.main.reasoning_effort", "high"],
        &env,
    )?;
    assert!(ok, "config set failed: stdout={stdout} stderr={stderr}");

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "launch",
            "main",
            "--task",
            "trigger-v4a-outside",
            "--detach",
        ],
        &env,
    )?;
    assert!(ok, "launch failed: stdout={stdout} stderr={stderr}");

    let (approval_id, summary) = wait_pending_approval(&home, &repo, &bin, &env)?;
    assert!(
        summary.contains("outside-target.txt"),
        "summary={summary:?}"
    );
    let (ok, stdout, stderr) = run_se(&home, &repo, &bin, &["approve", &approval_id], &env)?;
    assert!(ok, "approve failed: stdout={stdout} stderr={stderr}");

    let t = wait_trace_json(&trace, |v| v.get("edit_perm_outcome").is_some())?;
    assert_eq!(
        t["edit_perm_outcome"]["result"]["outcome"]["optionId"],
        "allow_once"
    );
    let methods = t["methods"].as_array().ok_or("methods")?;
    assert!(
        methods
            .iter()
            .any(|m| m["method"] == "session/new" && m["http_mcp"] == true)
    );
    assert!(
        methods
            .iter()
            .any(|m| m["method"] == "session/set_model"
                && m["modelId"] == "anthropic/claude-sonnet-4")
    );
    assert!(
        methods
            .iter()
            .any(|m| m["method"] == "session/set_config_option"
                && m["configId"] == "reasoning_effort"
                && m["value"] == "high")
    );

    wait_captured_reply(&home, &repo, &bin, &env, "hermes-done")?;
    verify_stop_and_resume_resets_mode(&home, &repo, &bin, &trace, &env)
}

#[test]
fn hermes_unauthenticated_launch_surfaces_setup_remedy() -> Check {
    let temp = TempRoot::new("hermes-unauth")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_hermes(&bin)?;

    let env = [("TEST_HERMES_FAIL_AUTH", "1")];
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "hermes", "--preset", "default"],
        &env,
    )?;
    assert!(ok, "init failed: stdout={stdout} stderr={stderr}");
    expose_trace_env(&home, &repo, &bin, &env)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "hello", "--detach"],
        &env,
    )?;
    assert!(
        !ok,
        "unauthenticated launch must fail; stdout={stdout} stderr={stderr}"
    );
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("hermes model") && combined.contains("hermes acp --setup"),
        "expected Hermes setup remedy, got: {combined}"
    );
    Ok(())
}

#[test]
fn hermes_legacy_stock_descriptor_upgrades_while_custom_descriptor_is_preserved() -> Check {
    let legacy: ConfigFile = toml::from_str(
        r#"
version = 1

[harnesses.hermes]
driver = "acp-stdio"
command = "hermes"
arguments = ["acp"]
environment = ["HERMES_HOME", "HERMES_MODEL", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENAI_BASE_URL"]
model_environment = "HERMES_MODEL"
unadvertised_http_mcp = true

[harnesses.hermes.permissions.default]
arguments = []
mode = ""

[harnesses.hermes.permissions.full]
arguments = []
mode = ""

[profiles.full]
sandbox = "workspace-write"
preset = "full"
"#,
    )?;
    for profile in ["default", "full"] {
        let settings = legacy.acp_settings(Some("hermes"), profile)?;
        assert_eq!(settings.mode, "default");
        assert_eq!(settings.model_environment, None);
        assert_eq!(settings.environment.len(), 6);
        assert!(
            !settings
                .environment
                .iter()
                .any(|k| k == "GEMINI_API_KEY" || k == "XAI_API_KEY")
        );
    }

    let custom: ConfigFile = toml::from_str(
        r#"
version = 1

[harnesses.hermes]
driver = "acp-stdio"
command = "hermes"
arguments = ["acp"]
model_environment = "CUSTOM_MODEL"

[harnesses.hermes.permissions.default]
arguments = []
mode = "accept_edits"

[harnesses.hermes.permissions.custom_empty]
arguments = []
mode = ""

[profiles.custom_empty]
sandbox = "workspace-write"
preset = "default"
"#,
    )?;
    let custom_settings = custom.acp_settings(Some("hermes"), "default")?;
    assert_eq!(custom_settings.mode, "accept_edits");
    assert_eq!(
        custom_settings.model_environment.as_deref(),
        Some("CUSTOM_MODEL")
    );
    let custom_empty = custom.acp_settings(Some("hermes"), "custom_empty")?;
    assert_eq!(custom_empty.mode, "");
    assert_eq!(
        custom_empty.model_environment.as_deref(),
        Some("CUSTOM_MODEL")
    );

    let legacy_full_offline: ConfigFile = toml::from_str(
        r#"
version = 1

[harnesses.hermes]
driver = "acp-stdio"
command = "hermes"
arguments = ["acp"]
environment = ["HERMES_HOME", "HERMES_MODEL", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENAI_BASE_URL"]
model_environment = "HERMES_MODEL"
unadvertised_http_mcp = true

[harnesses.hermes.permissions.full]
arguments = []
mode = ""

[profiles.full_offline]
sandbox = "workspace-write"
preset = "full"
network = false
approval = "on-request"
"#,
    )?;
    let full_offline = legacy_full_offline.acp_settings(Some("hermes"), "full_offline")?;
    assert_eq!(full_offline.mode, "default");
    assert_eq!(full_offline.model_environment, None);

    Ok(())
}

#[test]
fn hermes_custom_descriptors_are_not_upgraded() -> Check {
    // Custom command, non-empty permission.environment, custom model_environment,
    // or empty/trimmed env allowlists must stay completely untouched.
    for (label, cfg_toml, expected_model_env) in [
        (
            "custom-cmd",
            r#"
version = 1
[harnesses.hermes]
driver = "acp-stdio"
command = "/usr/local/bin/my-hermes"
arguments = ["acp"]
environment = ["HERMES_HOME", "HERMES_MODEL", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENAI_BASE_URL"]
model_environment = "HERMES_MODEL"
[harnesses.hermes.permissions.default]
arguments = []
mode = ""
"#,
            Some("HERMES_MODEL"),
        ),
        (
            "custom-perm-env",
            r#"
version = 1
[harnesses.hermes]
driver = "acp-stdio"
command = "hermes"
arguments = ["acp"]
environment = ["HERMES_HOME", "HERMES_MODEL", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENAI_BASE_URL"]
model_environment = "HERMES_MODEL"
[harnesses.hermes.permissions.default]
arguments = []
environment = { HERMES_PROFILE = "custom" }
mode = ""
"#,
            Some("HERMES_MODEL"),
        ),
        (
            "custom-model-env",
            r#"
version = 1
[harnesses.hermes]
driver = "acp-stdio"
command = "hermes"
arguments = ["acp"]
environment = ["HERMES_HOME", "HERMES_MODEL", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENAI_BASE_URL"]
model_environment = "CUSTOM_MODEL"
[harnesses.hermes.permissions.default]
arguments = []
mode = ""
"#,
            Some("CUSTOM_MODEL"),
        ),
        (
            "empty-env-allowlist",
            r#"
version = 1
[harnesses.hermes]
driver = "acp-stdio"
command = "hermes"
arguments = ["acp"]
environment = []
model_environment = "HERMES_MODEL"
[harnesses.hermes.permissions.default]
arguments = []
mode = ""
"#,
            Some("HERMES_MODEL"),
        ),
        (
            "trimmed-env-allowlist",
            r#"
version = 1
[harnesses.hermes]
driver = "acp-stdio"
command = "hermes"
arguments = ["acp"]
environment = ["HERMES_HOME", "OPENROUTER_API_KEY"]
model_environment = "HERMES_MODEL"
[harnesses.hermes.permissions.default]
arguments = []
mode = ""
"#,
            Some("HERMES_MODEL"),
        ),
    ] {
        let cfg: ConfigFile = toml::from_str(cfg_toml)?;
        let expected_env = cfg.harness("hermes")?.environment.clone();
        let s = cfg.acp_settings(Some("hermes"), "default")?;
        assert_eq!(s.mode, "", "{label} must preserve empty mode");
        assert_eq!(
            s.model_environment.as_deref(),
            expected_model_env,
            "{label}"
        );
        assert_eq!(
            s.environment, expected_env,
            "{label} must preserve env allowlist"
        );
    }
    Ok(())
}
