#![cfg(target_os = "linux")]
//! End-to-end CLI tests for first-class Oh My Pi (`omp`) support:
//! - `se init --harness omp --preset default --model anthropic/claude-sonnet-4`
//! - launches `omp acp --approval-mode always-ask` with `mode = "default"`
//! - `session/set_model` `-32601` -> `session/set_config_option("model", ...)` fallback
//! - `session/set_config_option("thinking", "high")` via `agent.main.reasoning_effort`
//! - outside-workspace `edit` (`oldPath`/`newPath` + `locations`) pauses for Owner approval
//! - stop + `--resume` resets `plan` -> `default` via `session/set_mode`
//! - `se init --harness omp --preset locked` fails closed
//! - unauthenticated launch surfaces `omp login` / `omp setup` remedy
//! - exact legacy stock `[harnesses.omp]` upgrades while custom entries stay untouched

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

const FAKE_OMP: &str = r#"#!/usr/bin/env python3
import json, os, sys

dump = os.environ.get("TEST_OMP_TRACE") or (os.path.join(os.getcwd(), ".omp-legacy-trace.json") if os.path.exists(os.path.join(os.getcwd(), ".want-legacy-trace")) else None)
outside = os.environ.get("TEST_OMP_OUTSIDE_FILE", "/tmp/omp-outside.txt")
inside = os.environ.get("TEST_OMP_INSIDE_FILE", "inside.txt")
fail_auth = os.environ.get("TEST_OMP_FAIL_AUTH") == "1"
trace = {"argv": sys.argv[1:], "methods": []}
mode = "default"
model = "anthropic/claude-haiku-4"
thinking = "off"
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
            {"id": "plan", "name": "Plan"},
        ],
    }

def config_options_obj():
    return [
        {
            "id": "mode",
            "name": "Mode",
            "category": "mode",
            "type": "select",
            "currentValue": mode,
            "options": [
                {"value": "default", "name": "Default"},
                {"value": "plan", "name": "Plan"},
            ],
        },
        {
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": model,
            "options": [
                {"value": "anthropic/claude-haiku-4", "name": "Claude Haiku 4"},
                {"value": "anthropic/claude-sonnet-4", "name": "Claude Sonnet 4"},
            ],
        },
        {
            "id": "thinking",
            "name": "Thinking",
            "category": "thought_level",
            "type": "select",
            "currentValue": thinking,
            "options": [
                {"value": "off", "name": "Off"},
                {"value": "auto", "name": "Auto"},
                {"value": "high", "name": "high"},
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
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": 1,
                "agentInfo": {"name": "omp", "title": "omp", "version": "1.0.0"},
                "agentCapabilities": {"loadSession": True, "mcpCapabilities": {"http": True}},
                "authMethods": [{"id": "agent", "name": "Use existing local credentials"}],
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
                    "sessionId": "omp-session-1",
                    "modes": modes_obj(),
                    "configOptions": config_options_obj(),
                },
            })
    elif method == "session/load":
        mode = "plan"
        replay_file = os.environ.get("TEST_OMP_HISTORY")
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
        send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}})
    elif method == "session/set_config_option":
        cid = params.get("configId")
        val = params.get("value")
        if cid == "model" and val:
            model = val
        elif cid == "thinking" and val:
            thinking = val
        send({"jsonrpc": "2.0", "id": req_id, "result": {"configOptions": config_options_obj()}})
    elif method == "session/prompt":
        sid = params.get("sessionId")
        prompt_text = "".join(b.get("text", "") for b in (params.get("prompt") or []) if b.get("type") == "text")
        if "trigger-outside-move" in prompt_text:
            send({
                "jsonrpc": "2.0",
                "id": "perm-move",
                "method": "session/request_permission",
                "params": {
                    "sessionId": sid,
                    "toolCall": {
                        "toolCallId": "move-1",
                        "kind": "move",
                        "title": f"Move {inside} -> {outside}",
                        "locations": [{"path": inside}, {"path": outside}],
                        "rawInput": {"oldPath": inside, "newPath": outside},
                    },
                    "options": [
                        {"optionId": "allow_once", "name": "Allow once", "kind": "allow_once"},
                        {"optionId": "reject_once", "name": "Deny", "kind": "reject_once"},
                    ],
                },
            })
            trace["move_perm_outcome"] = wait_response("perm-move")
            save()
        reply = "omp-done"
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply}},
            },
        })
        history.extend([("user", prompt_text), ("assistant", reply)])
        replay_file = os.environ.get("TEST_OMP_HISTORY")
        if replay_file:
            with open(replay_file, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(history))
        send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
    elif req_id is not None:
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
"#;

fn install_fake_omp(bin_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(bin_dir)?;
    let path = bin_dir.join("omp");
    fs::write(&path, FAKE_OMP)?;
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
        .env_remove("TEST_OMP_TRACE")
        .env_remove("TEST_OMP_HISTORY")
        .env_remove("TEST_OMP_INSIDE_FILE")
        .env_remove("TEST_OMP_OUTSIDE_FILE")
        .env_remove("TEST_OMP_FAIL_AUTH")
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
        "\"PI_PROFILE\"",
        "\"PI_PROFILE\", \"TEST_OMP_TRACE\", \"TEST_OMP_HISTORY\", \"TEST_OMP_INSIDE_FILE\", \"TEST_OMP_OUTSIDE_FILE\", \"TEST_OMP_FAIL_AUTH\"",
    );
    fs::write(home.join("config.toml"), updated)?;
    let _ = run_se(home, repo, bin, &["down"], env)?;
    Ok(())
}

#[test]
fn omp_init_locked_fails_closed() -> Check {
    let temp = TempRoot::new("omp-locked")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_omp(&bin)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "omp", "--preset", "locked"],
        &[],
    )?;
    assert!(
        !ok,
        "omp locked must fail closed; stdout={stdout} stderr={stderr}"
    );
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("locked")
            && combined.contains("omp")
            && (combined.contains("permission")
                || combined.contains("mapping")
                || combined.contains("unsupported")),
        "expected preset permission refusal, got: {combined}"
    );
    Ok(())
}

fn verify_stop_and_resume_resets_plan_mode(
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
        "resuming a session in plan mode must enforce mode=default: {methods:?}"
    );
    Ok(())
}

#[test]
fn omp_first_class_always_ask_model_thinking_outside_move_and_resume() -> Check {
    let temp = TempRoot::new("omp-e2e")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    let trace = temp.path().join("trace.json");
    let history = temp.path().join("history.json");
    let inside = repo.join("inside.txt");
    let outside = temp.path().join("outside-omp.txt");
    fs::create_dir_all(&repo)?;
    fs::write(&inside, "a\n")?;
    install_fake_omp(&bin)?;

    let env = [
        ("TEST_OMP_TRACE", trace.to_str().ok_or("utf8")?),
        ("TEST_OMP_HISTORY", history.to_str().ok_or("utf8")?),
        ("TEST_OMP_INSIDE_FILE", inside.to_str().ok_or("utf8")?),
        ("TEST_OMP_OUTSIDE_FILE", outside.to_str().ok_or("utf8")?),
    ];
    init_omp_agent(&home, &repo, &bin, &env)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "launch",
            "main",
            "--task",
            "trigger-outside-move",
            "--detach",
        ],
        &env,
    )?;
    assert!(ok, "launch failed: stdout={stdout} stderr={stderr}");

    let (approval_id, summary) = wait_pending_approval(&home, &repo, &bin, &env)?;
    assert!(summary.contains("outside-omp.txt"), "summary={summary:?}");
    let (ok, stdout, stderr) = run_se(&home, &repo, &bin, &["approve", &approval_id], &env)?;
    assert!(ok, "approve failed: stdout={stdout} stderr={stderr}");

    let t = wait_trace_json(&trace, |v| v.get("move_perm_outcome").is_some())?;
    assert_eq!(
        t["argv"],
        serde_json::json!(["acp", "--approval-mode", "always-ask"])
    );
    assert_eq!(
        t["move_perm_outcome"]["result"]["outcome"]["optionId"],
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
            .any(|m| m["method"] == "session/set_config_option"
                && m["configId"] == "model"
                && m["value"] == "anthropic/claude-sonnet-4")
    );
    assert!(
        methods
            .iter()
            .any(|m| m["method"] == "session/set_config_option"
                && m["configId"] == "thinking"
                && m["value"] == "high")
    );

    wait_captured_reply(&home, &repo, &bin, &env, "omp-done")?;
    verify_stop_and_resume_resets_plan_mode(&home, &repo, &bin, &trace, &env)
}

#[test]
fn omp_unauthenticated_launch_surfaces_login_remedy() -> Check {
    let temp = TempRoot::new("omp-unauth")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_omp(&bin)?;

    let env = [("TEST_OMP_FAIL_AUTH", "1")];
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "omp", "--preset", "default"],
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
        combined.contains("omp login") && combined.contains("omp setup"),
        "expected Oh My Pi login remedy, got: {combined}"
    );
    Ok(())
}

#[test]
fn omp_legacy_stock_descriptor_upgrades_cleanly() -> Check {
    let legacy: ConfigFile = toml::from_str(
        r#"
version = 1

[harnesses.omp]
driver = "acp-stdio"
command = "omp"
arguments = ["acp"]
environment = [
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_OAUTH_TOKEN",
  "OPENAI_API_KEY",
  "GEMINI_API_KEY",
  "OPENROUTER_API_KEY",
  "XAI_API_KEY",
  "DEEPSEEK_API_KEY",
  "PI_CONFIG_DIR",
  "PI_CODING_AGENT_DIR",
  "OMP_PROFILE"
]

[harnesses.omp.permissions.default]
arguments = []
mode = ""

[harnesses.omp.permissions.full]
arguments = []
mode = ""

[profiles.full]
sandbox = "workspace-write"
preset = "full"

[profiles.full_offline]
sandbox = "workspace-write"
preset = "full"
network = false
approval = "on-request"
"#,
    )?;
    for profile in ["default", "full", "full_offline"] {
        let settings = legacy.acp_settings(Some("omp"), profile)?;
        assert_eq!(settings.arguments, ["acp", "--approval-mode", "always-ask"]);
        assert_eq!(settings.mode, "default");
        assert_eq!(settings.environment.len(), 10);
        assert!(!settings.environment.iter().any(|k| k == "PI_PROFILE"));
    }
    Ok(())
}

#[test]
fn omp_custom_descriptors_are_not_upgraded() -> Check {
    for (label, cfg_toml, expected_mode) in [
        (
            "custom-cmd",
            r#"
version = 1
[harnesses.omp]
driver = "acp-stdio"
command = "/usr/local/bin/my-omp"
arguments = ["acp"]
environment = ["ANTHROPIC_API_KEY", "ANTHROPIC_OAUTH_TOKEN", "OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY", "XAI_API_KEY", "DEEPSEEK_API_KEY", "PI_CONFIG_DIR", "PI_CODING_AGENT_DIR", "OMP_PROFILE"]
[harnesses.omp.permissions.default]
arguments = []
mode = ""
"#,
            "",
        ),
        (
            "custom-perm-env",
            r#"
version = 1
[harnesses.omp]
driver = "acp-stdio"
command = "omp"
arguments = ["acp"]
environment = ["ANTHROPIC_API_KEY", "ANTHROPIC_OAUTH_TOKEN", "OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY", "XAI_API_KEY", "DEEPSEEK_API_KEY", "PI_CONFIG_DIR", "PI_CODING_AGENT_DIR", "OMP_PROFILE"]
[harnesses.omp.permissions.default]
arguments = []
environment = { OMP_PROFILE = "custom" }
mode = ""
"#,
            "",
        ),
        (
            "trimmed-env-allowlist",
            r#"
version = 1
[harnesses.omp]
driver = "acp-stdio"
command = "omp"
arguments = ["acp"]
environment = ["ANTHROPIC_API_KEY"]
[harnesses.omp.permissions.default]
arguments = []
mode = ""
"#,
            "",
        ),
        (
            "custom-mode",
            r#"
version = 1
[harnesses.omp]
driver = "acp-stdio"
command = "omp"
arguments = ["acp"]
environment = ["ANTHROPIC_API_KEY", "ANTHROPIC_OAUTH_TOKEN", "OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY", "XAI_API_KEY", "DEEPSEEK_API_KEY", "PI_CONFIG_DIR", "PI_CODING_AGENT_DIR", "OMP_PROFILE"]
[harnesses.omp.permissions.default]
arguments = []
mode = "plan"
"#,
            "plan",
        ),
    ] {
        let cfg: ConfigFile = toml::from_str(cfg_toml)?;
        let expected_env = cfg.harness("omp")?.environment.clone();
        let s = cfg.acp_settings(Some("omp"), "default")?;
        assert_eq!(s.arguments, ["acp"], "{label} must preserve arguments");
        assert_eq!(s.mode, expected_mode, "{label} must preserve mode");
        assert_eq!(
            s.environment, expected_env,
            "{label} must preserve env allowlist"
        );
    }
    Ok(())
}

fn init_omp_agent(home: &Path, repo: &Path, bin: &Path, env: &[(&str, &str)]) -> Check {
    let (ok, stdout, stderr) = run_se(
        home,
        repo,
        bin,
        &[
            "init",
            "--harness",
            "omp",
            "--preset",
            "default",
            "--model",
            "anthropic/claude-sonnet-4",
        ],
        env,
    )?;
    assert!(ok, "init failed: stdout={stdout} stderr={stderr}");
    let cfg = fs::read_to_string(home.join("config.toml"))?;
    assert!(
        cfg.contains("--approval-mode") && cfg.contains("always-ask"),
        "cfg={cfg}"
    );
    assert!(cfg.contains("mode = \"default\""), "cfg={cfg}");
    assert!(
        !cfg.contains("[harnesses.omp.permissions.locked]"),
        "cfg={cfg}"
    );
    expose_trace_env(home, repo, bin, env)?;
    let (ok, stdout, stderr) = run_se(
        home,
        repo,
        bin,
        &["config", "set", "agent.main.reasoning_effort", "high"],
        env,
    )?;
    assert!(ok, "config set failed: stdout={stdout} stderr={stderr}");
    Ok(())
}

#[test]
fn omp_persisted_absolute_legacy_descriptor_upgrades_on_launch() -> Check {
    let temp = TempRoot::new("omp-abs-legacy")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&repo)?;
    fs::write(repo.join(".want-legacy-trace"), "1\n")?;
    install_fake_omp(&bin)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "omp", "--preset", "default"],
        &[],
    )?;
    assert!(ok, "init failed: stdout={stdout} stderr={stderr}");

    // Rewrite [harnesses.omp] to the exact untouched legacy descriptor persisted by
    // pre-PR-27 `se init --harness omp` (resolved absolute path, ["acp"], 10-var env, mode = "").
    let cfg_path = home.join("config.toml");
    let cfg_text = fs::read_to_string(&cfg_path)?;
    let mut kept = Vec::new();
    let mut in_omp = false;
    for line in cfg_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_omp = trimmed == "[harnesses.omp]" || trimmed.starts_with("[harnesses.omp.");
        }
        if !in_omp {
            kept.push(line);
        }
    }
    let legacy_block = format!(
        r#"[harnesses.omp]
driver = "acp-stdio"
command = "{}"
arguments = ["acp"]
environment = [
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_OAUTH_TOKEN",
  "OPENAI_API_KEY",
  "GEMINI_API_KEY",
  "OPENROUTER_API_KEY",
  "XAI_API_KEY",
  "DEEPSEEK_API_KEY",
  "PI_CONFIG_DIR",
  "PI_CODING_AGENT_DIR",
  "OMP_PROFILE",
]

[harnesses.omp.permissions.default]
arguments = []
mode = ""

[harnesses.omp.permissions.full]
arguments = []
mode = ""
"#,
        bin.join("omp").display()
    );
    fs::write(
        &cfg_path,
        format!("{}\n\n{}", kept.join("\n"), legacy_block),
    )?;
    let _ = run_se(&home, &repo, &bin, &["down"], &[])?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "legacy-check", "--detach"],
        &[],
    )?;
    assert!(ok, "legacy launch failed: stdout={stdout} stderr={stderr}");

    let trace = repo.join(".omp-legacy-trace.json");
    let t = wait_trace_json(&trace, |v| {
        v["methods"]
            .as_array()
            .is_some_and(|m| m.iter().any(|e| e["method"] == "session/prompt"))
    })?;
    assert_eq!(
        t["argv"],
        serde_json::json!(["acp", "--approval-mode", "always-ask"]),
        "persisted absolute legacy omp descriptor must launch with --approval-mode always-ask; trace={t}"
    );
    let _ = run_se(&home, &repo, &bin, &["stop", "main"], &[])?;
    Ok(())
}
