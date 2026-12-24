//! End-to-end CLI tests for first-class Muse Code (`muse`) support:
//! - `se init --harness muse --preset default --model muse-spark-test`
//! - launches `muse acp --model muse-spark-test` with `MUSE_NO_AUTO_UPDATE=1`
//! - switches Muse's default `onRequest` mode to `promptUnmatched` via `session/set_mode`
//! - does not call `session/set_model` (uses CLI `--model` flag)
//! - pauses outside-workspace `edit` for Owner approval (`se approve`)
//! - stop + `--resume` runs `session/load` and re-enforces `promptUnmatched`
//! - `se init --harness muse --preset locked` fails closed
//! - unauthenticated `-32000` surfaces `muse login`, `muse auth set --api-key-stdin`, and `META_API_KEY`
//! - `[delegation].allow = ["muse"]` shorthand resolves cleanly to ACP

#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use se_config::config_policy::ConfigFile;
use se_types::Provider;
#[cfg(any(target_os = "linux", windows))]
use serde_json::Value;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
#[cfg(any(target_os = "linux", windows))]
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(target_os = "linux")]
use std::{
    thread,
    time::{Duration, Instant},
};

type Check = Result<(), Box<dyn std::error::Error>>;

#[cfg(any(target_os = "linux", windows))]
struct TempRoot(PathBuf);
#[cfg(any(target_os = "linux", windows))]
impl TempRoot {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!("se-{label}-{}-{nonce}", std::process::id()));
        #[cfg(target_os = "linux")]
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        #[cfg(windows)]
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
#[cfg(any(target_os = "linux", windows))]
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
const FAKE_MUSE: &str = r#"#!/usr/bin/env python3
import json, os, sys

dump = os.environ.get("TEST_MUSE_TRACE")
outside = os.environ.get("TEST_MUSE_OUTSIDE_FILE", "/tmp/muse-outside.txt")
fail_auth = os.environ.get("TEST_MUSE_FAIL_AUTH") == "1"
trace = {
    "argv": sys.argv[1:],
    "no_auto_update": os.environ.get("MUSE_NO_AUTO_UPDATE"),
    "meta_api_key_present": bool(os.environ.get("META_API_KEY")),
    "methods": [],
}
mode = "onRequest"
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
            {"id": "allowAll", "name": "Allow all"},
            {"id": "promptUnmatched", "name": "Prompt unmatched"},
            {"id": "onRequest", "name": "On request"},
            {"id": "denyUnmatched", "name": "Deny unmatched"},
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
                {"value": "allowAll", "name": "Allow all"},
                {"value": "promptUnmatched", "name": "Prompt unmatched"},
                {"value": "onRequest", "name": "On request"},
                {"value": "denyUnmatched", "name": "Deny unmatched"},
            ],
        }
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
                "agentInfo": {"name": "muse", "version": "1.5.0"},
                "agentCapabilities": {"loadSession": True, "mcpCapabilities": {"http": True, "sse": False}},
                "authMethods": [{"id": "muse-login", "name": "Log in to Muse"}],
            },
        })
    elif method == "session/new":
        if fail_auth:
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "log in to Muse before opening a session"}})
        else:
            mode = "onRequest"
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "sessionId": "muse-session-1",
                    "modes": modes_obj(),
                    "configOptions": config_options_obj(),
                },
            })
    elif method == "session/load":
        mode = "onRequest"
        replay_file = os.environ.get("TEST_MUSE_HISTORY")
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
        sid = params.get("sessionId", "muse-session-1")
        mode = params.get("modeId", mode)
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {"sessionUpdate": "current_mode_update", "currentModeId": mode},
            },
        })
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {"sessionUpdate": "config_option_update", "configOptions": config_options_obj()},
            },
        })
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
    elif method == "session/set_model":
        send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}})
    elif method == "session/prompt":
        sid = params.get("sessionId")
        prompt_text = "".join(b.get("text", "") for b in (params.get("prompt") or []) if b.get("type") == "text")
        if "trigger-outside-edit" in prompt_text:
            send({
                "jsonrpc": "2.0",
                "id": "perm-edit",
                "method": "session/request_permission",
                "params": {
                    "sessionId": sid,
                    "toolCall": {
                        "toolCallId": "edit-1",
                        "kind": "edit",
                        "title": f"Write {outside}",
                        "locations": [{"path": outside}],
                        "rawInput": {"path": outside, "content": "x"},
                    },
                    "options": [
                        {"optionId": "allow_once", "name": "Allow once", "kind": "allow_once"},
                        {"optionId": "reject_once", "name": "Deny", "kind": "reject_once"},
                    ],
                },
            })
            trace["edit_perm_outcome"] = wait_response("perm-edit")
            save()
        reply = "muse-done"
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply}},
            },
        })
        history.extend([("user", prompt_text), ("assistant", reply)])
        replay_file = os.environ.get("TEST_MUSE_HISTORY")
        if replay_file:
            with open(replay_file, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(history))
        send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
    elif req_id is not None:
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
"#;

#[cfg(target_os = "linux")]
fn install_fake_muse(bin_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(bin_dir)?;
    let path = bin_dir.join("muse");
    fs::write(&path, FAKE_MUSE)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

#[cfg(any(target_os = "linux", windows))]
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
        .env_remove("META_API_KEY")
        .env_remove("MUSE_NO_AUTO_UPDATE")
        .env_remove("TEST_MUSE_TRACE")
        .env_remove("TEST_MUSE_HISTORY")
        .env_remove("TEST_MUSE_OUTSIDE_FILE")
        .env_remove("TEST_MUSE_FAIL_AUTH")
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn expose_trace_env(home: &Path, repo: &Path, bin: &Path, env: &[(&str, &str)]) -> Check {
    let cfg = fs::read_to_string(home.join("config.toml"))?;
    let updated = cfg.replace(
        "\"MUSE_INSTALL_DIR\"",
        "\"MUSE_INSTALL_DIR\", \"TEST_MUSE_TRACE\", \"TEST_MUSE_HISTORY\", \"TEST_MUSE_OUTSIDE_FILE\", \"TEST_MUSE_FAIL_AUTH\"",
    );
    assert_ne!(cfg, updated, "config.toml must include MUSE_INSTALL_DIR");
    fs::write(home.join("config.toml"), updated)?;
    let _ = run_se(home, repo, bin, &["down"], env)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_stop_and_resume_re_enforces_prompt_unmatched(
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
    let methods = resumed["methods"].as_array().ok_or("methods")?;
    assert!(methods.iter().any(|m| m["method"] == "session/load"));
    assert!(
        methods
            .iter()
            .any(|m| m["method"] == "session/set_mode" && m["modeId"] == "promptUnmatched"),
        "resume must re-enforce promptUnmatched: {methods:?}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn muse_init_locked_fails_closed() -> Check {
    let temp = TempRoot::new("muse-locked")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_muse(&bin)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "muse", "--preset", "locked"],
        &[],
    )?;
    assert!(
        !ok,
        "muse locked must fail closed; stdout={stdout} stderr={stderr}"
    );
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("[harnesses.muse.permissions.locked]"),
        "expected missing locked mapping error, got: {combined}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn muse_first_class_mode_model_no_auto_update_outside_edit_and_resume() -> Check {
    let temp = TempRoot::new("muse-e2e")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    let trace = temp.path().join("trace.json");
    let history = temp.path().join("history.json");
    let outside = temp.path().join("outside-muse.txt");
    fs::create_dir_all(&repo)?;
    install_fake_muse(&bin)?;

    let env = [
        ("META_API_KEY", "meta-fake-test-key"),
        ("MUSE_NO_AUTO_UPDATE", "0"),
        ("TEST_MUSE_TRACE", trace.to_str().ok_or("utf8")?),
        ("TEST_MUSE_HISTORY", history.to_str().ok_or("utf8")?),
        ("TEST_MUSE_OUTSIDE_FILE", outside.to_str().ok_or("utf8")?),
    ];
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "init",
            "--harness",
            "muse",
            "--preset",
            "default",
            "--model",
            "muse-spark-test",
        ],
        &env,
    )?;
    assert!(ok, "init failed: stdout={stdout} stderr={stderr}");
    let cfg = fs::read_to_string(home.join("config.toml"))?;
    assert!(cfg.contains("mode = \"promptUnmatched\""), "cfg={cfg}");
    assert!(cfg.contains("MUSE_NO_AUTO_UPDATE = \"1\""), "cfg={cfg}");
    assert!(!cfg.contains("[harnesses.muse.permissions.locked]"));
    expose_trace_env(&home, &repo, &bin, &env)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[
            "launch",
            "main",
            "--task",
            "trigger-outside-edit",
            "--detach",
        ],
        &env,
    )?;
    assert!(ok, "launch failed: stdout={stdout} stderr={stderr}");

    let (approval_id, summary) = wait_pending_approval(&home, &repo, &bin, &env)?;
    assert!(summary.contains("outside-muse.txt"), "summary={summary:?}");
    let (ok, stdout, stderr) = run_se(&home, &repo, &bin, &["approve", &approval_id], &env)?;
    assert!(ok, "approve failed: stdout={stdout} stderr={stderr}");

    let t = wait_trace_json(&trace, |v| v.get("edit_perm_outcome").is_some())?;
    assert_eq!(
        t["argv"],
        serde_json::json!(["acp", "--model", "muse-spark-test"])
    );
    assert_eq!(t["no_auto_update"], "1");
    assert_eq!(t["meta_api_key_present"], true);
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
            .any(|m| m["method"] == "session/set_mode" && m["modeId"] == "promptUnmatched")
    );
    assert!(
        !methods.iter().any(|m| m["method"] == "session/set_model"),
        "model_arguments must skip session/set_model: {methods:?}"
    );

    wait_captured_reply(&home, &repo, &bin, &env, "muse-done")?;
    verify_stop_and_resume_re_enforces_prompt_unmatched(&home, &repo, &bin, &trace, &env)
}

#[cfg(target_os = "linux")]
#[test]
fn muse_unauthenticated_launch_surfaces_login_and_api_key_remedy() -> Check {
    let temp = TempRoot::new("muse-unauth")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_muse(&bin)?;

    let env = [("TEST_MUSE_FAIL_AUTH", "1")];
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "muse", "--preset", "default"],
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
        combined.contains("muse login")
            && combined.contains("muse auth set --api-key-stdin")
            && combined.contains("META_API_KEY"),
        "expected Muse Code login remedy, got: {combined}"
    );
    Ok(())
}

#[test]
fn muse_delegation_shorthand_resolves_to_acp() -> Check {
    let cfg: ConfigFile = toml::from_str(
        r#"
version = 1

[delegation]
allow = ["muse"]
"#,
    )?;
    cfg.validate()?;
    assert!(
        cfg.delegation
            .is_allowed(Provider::Acp, Some("muse"), "default")
    );
    Ok(())
}

#[cfg(windows)]
fn build_windows_muse_witness_exe(
    src_dir: &Path,
    dest: &Path,
    tag: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let src = src_dir.join(format!("muse_witness_{tag}.rs"));
    fs::write(
        &src,
        format!(
            r#"fn main() {{
    if let Ok(path) = std::env::var("TEST_MUSE_WITNESS") {{
        let args: Vec<String> = std::env::args().skip(1).collect();
        let no_upd = std::env::var("MUSE_NO_AUTO_UPDATE").unwrap_or_default();
        let _ = std::fs::write(path, format!("{tag}|{{}}|{{}}", args.join(","), no_upd));
    }}
}}"#
        ),
    )?;
    let out = Command::new("rustc")
        .args(["--edition=2021", "-C", "debuginfo=0", "-o"])
        .arg(dest)
        .arg(&src)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "rustc witness build failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

#[cfg(windows)]
fn probe_configured_muse(
    home: &Path,
    repo: &Path,
    bin: &Path,
    expected_status: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    let (ok, out, err) = run_se(home, repo, bin, &["harness", "list", "--json"], &[])?;
    assert!(ok, "harness list failed: {out}\n{err}");
    let list: Value = serde_json::from_str(&out)?;
    let entry = list["harnesses"]
        .as_array()
        .ok_or("harnesses array")?
        .iter()
        .find(|h| h["name"] == "muse" && h["configured"] == true)
        .cloned()
        .ok_or("configured muse entry missing")?;
    assert_eq!(entry["status"], expected_status, "entry={entry}");
    Ok(entry)
}

#[cfg(windows)]
#[test]
fn muse_windows_init_persists_launcher_and_follows_version_rotation() -> Check {
    let temp = TempRoot::new("muse-win-rot")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    let witness = temp.path().join("witness.txt");
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(&bin)?;
    fs::write(bin.join("muse.cmd"), "@echo off\r\n")?;
    fs::write(bin.join(".muse-version"), "1.5.0-R11039.1\r\n")?;
    build_windows_muse_witness_exe(temp.path(), &bin.join("muse-bin-1.5.0-R11039.1.exe"), "v1")?;

    // Locked preset still fails closed on Windows.
    let (ok_lock, out_l, err_l) = run_se(
        &temp.path().join("home-locked"),
        &repo,
        &bin,
        &["init", "--harness", "muse", "--preset", "locked"],
        &[],
    )?;
    assert!(!ok_lock, "locked must fail closed: {out_l}\n{err_l}");
    assert!(format!("{out_l}\n{err_l}").contains("[harnesses.muse.permissions.locked]"));

    // Init persists muse.cmd (not the ephemeral versioned exe).
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "muse", "--preset", "default"],
        &[],
    )?;
    assert!(ok, "init failed: stdout={stdout} stderr={stderr}");
    let cfg_path = home.join("config.toml");
    let cfg_text = fs::read_to_string(&cfg_path)?;
    let cfg: ConfigFile = toml::from_str(&cfg_text)?;
    let saved_cmd = &cfg.harness("muse")?.command;
    assert!(
        saved_cmd.to_ascii_lowercase().ends_with("muse.cmd"),
        "expected stable muse.cmd launcher in config.toml, got {saved_cmd:?}"
    );
    let updated_cfg = cfg_text.replace(
        "\"MUSE_INSTALL_DIR\"",
        "\"MUSE_INSTALL_DIR\", \"TEST_MUSE_WITNESS\"",
    );
    assert_ne!(cfg_text, updated_cfg);
    fs::write(&cfg_path, updated_cfg)?;

    let v1 = probe_configured_muse(&home, &repo, &bin, "available")?;
    assert!(
        v1["executable"]
            .as_str()
            .is_some_and(|p| p.ends_with("muse-bin-1.5.0-R11039.1.exe")),
        "v1={v1}"
    );

    // Simulate Muse self-update removing v1 and writing BOM+CRLF .muse-version for v2.
    fs::remove_file(bin.join("muse-bin-1.5.0-R11039.1.exe"))?;
    fs::write(bin.join(".muse-version"), b"\xef\xbb\xbf1.5.0-R12000.1\r\n")?;
    build_windows_muse_witness_exe(temp.path(), &bin.join("muse-bin-1.5.0-R12000.1.exe"), "v2")?;
    let v2 = probe_configured_muse(&home, &repo, &bin, "available")?;
    assert!(
        v2["executable"]
            .as_str()
            .is_some_and(|p| p.ends_with("muse-bin-1.5.0-R12000.1.exe")),
        "v2={v2}"
    );

    // Real Windows launch through NativeExecutablePin custody + creation_guard + CreateProcessW
    // must execute the rotated v2 PE binary and pass `acp` + `MUSE_NO_AUTO_UPDATE=1`.
    let launch_env = [
        ("TEST_MUSE_WITNESS", witness.to_str().ok_or("utf8")?),
        ("MUSE_NO_AUTO_UPDATE", "0"),
    ];
    let (ok_launch, out_launch, err_launch) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "hi", "--detach"],
        &launch_env,
    )?;
    assert!(!ok_launch, "witness PE exits before ACP handshake");
    let observed = fs::read_to_string(&witness).map_err(|e| {
        format!("rotated v2 witness did not run ({e}); stdout={out_launch}\nstderr={err_launch}")
    })?;
    assert_eq!(observed, "v2|acp|1", "unexpected witness payload");
    let _ = run_se(&home, &repo, &bin, &["down"], &[])?;

    // Corrupt .muse-version surfaces actionable refusal rather than silent absence.
    fs::write(bin.join(".muse-version"), b"../evil\r\n")?;
    let bad = probe_configured_muse(&home, &repo, &bin, "unavailable")?;
    let reason = bad["reason"].as_str().unwrap_or("");
    assert!(
        reason.contains(".muse-version") && reason.contains("reinstall Muse Code"),
        "bad={bad}"
    );
    Ok(())
}
