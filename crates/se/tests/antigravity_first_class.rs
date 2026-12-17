#![cfg(target_os = "linux")]
//! End-to-end CLI tests for first-class Antigravity (`agy acp`) support:
//! - `se init --harness antigravity --preset default --model test-model`
//! - `se config set agent.main.reasoning_effort high`
//! - `--cli_dir_name stateengine-default`, `-32000` `authenticate("gemini-api-key")` retry,
//!   `"auto"` -> `"default"` `session/set_mode`, `session/set_model`, and `thought_level`
//! - `se init --harness antigravity --preset locked` fails closed
//! - unauthenticated `-32000` (and ambient GCP env without `AGY_ADC_AUTH`) surfaces `agy login` remedy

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

const FAKE_ANTIGRAVITY: &str = r#"#!/usr/bin/env python3
import json, os, sys

dump = os.environ.get("TEST_AGY_TRACE")
trace = {"argv": sys.argv[1:], "methods": []}
authed = False
current_mode = "auto"

def save():
    if dump:
        with open(dump, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(trace))

save()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    trace["methods"].append({"method": method, "params": params})
    save()
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": 1,
                "agentCapabilities": {
                    "loadSession": True,
                    "mcpCapabilities": {"http": True},
                },
                "authMethods": [
                    {"id": "oauth-personal", "name": "Continue with Google"},
                    {"id": "gemini-api-key", "name": "Gemini API key"},
                    {"id": "agent-platform", "name": "Agent Platform"},
                ],
            },
        }
    elif method == "authenticate":
        if params.get("methodId") == "gemini-api-key" and os.environ.get("GEMINI_API_KEY"):
            authed = True
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        elif params.get("methodId") == "agent-platform":
            resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": "failed to load Application Default Credentials"}}
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "Authentication required"}}
    elif method == "session/new":
        if not authed:
            resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "Authentication required"}}
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "sessionId": "agy-session-1",
                    "modes": {
                        "currentModeId": current_mode,
                        "availableModes": [
                            {"id": "default", "name": "Default"},
                            {"id": "accept-edits", "name": "Accept edits"},
                            {"id": "auto", "name": "Auto"},
                            {"id": "plan", "name": "Plan"},
                        ],
                    },
                    "configOptions": [
                        {
                            "id": "thought_level",
                            "category": "thought_level",
                            "type": "select",
                            "currentValue": "low",
                            "options": [
                                {"value": "low", "name": "Low"},
                                {"value": "high", "name": "High"},
                            ],
                        }
                    ],
                },
            }
    elif method == "session/set_mode":
        if os.path.exists(os.path.join(os.path.dirname(__file__), "fail_set_mode_32000")):
            resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "mode rejected"}}
        else:
            current_mode = params.get("modeId", current_mode)
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
    elif method == "session/set_model":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
    elif method == "session/set_config_option":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "configOptions": [
                    {
                        "id": "thought_level",
                        "category": "thought_level",
                        "type": "select",
                        "currentValue": params.get("value", "low"),
                    }
                ]
            },
        }
    elif req_id is not None:
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#;

fn isolated_se(
    home: &Path,
    cwd: &Path,
    bin_dir: &Path,
) -> Result<Command, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.current_dir(cwd);
    for key in [
        "SE_HOME",
        "STATEENGINE_HOME",
        "SE_PROJECT",
        "SE_CONFIG",
        "SE_LOG",
        "SE_SESSION",
        "CLAUDECODE",
        "CODEX_THREAD_ID",
        "CODEX_CI",
        "GEMINI_API_KEY",
        "GOOGLE_GEMINI_BASE_URL",
        "AGY_ADC_AUTH",
        "GOOGLE_CLOUD_PROJECT",
        "GOOGLE_CLOUD_LOCATION",
        "GOOGLE_CLOUD_QUOTA_PROJECT",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "TEST_AGY_TRACE",
    ] {
        cmd.env_remove(key);
    }
    provider_home::for_state(&mut cmd, home);
    let current = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![bin_dir.to_path_buf()];
    paths.extend(std::env::split_paths(&current));
    cmd.env("PATH", std::env::join_paths(paths)?);
    cmd.args(["--home", &home.display().to_string()]);
    Ok(cmd)
}

fn run_json(
    home: &Path,
    cwd: &Path,
    bin_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut cmd = isolated_se(home, cwd, bin_dir)?;
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args(args).arg("--json");
    let out = cmd.output()?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
    }
    Ok(serde_json::from_str(&stdout)?)
}

fn install_fake_agy(bin_dir: &Path) -> Check {
    fs::create_dir_all(bin_dir)?;
    let agy_bin = bin_dir.join("agy");
    fs::write(&agy_bin, FAKE_ANTIGRAVITY)?;
    fs::set_permissions(&agy_bin, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn wait_and_assert_trace(trace: &Path) -> Check {
    let deadline = Instant::now() + Duration::from_secs(15);
    let observed: Value = loop {
        if let Ok(text) = fs::read_to_string(trace)
            && let Ok(val) = serde_json::from_str::<Value>(&text)
            && val["methods"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|m| m["method"] == "session/set_config_option")
            })
        {
            break val;
        }
        assert!(Instant::now() < deadline, "timed out waiting for agy trace");
        thread::sleep(Duration::from_millis(50));
    };

    let argv: Vec<&str> = observed["argv"]
        .as_array()
        .ok_or("argv array")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(argv, vec!["acp", "--cli_dir_name", "stateengine-default"]);

    let methods = observed["methods"].as_array().ok_or("methods array")?;
    let names: Vec<&str> = methods
        .iter()
        .filter_map(|m| m["method"].as_str())
        .collect();
    assert!(
        names.starts_with(&[
            "initialize",
            "session/new",
            "authenticate",
            "session/new",
            "session/set_mode",
            "session/set_model",
            "session/set_config_option",
        ]),
        "unexpected RPC order: {names:?}"
    );
    assert_eq!(methods[2]["params"]["methodId"], "gemini-api-key");
    assert_eq!(methods[4]["params"]["modeId"], "default");
    assert_eq!(methods[5]["params"]["modelId"], "test-model");
    assert_eq!(methods[6]["params"]["configId"], "thought_level");
    assert_eq!(methods[6]["params"]["value"], "high");
    Ok(())
}

#[test]
fn antigravity_default_launch_authenticates_switches_mode_and_applies_model_and_effort() -> Check {
    let root = TempRoot::new("antigravity-default-e2e")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin_dir = root.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_agy(&bin_dir)?;

    let trace = root.path().join("agy_trace.json");
    let _init = run_json(
        &home,
        &repo,
        &bin_dir,
        &[
            "init",
            "--repo",
            &repo.display().to_string(),
            "--harness",
            "antigravity",
            "--preset",
            "default",
            "--model",
            "test-model",
        ],
        &[],
    )?;
    let _effort = run_json(
        &home,
        &repo,
        &bin_dir,
        &["config", "set", "agent.main.reasoning_effort", "high"],
        &[],
    )?;

    let cfg_path = home.join("config.toml");
    let before = fs::read_to_string(&cfg_path)?;
    let after = before.replace("\"AGY_ADC_AUTH\"", "\"AGY_ADC_AUTH\", \"TEST_AGY_TRACE\"");
    assert_ne!(before, after, "config.toml must include antigravity entry");
    fs::write(&cfg_path, after)?;

    let trace_str = trace.display().to_string();
    let _up = run_json(
        &home,
        &repo,
        &bin_dir,
        &["up"],
        &[
            ("GEMINI_API_KEY", "fake-test-gemini-key"),
            ("TEST_AGY_TRACE", &trace_str),
        ],
    )?;
    let _launch = run_json(&home, &repo, &bin_dir, &["launch", "main", "--detach"], &[])?;
    wait_and_assert_trace(&trace)?;
    let _down = run_json(&home, &repo, &bin_dir, &["down"], &[])?;
    Ok(())
}

#[test]
fn antigravity_locked_fails_closed_and_unauth_surfaces_login_remedy_even_with_ambient_gcp_env()
-> Check {
    let root = TempRoot::new("antigravity-unauth-e2e")?;
    let repo = root.path().join("repo");
    let bin_dir = root.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_agy(&bin_dir)?;

    let locked_home = root.path().join("home-locked");
    let mut locked_init = isolated_se(&locked_home, &repo, &bin_dir)?;
    locked_init.args([
        "init",
        "--repo",
        &repo.display().to_string(),
        "--harness",
        "antigravity",
        "--preset",
        "locked",
    ]);
    let locked_out = locked_init.output()?;
    assert!(
        !locked_out.status.success(),
        "antigravity --preset locked must fail closed"
    );
    let locked_text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&locked_out.stdout),
        String::from_utf8_lossy(&locked_out.stderr)
    );
    assert!(
        locked_text.contains("[harnesses.antigravity.permissions.locked]"),
        "expected missing locked mapping error:\n{locked_text}"
    );

    let home = root.path().join("home");
    let _init = run_json(
        &home,
        &repo,
        &bin_dir,
        &[
            "init",
            "--repo",
            &repo.display().to_string(),
            "--harness",
            "antigravity",
            "--preset",
            "default",
        ],
        &[],
    )?;
    // Ambient GCP vars without AGY_ADC_AUTH=true must NOT hijack auth into failing ADC.
    let unauth = run_failed_launch(
        &home,
        &repo,
        &bin_dir,
        &[
            ("GOOGLE_CLOUD_PROJECT", "ambient-project"),
            ("GOOGLE_CLOUD_LOCATION", "us-central1"),
        ],
    )?;
    assert!(
        unauth.contains("agy login") && unauth.contains("GEMINI_API_KEY"),
        "expected Antigravity auth remedy in output:\n{unauth}"
    );

    // Explicit AGY_ADC_AUTH=true whose authenticate fails with -32603 also gets the login remedy.
    let adc = run_failed_launch(
        &home,
        &repo,
        &bin_dir,
        &[
            ("AGY_ADC_AUTH", "true"),
            ("GOOGLE_CLOUD_PROJECT", "ambient-project"),
            ("GOOGLE_CLOUD_LOCATION", "us-central1"),
        ],
    )?;
    assert!(
        adc.contains("agy login") && adc.contains("AGY_ADC_AUTH=true"),
        "expected Antigravity auth remedy on failed ADC authenticate:\n{adc}"
    );

    // A -32000 error from session/set_mode must NOT attach the agy login remedy.
    let marker = bin_dir.join("fail_set_mode_32000");
    fs::write(&marker, "1")?;
    let set_mode = run_failed_launch(
        &home,
        &repo,
        &bin_dir,
        &[("GEMINI_API_KEY", "test-api-key-only")],
    );
    let _ = fs::remove_file(&marker);
    let set_mode = set_mode?;
    assert!(
        set_mode.contains("rejected session/set_mode") && !set_mode.contains("agy login"),
        "session/set_mode -32000 must report mode rejection without agy login remedy:\n{set_mode}"
    );
    Ok(())
}

fn run_failed_launch(
    home: &Path,
    repo: &Path,
    bin_dir: &Path,
    up_env: &[(&str, &str)],
) -> Result<String, Box<dyn std::error::Error>> {
    let _up = run_json(home, repo, bin_dir, &["up"], up_env)?;
    let mut launch = isolated_se(home, repo, bin_dir)?;
    launch.args(["launch", "main", "--detach"]);
    let out = launch.output()?;
    let _down = run_json(home, repo, bin_dir, &["down"], &[])?;
    assert!(!out.status.success(), "expected launch to fail");
    Ok(format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ))
}
