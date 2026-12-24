//! End-to-end tests for first-class Amp (`amp` via `amp-acp`) harness support
//! through the compiled `se` binary.
#[cfg(target_os = "linux")]
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use se_config::config_policy::ConfigFile;
use se_types::Provider;
#[cfg(target_os = "linux")]
use serde_json::Value;
#[cfg(target_os = "linux")]
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[cfg(target_os = "linux")]
const AMP_MODEL_SONNET: &str = "anthropic/claude-sonnet-4";

#[cfg(target_os = "linux")]
const FAKE_AMP_ACP_JS: &str = r#"#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const readline = require("node:readline");

const tracePath = process.env.TEST_AMP_TRACE || "";
const stateDir = process.env.AMP_ACP_STATE_DIR || "";
function trace(kind, payload) {
  if (!tracePath) return;
  fs.appendFileSync(tracePath, JSON.stringify({ kind, payload }) + "\n");
}
function send(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

trace("startup", {
  argv: process.argv.slice(2),
  has_api_key: Boolean(process.env.AMP_API_KEY),
  amp_home: process.env.AMP_HOME || "",
  has_state_dir: Boolean(stateDir),
  has_cli_path: Boolean(process.env.AMP_CLI_PATH),
  has_settings_file: Boolean(process.env.AMP_SETTINGS_FILE),
});

let execEnv = "orb";
let permMode = "bypass";
let model = "default";
let effort = "auto";
let authenticated = Boolean(process.env.AMP_API_KEY);

function configOptions() {
  return [
    {
      type: "select",
      id: "execution-environment",
      name: "Execution Environment",
      category: "mode",
      currentValue: execEnv,
      options: [
        { value: "local", name: "Local" },
        { value: "orb", name: "Orb" },
      ],
    },
    {
      type: "select",
      id: "permission",
      name: "Permissions",
      category: "mode",
      currentValue: permMode,
      options: [
        { value: "default", name: "Default" },
        { value: "bypass", name: "Bypass" },
      ],
    },
    {
      type: "select",
      id: "amp-model",
      name: "Model",
      category: "model",
      currentValue: model,
      options: [
        { value: "default", name: "Default" },
        { value: "anthropic/claude-sonnet-4", name: "Claude Sonnet 4" },
      ],
    },
    {
      type: "select",
      id: "reasoning-effort",
      name: "Reasoning Effort",
      category: "thought_level",
      currentValue: effort,
      options: [
        { value: "auto", name: "Auto" },
        { value: "high", name: "High" },
      ],
    },
  ];
}

function historyFile(sid) {
  return stateDir ? path.join(stateDir, `${sid}.json`) : "";
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }
  const { id, method, params } = msg;
  if (method === "initialize") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: 1,
        agentInfo: { name: "amp-acp", title: "Amp ACP Agent", version: "0.13.0" },
        agentCapabilities: {
          loadSession: true,
          mcpCapabilities: { http: true, sse: true },
          promptCapabilities: { image: true, embeddedContext: true },
        },
        authMethods: [{ id: "setup", name: "Amp API Key Setup" }],
      },
    });
    return;
  }
  if (method === "authenticate") {
    trace("authenticate", { methodId: params?.methodId || "" });
    if (process.env.AMP_API_KEY) {
      authenticated = true;
      send({ jsonrpc: "2.0", id, result: {} });
    } else {
      send({ jsonrpc: "2.0", id, error: { code: -32000, message: "Authentication required" } });
    }
    return;
  }
  if (method === "session/new") {
    const mcpServers = (params?.mcpServers || []).map((s) => ({
      name: s.name,
      type: s.type || "stdio",
      has_auth_header: Array.isArray(s.headers) && s.headers.some((h) => h.name === "Authorization"),
    }));
    trace("session/new", { mcp_servers: mcpServers });
    execEnv = "orb";
    permMode = "bypass";
    send({
      jsonrpc: "2.0",
      id,
      result: { sessionId: "S-amp-e2e-1", configOptions: configOptions() },
    });
    return;
  }
  if (method === "session/load") {
    trace("session/load", { sessionId: params?.sessionId || "" });
    // Simulate a persisted thread whose saved metadata had orb + bypass.
    execEnv = "orb";
    permMode = "bypass";
    const hf = historyFile(params?.sessionId || "");
    if (hf && fs.existsSync(hf)) {
      const items = JSON.parse(fs.readFileSync(hf, "utf8"));
      for (const item of items) {
        send({
          jsonrpc: "2.0",
          method: "session/update",
          params: {
            sessionId: params.sessionId,
            update: {
              sessionUpdate: item.role === "user" ? "user_message_chunk" : "agent_message_chunk",
              content: { type: "text", text: item.text },
            },
          },
        });
      }
    }
    send({
      jsonrpc: "2.0",
      id,
      result: { configOptions: configOptions() },
    });
    return;
  }
  if (method === "session/set_model") {
    trace("session/set_model", { modelId: params?.modelId || "" });
    send({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
    return;
  }
  if (method === "session/set_config_option") {
    const cid = params?.configId || "";
    const val = params?.value || "";
    trace("session/set_config_option", { configId: cid, value: val });
    if (cid === "execution-environment") execEnv = val;
    if (cid === "permission") permMode = val;
    if (cid === "amp-model") model = val;
    if (cid === "reasoning-effort") effort = val;
    send({ jsonrpc: "2.0", id, result: { configOptions: configOptions() } });
    return;
  }
  if (method === "session/prompt") {
    if (!authenticated) {
      send({ jsonrpc: "2.0", id, error: { code: -32000, message: "Authentication required" } });
      return;
    }
    const promptText = (params?.prompt || []).map((p) => p.text || "").join("");
    const tag = promptText.trim().split(/\s+/).pop() || "";
    const reply = `amp:${execEnv}:${permMode}:${model}:${effort}:${tag}`;
    const hf = historyFile(params?.sessionId || "");
    if (hf) {
      fs.mkdirSync(path.dirname(hf), { recursive: true });
      const prev = fs.existsSync(hf) ? JSON.parse(fs.readFileSync(hf, "utf8")) : [];
      prev.push({ role: "user", text: promptText }, { role: "assistant", text: reply });
      fs.writeFileSync(hf, JSON.stringify(prev));
    }
    send({
      jsonrpc: "2.0",
      method: "session/update",
      params: {
        sessionId: params.sessionId,
        update: { sessionUpdate: "agent_message_chunk", content: { type: "text", text: reply } },
      },
    });
    send({ jsonrpc: "2.0", id, result: { stopReason: "end_turn" } });
    return;
  }
  if (id !== undefined) {
    send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unsupported ${method}` } });
  }
});
"#;

#[cfg(target_os = "linux")]
struct TempRoot(PathBuf);

#[cfg(target_os = "linux")]
impl TempRoot {
    fn new(label: &str) -> Check<Self> {
        let dir = std::env::temp_dir().join(format!(
            "se-amp-e2e-{label}-{}-{}",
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
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
fn init_git_repo(repo: &Path) -> Check {
    fs::create_dir_all(repo)?;
    let status = Command::new("git")
        .args(["init", "-q"])
        .current_dir(repo)
        .status()?;
    assert!(status.success(), "git init failed");
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_fake_amp_acp_package(prefix: &Path) -> Check<PathBuf> {
    let bin_dir = prefix.join("bin");
    let pkg_dir = prefix.join("lib/node_modules/amp-acp");
    let dist_dir = pkg_dir.join("dist");
    fs::create_dir_all(&bin_dir)?;
    fs::create_dir_all(&dist_dir)?;
    fs::write(
        pkg_dir.join("package.json"),
        r#"{"name":"amp-acp","version":"0.13.0","bin":{"amp-acp":"dist/index.js"}}"#,
    )?;
    let entry = dist_dir.join("index.js");
    fs::write(&entry, FAKE_AMP_ACP_JS)?;
    fs::set_permissions(&entry, fs::Permissions::from_mode(0o755))?;
    std::os::unix::fs::symlink(&entry, bin_dir.join("amp-acp"))?;
    Ok(bin_dir)
}

#[cfg(target_os = "linux")]
fn run_se(
    home: &Path,
    repo: &Path,
    bin_dir: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Check<(bool, String, String)> {
    let base_path = std::env::var("PATH").unwrap_or_default();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    provider_home::for_state(&mut cmd, home);
    cmd.current_dir(repo)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env_remove("AMP_API_KEY")
        .env_remove("AMP_HOME")
        .env_remove("AMP_ACP_STATE_DIR")
        .env_remove("AMP_CLI_PATH")
        .env_remove("AMP_SETTINGS_FILE")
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
        if ok
            && let Ok(val) = serde_json::from_str::<Value>(&stdout)
            && val["items"].as_array().is_some_and(|items| {
                items.iter().any(|item| {
                    item.pointer("/payload/body/text")
                        .and_then(Value::as_str)
                        .is_some_and(|text| text.contains(needle))
                })
            })
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for history {needle:?}; last: {stdout}").into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(target_os = "linux")]
fn wait_for_status_contains(
    home: &Path,
    repo: &Path,
    bin_dir: &Path,
    extra_env: &[(&str, &str)],
    needle: &str,
) -> Check<String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (ok, stdout, _) = run_se(
            home,
            repo,
            bin_dir,
            extra_env,
            &["agent", "show", "main", "--json"],
        )?;
        if ok && stdout.contains(needle) {
            return Ok(stdout);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for status {needle:?}; last: {stdout}").into());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(target_os = "linux")]
fn enable_amp_trace(home: &Path, repo: &Path, bin: &Path, env: &[(&str, &str)]) -> Check {
    let cfg_path = home.join("config.toml");
    let mut cfg: ConfigFile = toml::from_str(&fs::read_to_string(&cfg_path)?)?;
    let desc = cfg
        .harnesses
        .get_mut("amp")
        .ok_or("missing amp harness in config.toml")?;
    assert!(
        desc.arguments
            .first()
            .is_some_and(|a| a.ends_with("amp-acp/dist/index.js")),
        "expected amp-acp/dist/index.js entrypoint, got: {:?}",
        desc.arguments
    );
    desc.environment.push("TEST_AMP_TRACE".into());
    fs::write(&cfg_path, toml::to_string(&cfg)?)?;
    let (ok, out, err) = run_se(home, repo, bin, env, &["down"])?;
    assert!(ok, "down failed: {out}{err}");
    Ok(())
}

#[cfg(target_os = "linux")]
fn assert_amp_trace(trace: &Path) -> Check {
    let events: Vec<Value> = fs::read_to_string(trace)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let startup = events
        .iter()
        .find(|e| e["kind"] == "startup")
        .ok_or("missing startup event")?;
    assert_eq!(startup["payload"]["has_api_key"], true);
    assert_eq!(startup["payload"]["has_state_dir"], true);
    assert_eq!(startup["payload"]["has_cli_path"], false);
    assert_eq!(startup["payload"]["has_settings_file"], false);
    let new_ev = events
        .iter()
        .find(|e| e["kind"] == "session/new")
        .ok_or("missing session/new event")?;
    assert!(
        new_ev["payload"]["mcp_servers"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|s| {
                s["name"]
                    .as_str()
                    .and_then(|n| n.strip_prefix("stateengine_"))
                    .is_some_and(|h| h.len() == 8 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                    && s["type"] == "http"
                    && s["has_auth_header"] == true
            })),
        "expected authenticated HTTP per-launch stateengine MCP on session/new: {new_ev}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "session/load" && e["payload"]["sessionId"] == "S-amp-e2e-1"),
        "expected session/load on resume"
    );
    let cfgs: Vec<(&str, &str)> = events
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
        cfgs,
        vec![
            ("execution-environment", "local"),
            ("amp-model", AMP_MODEL_SONNET),
            ("reasoning-effort", "high"),
            ("execution-environment", "local"),
            ("amp-model", AMP_MODEL_SONNET),
            ("reasoning-effort", "high"),
        ]
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn amp_locked_and_default_presets_refuse_fail_closed() -> Check {
    for (label, args, expected_profile) in [
        (
            "locked",
            vec!["init", "--harness", "amp", "--preset", "locked"],
            "locked",
        ),
        (
            "default-explicit",
            vec!["init", "--harness", "amp", "--preset", "default"],
            "default",
        ),
    ] {
        let root = TempRoot::new(label)?;
        let home = root.path().join("home");
        let repo = root.path().join("repo");
        let bin = install_fake_amp_acp_package(&root.path().join("prefix"))?;
        init_git_repo(&repo)?;
        let (ok, stdout, stderr) = run_se(&home, &repo, &bin, &[], &args)?;
        assert!(!ok, "{label}: amp must fail closed for {expected_profile}");
        let combined = format!("{stdout}{stderr}");
        assert!(
            combined.contains("has no mapping for launch profile")
                && combined.contains(expected_profile)
                && combined.contains("amp")
                && combined.contains("--preset full"),
            "{label}: expected actionable mapping refusal, got: {combined}"
        );
        assert!(
            !home.join("config.toml").exists(),
            "{label}: refused init must not write config.toml"
        );
    }

    // Existing home pinned to `default` ACP profile must also refuse `se init --harness amp` without `--preset`.
    let root = TempRoot::new("default-existing-home")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = install_fake_amp_acp_package(&root.path().join("prefix"))?;
    init_git_repo(&repo)?;
    fs::create_dir_all(&home)?;
    let cfg_path = home.join("config.toml");
    let original_cfg = "version = 1\n\n[providers.acp]\nprofile = \"default\"\n";
    fs::write(&cfg_path, original_cfg)?;
    let (ok, stdout, stderr) = run_se(&home, &repo, &bin, &[], &["init", "--harness", "amp"])?;
    assert!(
        !ok,
        "existing default home must refuse amp without --preset full"
    );
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("has no mapping for launch profile")
            && combined.contains("default")
            && combined.contains("amp")
            && combined.contains("--preset full"),
        "expected actionable mapping refusal on existing default home, got: {combined}"
    );
    assert_eq!(
        fs::read_to_string(&cfg_path)?,
        original_cfg,
        "refused init must leave existing config.toml unchanged"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn amp_first_class_init_launch_reset_model_effort_and_resume() -> Check {
    let root = TempRoot::new("e2e")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = install_fake_amp_acp_package(&root.path().join("prefix"))?;
    let trace = root.path().join("trace.jsonl");
    let amp_state = root.path().join("amp-state");
    let amp_home = root.path().join("amp-home");
    init_git_repo(&repo)?;
    let trace_s = trace.to_string_lossy().into_owned();
    let state_s = amp_state.to_string_lossy().into_owned();
    let amp_home_s = amp_home.to_string_lossy().into_owned();
    let env = [
        ("TEST_AMP_TRACE", trace_s.as_str()),
        ("AMP_API_KEY", "amp-e2e-fake-key"),
        ("AMP_HOME", amp_home_s.as_str()),
        ("AMP_ACP_STATE_DIR", state_s.as_str()),
        ("AMP_CLI_PATH", "/should/be/stripped/amp"),
        ("AMP_SETTINGS_FILE", "/should/be/stripped/settings.json"),
    ];
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &env,
        &[
            "init",
            "--harness",
            "amp",
            "--preset",
            "full",
            "--model",
            AMP_MODEL_SONNET,
        ],
    )?;
    assert!(ok, "init failed: {out}{err}");
    enable_amp_trace(&home, &repo, &bin, &env)?;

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
        &["launch", "main", "--task", "first", "--detach"],
    )?;
    assert!(ok, "launch failed: {out}{err}");
    wait_for_history_contains(
        &home,
        &repo,
        &bin,
        &env,
        &format!("amp:local:bypass:{AMP_MODEL_SONNET}:high:first"),
    )?;
    let (ok, out, err) = run_se(&home, &repo, &bin, &env, &["stop", "main"])?;
    assert!(ok, "stop failed: {out}{err}");

    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &env,
        &["launch", "main", "--resume", "--task", "second", "--detach"],
    )?;
    assert!(ok, "resume failed: {out}{err}");
    wait_for_history_contains(
        &home,
        &repo,
        &bin,
        &env,
        &format!("amp:local:bypass:{AMP_MODEL_SONNET}:high:second"),
    )?;
    let (ok, out, err) = run_se(&home, &repo, &bin, &env, &["down"])?;
    assert!(ok, "final down failed: {out}{err}");
    assert_amp_trace(&trace)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn amp_unauthenticated_prompt_surfaces_remedy_gated_on_forwarded_env() -> Check {
    let root = TempRoot::new("unauth")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = install_fake_amp_acp_package(&root.path().join("prefix"))?;
    init_git_repo(&repo)?;
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &[],
        &["init", "--harness", "amp", "--preset", "full"],
    )?;
    assert!(ok, "init failed: {out}{err}");
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &[],
        &["launch", "main", "--task", "hello", "--detach"],
    )?;
    assert!(ok, "launch failed before prompt: {out}{err}");
    let status = wait_for_status_contains(&home, &repo, &bin, &[], "authentication-required")?;
    assert!(
        status.contains("amp login") && status.contains("AMP_API_KEY"),
        "expected Amp remedy with AMP_API_KEY: {status}"
    );

    let cfg_path = home.join("config.toml");
    let mut cfg: ConfigFile = toml::from_str(&fs::read_to_string(&cfg_path)?)?;
    let amp_env = &mut cfg
        .harnesses
        .get_mut("amp")
        .ok_or("missing amp harness")?
        .environment;
    let before = amp_env.len();
    amp_env.retain(|v| v != "AMP_API_KEY");
    assert_eq!(amp_env.len() + 1, before);
    fs::write(&cfg_path, toml::to_string(&cfg)?)?;
    let (ok, out, err) = run_se(&home, &repo, &bin, &[], &["down"])?;
    assert!(ok, "down failed: {out}{err}");

    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &[],
        &["launch", "main", "--task", "hello", "--detach"],
    )?;
    assert!(ok, "second launch failed before prompt: {out}{err}");
    let status2 = wait_for_status_contains(&home, &repo, &bin, &[], "authentication-required")?;
    assert!(
        status2.contains("amp login") && !status2.contains("AMP_API_KEY"),
        "expected Amp remedy without AMP_API_KEY when unforwarded: {status2}"
    );
    let (ok, out, err) = run_se(&home, &repo, &bin, &[], &["down"])?;
    assert!(ok, "final down failed: {out}{err}");
    Ok(())
}

#[test]
fn amp_delegation_shorthand_resolves_to_acp() -> Check {
    let configured_full: ConfigFile = toml::from_str(
        r#"
version = 1

[profiles.full]
preset = "full"

[harnesses.amp]
driver = "acp-stdio"
command = "node"
[harnesses.amp.permissions.full]

[delegation]
allow = ["amp"]
"#,
    )?;
    assert!(
        configured_full
            .delegation
            .is_allowed(Provider::Acp, Some("amp"), "full")
    );
    assert!(
        !configured_full
            .delegation
            .is_allowed(Provider::Acp, Some("amp"), "default")
    );

    let unconfigured: ConfigFile = toml::from_str(
        r#"
version = 1

[delegation]
allow = ["amp"]
"#,
    )?;
    assert!(
        unconfigured
            .delegation
            .is_allowed(Provider::Acp, Some("amp"), "default")
    );
    assert!(
        !unconfigured
            .delegation
            .is_allowed(Provider::Acp, Some("amp"), "full")
    );
    Ok(())
}
