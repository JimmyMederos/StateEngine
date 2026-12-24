//! End-to-end CLI tests for first-class DeepSeek (`deepseek`, `@deepseek-ai/dsh`) support:
//! - `se init --harness deepseek --preset default --model '["deepseek-official","deepseek-v4-pro"]'`
//!   resolves `node` + `@deepseek-ai/dsh/lib/bin.js` with `--profile acp`
//! - attaches authenticated HTTP MCP, falls back from `session/set_model` `-32601` to
//!   `session/set_config_option("model", ...)`, sets `reasoning_effort`, and forwards
//!   `DEEPSEEK_BASE_URL` and `DSH_TELEMETRY_DISABLED`
//! - correlates `tool_call` (`kind: "other"`) + `session/request_permission` and pauses for Owner
//!   approval (`se approve`) under `default`
//! - refuses `--resume` honestly when `loadSession` is unadvertised
//! - `se init --harness deepseek --preset locked` fails closed
//! - missing-key `-32603` prompt failure surfaces DeepSeek remedy gated on forwarded `DEEPSEEK_API_KEY`
//! - `[delegation].allow = ["deepseek"]` shorthand resolves cleanly to ACP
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
const DSH_MODEL_PRO: &str = r#"["deepseek-official","deepseek-v4-pro"]"#;

#[cfg(target_os = "linux")]
struct TempRoot(PathBuf);

#[cfg(target_os = "linux")]
impl TempRoot {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "se-dsh-e2e-{label}-{}-{}",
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
const FAKE_DSH_JS: &str = r#"#!/usr/bin/env node
const fs = require("node:fs");
const readline = require("node:readline");

const tracePath = process.env.TEST_DSH_TRACE || "";
const MODEL_FLASH = JSON.stringify(["deepseek-official", "deepseek-v4-flash"]);
const MODEL_PRO = JSON.stringify(["deepseek-official", "deepseek-v4-pro"]);
let model = MODEL_FLASH;
let effort = "high";
let permSeq = 700;
let seServer = "";
const pendingPerms = new Map();

function record(kind, payload) {
  if (!tracePath) return;
  fs.appendFileSync(tracePath, JSON.stringify({ kind, payload }) + "\n", "utf8");
}

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

function configOptions() {
  return [
    {
      id: "model",
      name: "Model",
      category: "model",
      type: "select",
      currentValue: model,
      options: [
        {
          group: "deepseek-official",
          name: "DeepSeek API",
          options: [
            { value: MODEL_FLASH, name: "deepseek-v4-flash" },
            { value: MODEL_PRO, name: "deepseek-v4-pro" },
          ],
        },
      ],
    },
    {
      id: "reasoning_effort",
      name: "Reasoning effort",
      category: "thought_level",
      type: "select",
      currentValue: effort,
      options: [
        { value: "off", name: "Off" },
        { value: "low", name: "Low" },
        { value: "high", name: "High" },
        { value: "max", name: "Max" },
      ],
    },
  ];
}

record("startup", {
  argv: process.argv.slice(2),
  has_api_key: Boolean(process.env.DEEPSEEK_API_KEY),
  base_url: process.env.DEEPSEEK_BASE_URL || null,
  telemetry_disabled: process.env.DSH_TELEMETRY_DISABLED || null,
});

function askPermission(sid, callId, title, rawInput) {
  send({
    jsonrpc: "2.0",
    method: "session/update",
    params: {
      sessionId: sid,
      update: {
        sessionUpdate: "tool_call",
        toolCallId: callId,
        title,
        kind: "other",
        status: "in_progress",
        rawInput,
      },
    },
  });
  const pid = ++permSeq;
  return new Promise((resolve) => {
    pendingPerms.set(pid, (outcome) => {
      send({
        jsonrpc: "2.0",
        method: "session/update",
        params: {
          sessionId: sid,
          update: {
            sessionUpdate: "tool_call_update",
            toolCallId: callId,
            status: outcome === "allow-once" ? "completed" : "failed",
            content: [],
          },
        },
      });
      resolve(outcome);
    });
    send({
      jsonrpc: "2.0",
      id: pid,
      method: "session/request_permission",
      params: {
        sessionId: sid,
        toolCall: { toolCallId: callId },
        options: [
          { optionId: "allow-once", name: "Allow once", kind: "allow_once" },
          { optionId: "reject-once", name: "Reject", kind: "reject_once" },
        ],
      },
    });
  });
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  const msg = JSON.parse(trimmed);
  if (!msg.method && msg.id !== undefined && pendingPerms.has(msg.id)) {
    const resolve = pendingPerms.get(msg.id);
    pendingPerms.delete(msg.id);
    resolve(msg.result && msg.result.outcome ? msg.result.outcome.optionId : null);
    return;
  }
  const { id, method, params = {} } = msg;
  if (method === "initialize") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: 1,
        agentInfo: { name: "deepseek-harness-acp", version: "0.0.1" },
        agentCapabilities: {
          mcpCapabilities: { http: true },
          promptCapabilities: { image: false, audio: false, embeddedContext: false },
          sessionCapabilities: { close: {}, list: {}, resume: {} },
        },
        authMethods: [],
      },
    });
  } else if (method === "session/new") {
    const servers = (params.mcpServers || []).filter((s) => s && typeof s === "object");
    seServer = servers.length ? String(servers[0].name) : "";
    record("session/new", {
      mcp_servers: servers.map((s) => ({
        name: s.name,
        type: s.type,
        has_auth_header: (s.headers || []).some(
          (h) => h && String(h.name || "").toLowerCase() === "authorization" && Boolean(h.value)
        ),
      })),
    });
    send({
      jsonrpc: "2.0",
      id,
      result: { sessionId: "dsh-session-1", configOptions: configOptions() },
    });
  } else if (method === "session/set_model") {
    record("session/set_model", { modelId: params.modelId });
    send({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: '"Method not found": session/set_model' },
    });
  } else if (method === "session/set_config_option") {
    if (params.configId === "model") model = params.value;
    if (params.configId === "reasoning_effort") effort = params.value;
    record("session/set_config_option", { configId: params.configId, value: params.value });
    send({ jsonrpc: "2.0", id, result: { configOptions: configOptions() } });
  } else if (method === "session/prompt") {
    const sid = params.sessionId || "dsh-session-1";
    if (!process.env.DEEPSEEK_API_KEY) {
      send({
        jsonrpc: "2.0",
        id,
        error: {
          code: -32603,
          message:
            'Internal error: turn failed: llm-deepseek: no API key for provider route "deepseek-official"; export DEEPSEEK_API_KEY in the launching environment',
        },
      });
      return;
    }
    const o1 = await askPermission(sid, "tc-mcp", `mcp__${seServer}__stateengine_status`, {});
    const o2 = await askPermission(sid, "tc-bash", "bash", { command: "echo hi" });
    record("perm_outcomes", { mcp: o1, bash: o2 });
    const reply = `dsh:${o1},${o2}:${model}:${effort}`;
    send({
      jsonrpc: "2.0",
      method: "session/update",
      params: {
        sessionId: sid,
        update: { sessionUpdate: "agent_message_chunk", content: { type: "text", text: reply } },
      },
    });
    send({ jsonrpc: "2.0", id, result: { stopReason: "end_turn" } });
  }
});
"#;

#[cfg(target_os = "linux")]
fn install_fake_dsh_package(prefix: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let bin_dir = prefix.join("bin");
    let pkg_dir = prefix.join("lib/node_modules/@deepseek-ai/dsh");
    let lib_dir = pkg_dir.join("lib");
    fs::create_dir_all(&bin_dir)?;
    fs::create_dir_all(&lib_dir)?;
    fs::write(
        pkg_dir.join("package.json"),
        r#"{"name":"@deepseek-ai/dsh","version":"0.3.0-rc.4","bin":{"dsh":"lib/bin.js"}}"#,
    )?;
    let entry = lib_dir.join("bin.js");
    fs::write(&entry, FAKE_DSH_JS)?;
    let mut perms = fs::metadata(&entry)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&entry, perms)?;
    std::os::unix::fs::symlink(&entry, bin_dir.join("dsh"))?;
    Ok(bin_dir)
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
        .env_remove("DEEPSEEK_API_KEY")
        .env_remove("DEEPSEEK_BASE_URL")
        .env_remove("DSH_TELEMETRY_DISABLED")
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
) -> Result<String, Box<dyn std::error::Error>> {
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
#[test]
fn deepseek_locked_preset_refuses_fail_closed() -> Check {
    let root = TempRoot::new("locked")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = install_fake_dsh_package(&root.path().join("prefix"))?;
    init_git_repo(&repo)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &[],
        &["init", "--harness", "deepseek", "--preset", "locked"],
    )?;
    assert!(!ok, "deepseek locked preset must fail closed");
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("locked") && combined.contains("deepseek"),
        "expected locked refusal naming deepseek, got: {combined}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn assert_dsh_trace(trace: &Path) -> Check {
    let events: Vec<Value> = fs::read_to_string(trace)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let startup = events
        .iter()
        .find(|e| e["kind"] == "startup")
        .ok_or("missing startup event")?;
    assert_eq!(
        startup["payload"]["argv"],
        serde_json::json!(["--profile", "acp"])
    );
    assert_eq!(startup["payload"]["has_api_key"], true);
    assert_eq!(startup["payload"]["base_url"], "http://127.0.0.1:9999");
    assert_eq!(startup["payload"]["telemetry_disabled"], "1");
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
    let set_model = events
        .iter()
        .find(|e| e["kind"] == "session/set_model")
        .ok_or("missing session/set_model attempt")?;
    assert_eq!(set_model["payload"]["modelId"], DSH_MODEL_PRO);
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
        vec![("model", DSH_MODEL_PRO), ("reasoning_effort", "low")]
    );
    let perms = events
        .iter()
        .find(|e| e["kind"] == "perm_outcomes")
        .ok_or("missing perm_outcomes")?;
    assert_eq!(perms["payload"]["mcp"], "allow-once");
    assert_eq!(perms["payload"]["bash"], "allow-once");
    Ok(())
}

#[cfg(target_os = "linux")]
fn enable_dsh_trace(home: &Path, repo: &Path, bin: &Path, env: &[(&str, &str)]) -> Check {
    let cfg_path = home.join("config.toml");
    let mut cfg: ConfigFile = toml::from_str(&fs::read_to_string(&cfg_path)?)?;
    let desc = cfg
        .harnesses
        .get_mut("deepseek")
        .ok_or("missing deepseek harness in config.toml")?;
    assert!(
        desc.arguments
            .first()
            .is_some_and(|a| a.ends_with("@deepseek-ai/dsh/lib/bin.js")),
        "expected @deepseek-ai/dsh/lib/bin.js entrypoint, got: {:?}",
        desc.arguments
    );
    desc.environment.push("TEST_DSH_TRACE".into());
    fs::write(&cfg_path, toml::to_string(&cfg)?)?;
    let (ok, out, err) = run_se(home, repo, bin, env, &["down"])?;
    assert!(ok, "down failed: {out}{err}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn deepseek_first_class_init_launch_model_effort_approval_and_no_resume() -> Check {
    let root = TempRoot::new("e2e")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = install_fake_dsh_package(&root.path().join("prefix"))?;
    let trace = root.path().join("trace.jsonl");
    init_git_repo(&repo)?;
    let trace_s = trace.to_string_lossy().into_owned();
    let env = [
        ("TEST_DSH_TRACE", trace_s.as_str()),
        ("DEEPSEEK_API_KEY", "sk-dsh-e2e-test"),
        ("DEEPSEEK_BASE_URL", "http://127.0.0.1:9999"),
        ("DSH_TELEMETRY_DISABLED", "1"),
    ];
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &env,
        &[
            "init",
            "--harness",
            "deepseek",
            "--preset",
            "default",
            "--model",
            DSH_MODEL_PRO,
        ],
    )?;
    assert!(ok, "init failed: {out}{err}");
    enable_dsh_trace(&home, &repo, &bin, &env)?;

    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &env,
        &["config", "set", "agent.main.reasoning_effort", "low"],
    )?;
    assert!(ok, "set reasoning_effort failed: {out}{err}");
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &env,
        &["launch", "main", "--task", "run-tools", "--detach"],
    )?;
    assert!(ok, "launch failed: {out}{err}");
    let approval = wait_for_pending_approval(&home, &repo, &bin, &env)?;
    assert_eq!(approval.get("tool").and_then(Value::as_str), Some("bash"));
    let summary = approval
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        summary.contains("echo hi"),
        "expected pending approval summary to name bash command, got: {summary:?}"
    );
    let req_id = approval
        .get("approval_id")
        .and_then(Value::as_str)
        .ok_or("missing approval_id")?;
    let (ok, out, err) = run_se(&home, &repo, &bin, &env, &["approve", req_id])?;
    assert!(ok, "approve failed: {out}{err}");
    wait_for_history_contains(
        &home,
        &repo,
        &bin,
        &env,
        &format!("dsh:allow-once,allow-once:{DSH_MODEL_PRO}:low"),
    )?;
    let (ok, out, err) = run_se(&home, &repo, &bin, &env, &["stop", "main"])?;
    assert!(ok, "stop failed: {out}{err}");
    // DeepSeek does not advertise loadSession, so --resume must refuse honestly.
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &env,
        &["launch", "main", "--resume", "--task", "next", "--detach"],
    )?;
    assert!(!ok, "resume must refuse when loadSession is unadvertised");
    let combined = format!("{out}{err}");
    assert!(
        combined.contains("does not advertise loadSession"),
        "expected exact unadvertised loadSession refusal, got: {combined}"
    );
    assert_dsh_trace(&trace)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn deepseek_unauthenticated_prompt_surfaces_remedy_gated_on_forwarded_env() -> Check {
    let root = TempRoot::new("unauth")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin = install_fake_dsh_package(&root.path().join("prefix"))?;
    init_git_repo(&repo)?;
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &[],
        &["init", "--harness", "deepseek", "--preset", "default"],
    )?;
    assert!(ok, "init failed: {out}{err}");
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &bin,
        &[],
        &["launch", "main", "--task", "hello", "--detach"],
    )?;
    assert!(
        ok,
        "launch itself opens session before prompt fails: {out}{err}"
    );
    let status = wait_for_status_contains(&home, &repo, &bin, &[], "authentication-required")?;
    assert!(
        status.contains("DEEPSEEK_API_KEY") && status.contains("`dsh web`"),
        "expected DeepSeek DEEPSEEK_API_KEY remedy in status: {status}"
    );
    // Drop only DEEPSEEK_API_KEY via typed ConfigFile edit and verify remedy omits it.
    let cfg_path = home.join("config.toml");
    let mut cfg: ConfigFile = toml::from_str(&fs::read_to_string(&cfg_path)?)?;
    let ds_env = &mut cfg
        .harnesses
        .get_mut("deepseek")
        .ok_or("missing deepseek harness")?
        .environment;
    let before = ds_env.len();
    ds_env.retain(|v| v != "DEEPSEEK_API_KEY");
    assert_eq!(ds_env.len() + 1, before);
    assert!(ds_env.iter().any(|v| v == "DEEPSEEK_BASE_URL"));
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
        status2.contains("`dsh web`") && !status2.contains("DEEPSEEK_API_KEY"),
        "expected dsh web remedy without DEEPSEEK_API_KEY when unforwarded: {status2}"
    );
    Ok(())
}

#[test]
fn deepseek_delegation_shorthand_resolves_to_acp() -> Check {
    let raw = r#"
version = 1

[delegation]
allow = ["deepseek"]
"#;
    let cfg: ConfigFile = toml::from_str(raw)?;
    assert!(
        cfg.delegation
            .is_allowed(Provider::Acp, Some("deepseek"), "default")
    );
    Ok(())
}
