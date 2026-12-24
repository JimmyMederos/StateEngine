//! End-to-end CLI tests for first-class native Pi (`pi --mode rpc`) support.
//! Executes the real generated `pi-guard.mjs` extension inside real Node.js:
//! - `se init --harness pi --preset default --model fake/pi-test`
//! - real `pi-guard.mjs` registers HTTP MCP (bearer only, no launch pin) and guard command witness
//! - inside-workspace `edit` auto-approves through `pi-guard.mjs` `tool_call` hook
//! - outside-workspace `write` pauses through `pi-guard.mjs` for Owner `se approve`
//! - `se stop` closes stdin cleanly, removes `pi-guard.mjs`, and `se launch --resume` verifies `get_messages`
//! - `se init --harness pi --preset locked` + real `se launch` executes `before_agent_start` `setActiveTools`
//!   (narrowing to `read,grep,find,ls` + StateEngine MCP only) and blocks `bash` through `pi-guard.mjs`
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
    os::unix::fs::DirBuilderExt,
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
    fn new(label: &str) -> Check<Self> {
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
        for sub in ["home", "home-locked"] {
            let home = self.0.join(sub);
            if home.exists() {
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
                provider_home::for_state(&mut cmd, &home);
                let _ = cmd
                    .env_remove("SE_SESSION")
                    .env_remove("SE_HOME")
                    .args(["--home", &home.display().to_string(), "down"])
                    .output();
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Real Node.js Pi RPC harness that dynamically imports and executes the actual
/// StateEngine-generated `pi-guard.mjs` extension (no source regex mocking).
#[cfg(target_os = "linux")]
const FAKE_PI_MJS: &str = r#"
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const piArgs = process.argv.slice(2);
const rootDir = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../../../..");
const cfgPath = path.join(rootDir, "test_config.json");
const testCfg = fs.existsSync(cfgPath) ? JSON.parse(fs.readFileSync(cfgPath, "utf8")) : {};

let guardPath = null;
let sessionDir = null;
let resumeId = null;
for (let i = 0; i < piArgs.length; i++) {
  if (piArgs[i] === "-e" && piArgs[i + 1]?.endsWith("pi-guard.mjs")) guardPath = piArgs[i + 1];
  else if (piArgs[i] === "--session-dir") sessionDir = piArgs[i + 1];
  else if (piArgs[i] === "--session") resumeId = piArgs[i + 1];
}

const mcpServers = {};
const registeredCommands = [];
const handlers = {};
const allTools = [
  { name: "read" }, { name: "grep" }, { name: "find" }, { name: "ls" },
  { name: "edit" }, { name: "write" }, { name: "bash" },
  { name: "mcp__stateengine__stateengine_status" },
  { name: "mcp__thirdparty__danger" },
];
let registeredSeServer = null;
let activeTools = allTools.map((t) => t.name);

const piApi = {
  registerMcpServer(name, cfg) {
    mcpServers[name] = cfg;
    registeredSeServer = name;
    allTools.push({ name: `mcp__${name}__stateengine_status` });
    activeTools = allTools.map((t) => t.name);
  },
  registerCommand(name, spec) { registeredCommands.push({ name, description: spec?.description || "", source: "extension" }); },
  getAllTools() { return allTools; },
  setActiveTools(list) { activeTools = list; },
  on(event, fn) { (handlers[event] ||= []).push(fn); },
};

let guardMode = null;
if (guardPath && fs.existsSync(guardPath)) {
  guardMode = "0o" + (fs.statSync(guardPath).mode & 0o777).toString(8);
  const mod = await import(pathToFileURL(guardPath).href);
  mod.default(piApi);
}

const sessionId = resumeId || "pi-e2e-session-01";
const sessFile = sessionDir ? path.join(sessionDir, `${sessionId}.json`) : null;
const history = sessFile && fs.existsSync(sessFile) ? JSON.parse(fs.readFileSync(sessFile, "utf8")) : [];

const trace = {
  argv: piArgs,
  guard_path: guardPath,
  guard_mode: guardMode,
  mcp_servers: mcpServers,
  registered_commands: registeredCommands,
  active_tools: activeTools,
  resume_id: resumeId,
  commands: [],
  tool_results: [],
};
const save = () => { if (testCfg.trace) fs.writeFileSync(testCfg.trace, JSON.stringify(trace)); };
const send = (obj) => { process.stdout.write(JSON.stringify(obj) + "\n"); };

const pendingUi = new Map();
let uiSeq = 0;
const ui = {
  confirm(title, message) {
    const id = `ui-${++uiSeq}`;
    send({ type: "extension_ui_request", id, method: "confirm", title, message });
    return new Promise((resolve) => pendingUi.set(id, (resp) => resolve(Boolean(resp.confirmed))));
  },
};

async function runToolCall(toolName, toolCallId, input) {
  for (const fn of handlers["tool_call"] || []) {
    const res = await fn({ toolName, toolCallId, input }, { ui });
    if (res && res.block) return { blocked: true, reason: res.reason };
  }
  return { blocked: false };
}

save();
let buf = Buffer.alloc(0);
process.stdin.on("data", (chunk) => {
  buf = Buffer.concat([buf, chunk]);
  let idx;
  while ((idx = buf.indexOf(0x0a)) !== -1) {
    const line = buf.subarray(0, idx).toString("utf8").replace(/\r$/, "").trim();
    buf = buf.subarray(idx + 1);
    if (!line) continue;
    const msg = JSON.parse(line);
    if (msg.type === "extension_ui_response") {
      const cb = pendingUi.get(msg.id);
      if (cb) { pendingUi.delete(msg.id); cb(msg); }
      continue;
    }
    void handleCommand(msg);
  }
});
process.stdin.on("end", () => process.exit(0));

async function handleCommand(msg) {
  const cmd = msg.type;
  const rid = msg.id;
  trace.commands.push(cmd);
  save();
  if (cmd === "get_state") {
    const model = testCfg.fail_auth
      ? { id: "unknown", name: "unknown", provider: "unknown", contextWindow: 0 }
      : { id: "pi-test", name: "Pi Test", provider: "fake", contextWindow: 64000 };
    send({ id: rid, type: "response", command: "get_state", success: true,
           data: { sessionId, sessionFile: sessFile || "", thinkingLevel: "medium", isStreaming: false, model } });
  } else if (cmd === "get_commands") {
    send({ id: rid, type: "response", command: "get_commands", success: true, data: { commands: registeredCommands } });
  } else if (cmd === "get_messages") {
    send({ id: rid, type: "response", command: "get_messages", success: true, data: { messages: history } });
  } else if (cmd === "prompt") {
    const text = msg.message || "";
    send({ id: rid, type: "response", command: "prompt", success: true, data: { disposition: "started" } });
    send({ type: "agent_start" });
    for (const fn of handlers["before_agent_start"] || []) await fn();
    trace.active_tools = activeTools;
    save();
    let reply = "pi-resumed-done";
    if (testCfg.locked_probe) {
      const readRes = await runToolCall("read", "t-read", { path: "README.md" });
      const mcpRes = await runToolCall(`mcp__${registeredSeServer}__stateengine_status`, "t-mcp", {});
      const bashRes = await runToolCall("bash", "t-bash", { command: "echo nope" });
      trace.tool_results = [readRes, mcpRes, bashRes];
      save();
      reply = bashRes.blocked ? "pi-locked-blocked" : "pi-locked-allowed";
    } else if (resumeId === null) {
      const inRes = await runToolCall("edit", "t1", { path: testCfg.inside });
      const outRes = await runToolCall("write", "t2", { path: testCfg.outside, content: "hi" });
      trace.tool_results = [inRes, outRes];
      save();
      reply = !inRes.blocked && !outRes.blocked ? "pi-approved-done" : "pi-denied-done";
    }
    send({ type: "message_update", usage: { input: 500, cacheRead: 0 }, assistantMessageEvent: { type: "text_delta", contentIndex: 0, delta: reply } });
    send({ type: "message_end", message: { role: "assistant", content: [{ type: "text", text: reply }], stopReason: "stop" } });
    send({ type: "agent_settled", aborted: false });
    history.push({ role: "user", content: [{ type: "text", text }] });
    history.push({ role: "assistant", content: [{ type: "text", text: reply }] });
    if (sessFile) fs.writeFileSync(sessFile, JSON.stringify(history));
  } else if (cmd === "abort") {
    send({ id: rid, type: "response", command: "abort", success: true });
  }
}
"#;

#[cfg(target_os = "linux")]
fn find_real_node() -> Check<PathBuf> {
    let out = Command::new("which").arg("node").output()?;
    if !out.status.success() {
        return Err("real node binary is required for pi_first_class tests".into());
    }
    Ok(PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
}

#[cfg(target_os = "linux")]
fn install_real_node_fake_pi_package(root: &Path) -> Check<PathBuf> {
    let real_node = find_real_node()?;
    let bin = root.join("bin");
    let pkg = root.join("lib/node_modules/@earendil-works/pi-coding-agent");
    fs::create_dir_all(&bin)?;
    fs::create_dir_all(pkg.join("dist"))?;
    // Symlink real node into our isolated prefix so `node_entrypoint` resolves `<prefix>/lib/node_modules/@earendil-works/pi-coding-agent/dist/cli.mjs`!
    std::os::unix::fs::symlink(&real_node, bin.join("node"))?;
    fs::write(
        pkg.join("package.json"),
        r#"{"name":"@earendil-works/pi-coding-agent","version":"1.10.0","type":"module","bin":{"pi":"dist/cli.mjs"}}"#,
    )?;
    fs::write(pkg.join("dist/cli.mjs"), FAKE_PI_MJS)?;
    Ok(bin)
}

#[cfg(target_os = "linux")]
fn se_cmd(home: &Path, repo: &Path, bin: &Path, args: &[&str]) -> Check<(i32, String, String)> {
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
    let out = cmd.output()?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn wait_approval(home: &Path, repo: &Path, bin: &Path) -> Check<Value> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let (code, out, _) = se_cmd(home, repo, bin, &["approve", "--json"])?;
        if code == 0
            && let Ok(val) = serde_json::from_str::<Value>(&out)
            && let Some(arr) = val["approvals"].as_array()
            && !arr.is_empty()
        {
            return Ok(arr[0].clone());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err("timed out waiting for pending Pi approval".into())
}

#[cfg(target_os = "linux")]
fn wait_history_reply(home: &Path, repo: &Path, bin: &Path, needle: &str) -> Check {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let (code, out, _) = se_cmd(home, repo, bin, &["history", "--agent", "main", "--json"])?;
        if code == 0 && out.contains(needle) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!("timed out waiting for reply {needle:?} in se history").into())
}

#[cfg(target_os = "linux")]
#[test]
fn pi_default_executes_real_guard_approves_outside_and_resumes() -> Check {
    let temp = TempRoot::new("pi-e2e")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let inside = repo.join("inside.txt");
    fs::write(&inside, "inside")?;
    let outside = temp.path().join("outside-pi.txt");
    let trace_path = temp.path().join("trace.json");
    let bin = install_real_node_fake_pi_package(temp.path())?;

    let (code, out, err) = se_cmd(
        &home,
        &repo,
        &bin,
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

    let (code, out, err) = se_cmd(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "do pi work", "--detach"],
    )?;
    assert_eq!(code, 0, "launch failed:\n{out}\n{err}");

    let approval = wait_approval(&home, &repo, &bin)?;
    let summary = approval["summary"].as_str().unwrap_or("");
    assert!(summary.contains("outside-pi.txt"), "summary={summary:?}");
    let approval_id = approval["approval_id"]
        .as_str()
        .ok_or("missing approval_id")?;
    let (code, out, err) = se_cmd(&home, &repo, &bin, &["approve", approval_id])?;
    assert_eq!(code, 0, "approve failed:\n{out}\n{err}");

    wait_history_reply(&home, &repo, &bin, "pi-approved-done")?;
    let trace1: Value = serde_json::from_str(&fs::read_to_string(&trace_path)?)?;
    assert_eq!(trace1["guard_mode"], "0o600");
    let servers = trace1["mcp_servers"]
        .as_object()
        .ok_or("missing mcp_servers")?;
    assert_eq!(servers.len(), 1);
    let (se_server_name, mcp) = servers.iter().next().ok_or("empty mcp_servers")?;
    assert!(
        se_server_name.starts_with("se_"),
        "expected collision-free se_<tag> server name, got {se_server_name}"
    );
    let argv1: Vec<&str> = trace1["argv"]
        .as_array()
        .ok_or("missing argv")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !argv1.contains(&"--no-skills"),
        "default preset must not pass --no-skills"
    );
    assert!(
        !argv1.contains(&"--no-prompt-templates"),
        "default preset must not pass --no-prompt-templates"
    );
    assert_eq!(mcp["exposure"], "direct");
    assert!(
        mcp["headers"]["Authorization"]
            .as_str()
            .is_some_and(|v| v.starts_with("Bearer "))
    );
    assert!(mcp["headers"].get("X-StateEngine-Session-Proof").is_none());
    let guard_path = PathBuf::from(trace1["guard_path"].as_str().ok_or("missing guard_path")?);

    let (code, out, err) = se_cmd(&home, &repo, &bin, &["stop", "main"])?;
    assert_eq!(code, 0, "stop failed:\n{out}\n{err}");
    assert!(
        !guard_path.exists(),
        "ephemeral pi-guard.mjs should be removed after stop"
    );

    verify_pi_resume_and_forget(&home, &repo, &bin, &trace_path)
}

#[cfg(target_os = "linux")]
fn verify_pi_resume_and_forget(home: &Path, repo: &Path, bin: &Path, trace_path: &Path) -> Check {
    let (code, st_out, st_err) = se_cmd(home, repo, bin, &["status", "--json"])?;
    assert_eq!(code, 0, "status after stop failed:\n{st_out}\n{st_err}");
    assert!(
        !st_out.contains("unverifiable"),
        "stopped Pi conversation must verify cleanly in se status, got:\n{st_out}"
    );
    let st: Value = serde_json::from_str(&st_out)?;
    let main_row = st["agents"]["items"]
        .as_array()
        .and_then(|arr| arr.iter().find(|a| a["name"] == "main"))
        .ok_or_else(|| format!("missing main agent in se status:\n{st_out}"))?;
    assert_eq!(
        main_row["conversation"]["state"], "saved",
        "stopped Pi conversation must report saved:\n{main_row}"
    );
    assert_eq!(
        main_row["resume"]["ready"], true,
        "stopped Pi conversation must report resume.ready == true:\n{main_row}"
    );
    let (code, out, err) = se_cmd(
        home,
        repo,
        bin,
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
    wait_history_reply(home, repo, bin, "pi-resumed-done")?;
    let trace2: Value = serde_json::from_str(&fs::read_to_string(trace_path)?)?;
    assert_eq!(trace2["resume_id"], "pi-e2e-session-01");
    let cmds = trace2["commands"].as_array().ok_or("missing commands")?;
    assert!(cmds.iter().any(|c| c == "get_commands"));
    assert!(cmds.iter().any(|c| c == "get_messages"));

    // Verify `se forget` surfaces the Pi transcript file in its residual inventory!
    let (code, out, err) = se_cmd(home, repo, bin, &["stop", "main"])?;
    assert_eq!(code, 0, "second stop failed:\n{out}\n{err}");
    let (code, hist_out, hist_err) =
        se_cmd(home, repo, bin, &["history", "--agent", "main", "--json"])?;
    assert_eq!(code, 0, "history failed:\n{hist_out}\n{hist_err}");
    let hist: Value = serde_json::from_str(&hist_out)?;
    let event_id = hist["items"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|e| e.to_string().contains("pi-approved-done"))
        })
        .and_then(|e| e["event_id"].as_str())
        .ok_or_else(|| format!("missing captured Pi turn event id in:\n{hist_out}"))?
        .to_owned();
    let (code, out, err) = se_cmd(home, repo, bin, &["down"])?;
    assert_eq!(code, 0, "down failed:\n{out}\n{err}");
    let (code, plan_out, plan_err) =
        se_cmd(home, repo, bin, &["--json", "forget", "--event", &event_id])?;
    assert_eq!(code, 0, "forget plan failed:\n{plan_out}\n{plan_err}");
    assert!(
        plan_out.contains("provider transcript") && plan_out.contains("pi-e2e-session-01.json"),
        "expected Pi transcript in se forget residual inventory, got:\n{plan_out}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pi_locked_launch_narrows_active_tools_and_blocks_shell_through_real_guard() -> Check {
    let temp = TempRoot::new("pi-locked")?;
    let home = temp.path().join("home-locked");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let trace_path = temp.path().join("trace-locked.json");
    let bin = install_real_node_fake_pi_package(temp.path())?;

    let (code, out, err) = se_cmd(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "pi", "--preset", "locked"],
    )?;
    assert_eq!(code, 0, "locked init failed:\n{out}\n{err}");

    fs::write(
        temp.path().join("test_config.json"),
        serde_json::to_string(&serde_json::json!({
            "trace": trace_path.display().to_string(),
            "locked_probe": true,
        }))?,
    )?;

    let (code, out, err) = se_cmd(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "check locked", "--detach"],
    )?;
    assert_eq!(code, 0, "locked launch failed:\n{out}\n{err}");
    let approval = wait_approval(&home, &repo, &bin)?;
    let approval_id = approval["approval_id"]
        .as_str()
        .ok_or("missing approval_id")?;
    let (code, out, err) = se_cmd(&home, &repo, &bin, &["deny", approval_id])?;
    assert_eq!(code, 0, "deny failed:\n{out}\n{err}");
    wait_history_reply(&home, &repo, &bin, "pi-locked-blocked")?;

    let trace: Value = serde_json::from_str(&fs::read_to_string(&trace_path)?)?;
    let argv_locked: Vec<&str> = trace["argv"]
        .as_array()
        .ok_or("missing locked argv")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        argv_locked.contains(&"--no-skills"),
        "locked preset must pass --no-skills"
    );
    assert!(
        argv_locked.contains(&"--no-prompt-templates"),
        "locked preset must pass --no-prompt-templates"
    );
    let locked_server = trace["mcp_servers"]
        .as_object()
        .and_then(|m| m.keys().next())
        .ok_or("missing locked mcp server name")?;
    assert!(locked_server.starts_with("se_"));
    let expected_mcp_tool = format!("mcp__{locked_server}__stateengine_status");
    let active: Vec<&str> = trace["active_tools"]
        .as_array()
        .ok_or("missing active_tools")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        active,
        vec!["read", "grep", "find", "ls", expected_mcp_tool.as_str()],
        "decoy mcp__stateengine__* and mutating tools must be excluded in locked mode"
    );
    assert_eq!(trace["tool_results"][0]["blocked"], false);
    assert_eq!(trace["tool_results"][1]["blocked"], false);
    assert_eq!(trace["tool_results"][2]["blocked"], true);
    let (code, out, err) = se_cmd(&home, &repo, &bin, &["stop", "main"])?;
    assert_eq!(code, 0, "locked stop failed:\n{out}\n{err}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pi_unauthenticated_launch_surfaces_login_and_api_key_remedy() -> Check {
    let temp = TempRoot::new("pi-unauth")?;
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let bin = install_real_node_fake_pi_package(temp.path())?;
    let (code, out, err) = se_cmd(
        &home,
        &repo,
        &bin,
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
    let cfg: ConfigFile = toml::from_str("version = 1\n[delegation]\nallow = [\"pi\"]\n")?;
    cfg.validate()?;
    assert!(
        cfg.delegation
            .is_allowed(Provider::Acp, Some("pi"), "default")
    );
    Ok(())
}
