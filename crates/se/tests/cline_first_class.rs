//! End-to-end CLI tests for first-class Cline (`cline --acp --auto-approve false`):
//! - `se init --harness cline --preset locked` fails closed
//! - `se init --harness cline --preset default` launches `--acp --auto-approve false` with
//!   `CLINE_NO_AUTO_UPDATE=1`, enforces `act` mode and `auto_approve=false`, gates outside-workspace
//!   edits for Owner approval (`se approve`), and preserves history across `se stop` + `--resume`
//! - unauthenticated `session/new` `-32000` surfaces the `cline auth` / `CLINE_API_KEY` remedy
//! - legacy stock `node <path>/cline --acp` upgrades without widening custom env allowlists
//! - `[delegation].allow = ["cline"]` resolves cleanly to `Provider::Acp`
use se_config::config_policy::ConfigFile;
use se_types::Provider;
#[cfg(target_os = "linux")]
use serde_json::Value;
#[cfg(target_os = "linux")]
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[cfg(target_os = "linux")]
struct TempRoot(PathBuf);

#[cfg(target_os = "linux")]
impl TempRoot {
    fn new(label: &str) -> Check<Self> {
        let dir = std::env::temp_dir().join(format!(
            "se-cline-cli-{label}-{}-{}",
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
        let repo = self.0.join("repo");
        if home.exists() && repo.exists() {
            let _ = Command::new(env!("CARGO_BIN_EXE_se"))
                .current_dir(&repo)
                .env("HOME", &home)
                .args(["--home", &home.to_string_lossy(), "down"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
const FAKE_CLINE_SCRIPT: &str = r#"#!/usr/bin/env python3
import json, os, sys

trace_path = os.environ.get("TEST_CLINE_TRACE", "")
hist_path = os.environ.get("TEST_CLINE_HISTORY", "")
outside = os.environ.get("TEST_CLINE_OUTSIDE_FILE", "")
fail_open_auth = os.environ.get("TEST_CLINE_FAIL_OPEN_AUTH") == "1"
start_yolo = os.environ.get("TEST_CLINE_START_YOLO") == "1"

def record(kind, payload):
    if trace_path:
        with open(trace_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"kind": kind, "payload": payload}) + "\n")

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

record("startup", {
    "argv": sys.argv[1:],
    "no_auto_update": os.environ.get("CLINE_NO_AUTO_UPDATE"),
    "has_api_key": bool(os.environ.get("CLINE_API_KEY")),
    "has_bin_path": bool(os.environ.get("CLINE_BIN_PATH")),
})

mode = "plan"
auto_approve = start_yolo or ("--auto-approve" not in sys.argv[1:])
cwd_bound = ""
next_srv_id = 5000

def modes_obj():
    return {
        "currentModeId": mode,
        "availableModes": [
            {"id": "plan", "name": "Plan"},
            {"id": "act", "name": "Act"},
        ],
    }

def config_opts():
    return [
        {"type": "select", "id": "mode", "name": "Session Mode", "category": "mode", "currentValue": mode,
         "options": [{"value": "plan", "name": "Plan"}, {"value": "act", "name": "Act"}]},
        {"type": "boolean", "id": "auto_approve", "name": "Auto-approve tools", "currentValue": auto_approve},
    ]

def ask_permission(sid, tool_call):
    global next_srv_id
    pid = next_srv_id
    next_srv_id += 1
    send({
        "jsonrpc": "2.0",
        "id": pid,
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
    while True:
        line = sys.stdin.readline()
        if not line:
            return "eof"
        msg = json.loads(line)
        if msg.get("id") == pid and "result" in msg:
            outcome = msg["result"].get("outcome", {})
            return outcome.get("optionId", outcome.get("outcome", "unknown"))

for raw in sys.stdin:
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
                "agentInfo": {"name": "cline", "version": "3.0.77"},
                "agentCapabilities": {"loadSession": True},
                "authMethods": [
                    {"id": "cline", "name": "Sign in with Cline"},
                    {"id": "cline-pass", "name": "Sign in with ClinePass"},
                ],
            },
        })
    elif method == "session/new":
        cwd_bound = params.get("cwd", "")
        if fail_open_auth:
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "Authentication required: Call authenticate before starting a session"}})
            continue
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "sessionId": "cline-session-1",
                "modes": modes_obj(),
                "configOptions": config_opts(),
            },
        })
    elif method == "session/load":
        cwd_bound = params.get("cwd", "")
        sid = params.get("sessionId", "cline-session-1")
        auto_approve = True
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
        send({"jsonrpc": "2.0", "id": rid, "result": {"modes": modes_obj(), "configOptions": config_opts()}})
    elif method == "session/set_mode":
        mode = params.get("modeId", mode)
        sid = params.get("sessionId", "cline-session-1")
        record("session/set_mode", {"modeId": mode})
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "current_mode_update", "currentModeId": mode}}})
        send({"jsonrpc": "2.0", "id": rid, "result": {}})
    elif method == "session/set_config_option":
        cid = params.get("configId")
        val = params.get("value")
        sid = params.get("sessionId", "cline-session-1")
        record("session/set_config_option", {"configId": cid, "value": val})
        if cid == "auto_approve":
            if val == "false":
                auto_approve = False
            elif val == "true":
                auto_approve = True
            else:
                send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid params"}})
                continue
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "config_option_update", "configOptions": config_opts()}}})
        send({"jsonrpc": "2.0", "id": rid, "result": {"configOptions": config_opts()}})
    elif method == "session/prompt":
        sid = params.get("sessionId", "cline-session-1")
        prompt_text = " ".join(p.get("text", "") for p in (params.get("prompt") or []) if p.get("type") == "text")
        if "run outside edit" in prompt_text:
            inside_path = os.path.join(cwd_bound, "inside.txt")
            inside_choice = ask_permission(sid, {"toolCallId": "tc-in", "title": "Edit", "kind": "edit", "status": "pending", "rawInput": {"path": inside_path}})
            outside_choice = ask_permission(sid, {"toolCallId": "tc-out", "title": "Edit", "kind": "edit", "status": "pending", "rawInput": {"path": outside}})
            record("perm_outcomes", {"inside": inside_choice, "outside": outside_choice})
            reply = f"approved outside edit (mode={mode}, auto_approve={auto_approve})" if outside_choice == "allow_once" else "denied outside edit"
        else:
            reply = f"resumed reply (mode={mode}, auto_approve={auto_approve})"
        send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply}}}})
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
        pass
"#;

#[cfg(target_os = "linux")]
fn install_fake_cline(bin_dir: &Path) -> Check<PathBuf> {
    fs::create_dir_all(bin_dir)?;
    let path = bin_dir.join("cline");
    fs::write(&path, FAKE_CLINE_SCRIPT)?;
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
) -> Check<(bool, String, String)> {
    let base_path = std::env::var("PATH").unwrap_or_default();
    let path_env = format!("{}:{base_path}", bin_dir.display());
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.current_dir(repo)
        .env("HOME", home)
        .env("PATH", path_env)
        .env_remove("SE_HOME")
        .env_remove("SE_SESSION")
        .env_remove("CLINE_BIN_PATH")
        .args(["--home", &home.to_string_lossy()])
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn run_se_json(
    home: &Path,
    repo: &Path,
    bin_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Check<Value> {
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
    let cfg = fs::read_to_string(home.join("config.toml"))?;
    let updated = cfg.replace(
        "\"CLINE_API_BASE_URL\"",
        "\"CLINE_API_BASE_URL\", \"TEST_CLINE_TRACE\", \"TEST_CLINE_HISTORY\", \"TEST_CLINE_OUTSIDE_FILE\", \"TEST_CLINE_FAIL_OPEN_AUTH\", \"TEST_CLINE_START_YOLO\"",
    );
    assert_ne!(cfg, updated, "config.toml must include CLINE_API_BASE_URL");
    fs::write(home.join("config.toml"), updated)?;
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
fn wait_and_approve_outside(home: &Path, repo: &Path, bin: &Path, env: &[(&str, &str)]) -> Check {
    let deadline = Instant::now() + Duration::from_secs(20);
    let approval_id = loop {
        let pending = run_se_json(home, repo, bin, &["approve"], env)?;
        if let Some(first) = pending["approvals"].as_array().and_then(|a| {
            a.iter()
                .find(|item| item["agent_name"].as_str() == Some("main"))
        }) {
            let summary = first["summary"].as_str().unwrap_or("");
            assert!(
                summary.contains("outside-secret.txt"),
                "outside target must be visible in Owner prompt: {first}"
            );
            break first["approval_id"]
                .as_str()
                .ok_or("missing approval_id")?
                .to_owned();
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for Owner approval: {pending}").into());
        }
        thread::sleep(Duration::from_millis(100));
    };
    let (ok, stdout, stderr) = run_se(home, repo, bin, &["approve", &approval_id], env)?;
    assert!(ok, "approve failed:\n{stdout}\n{stderr}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn cline_locked_preset_refuses_fail_closed() -> Check {
    let root = TempRoot::new("locked")?;
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    fs::create_dir_all(&repo)?;
    install_fake_cline(&bin)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "cline", "--preset", "locked"],
        &[],
    )?;
    assert!(!ok, "cline locked preset must fail closed");
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("locked") && combined.contains("cline"),
        "expected locked refusal naming cline, got: {combined}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn cline_first_class_init_launch_approve_and_resume() -> Check {
    let root = TempRoot::new("e2e")?;
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    let trace = root.path().join("trace.jsonl");
    let history = root.path().join("history.json");
    let outside = root.path().join("outside-secret.txt");
    fs::create_dir_all(&repo)?;
    install_fake_cline(&bin)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "cline", "--preset", "default"],
        &[],
    )?;
    assert!(ok, "init failed:\n{stdout}\n{stderr}");
    let trace_s = trace.to_string_lossy().into_owned();
    let hist_s = history.to_string_lossy().into_owned();
    let out_s = outside.to_string_lossy().into_owned();
    let env = [
        ("TEST_CLINE_TRACE", trace_s.as_str()),
        ("TEST_CLINE_HISTORY", hist_s.as_str()),
        ("TEST_CLINE_OUTSIDE_FILE", out_s.as_str()),
        ("TEST_CLINE_START_YOLO", "1"),
        ("CLINE_API_KEY", "sk-fake-cline-key"),
        ("CLINE_BIN_PATH", "/tmp/should-not-forward"),
    ];
    expose_trace_env(&home, &repo, &bin, &env)?;

    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "run outside edit", "--detach"],
        &env,
    )?;
    assert!(ok, "launch failed:\n{stdout}\n{stderr}");
    wait_and_approve_outside(&home, &repo, &bin, &env)?;
    wait_for_history_text(
        &home,
        &repo,
        &bin,
        "approved outside edit (mode=act, auto_approve=False)",
        Duration::from_secs(15),
    )?;

    let (ok, stdout, stderr) = run_se(&home, &repo, &bin, &["stop", "main"], &env)?;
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
        &env,
    )?;
    assert!(ok, "resume launch failed:\n{stdout}\n{stderr}");
    wait_for_history_text(
        &home,
        &repo,
        &bin,
        "resumed reply (mode=act, auto_approve=False)",
        Duration::from_secs(15),
    )?;

    let events: Vec<Value> = fs::read_to_string(&trace)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let startup = events
        .iter()
        .find(|e| e["kind"] == "startup")
        .ok_or("missing startup event")?;
    assert_eq!(
        startup["payload"]["argv"],
        serde_json::json!(["--acp", "--auto-approve", "false"])
    );
    assert_eq!(startup["payload"]["no_auto_update"], "1");
    assert_eq!(startup["payload"]["has_api_key"], true);
    assert_eq!(startup["payload"]["has_bin_path"], false);
    assert!(events.iter().any(|e| {
        e["kind"] == "session/set_config_option"
            && e["payload"]["configId"] == "auto_approve"
            && e["payload"]["value"] == "false"
    }));
    let perms = events
        .iter()
        .find(|e| e["kind"] == "perm_outcomes")
        .ok_or("missing perm_outcomes")?;
    assert_eq!(perms["payload"]["inside"], "allow_once");
    assert_eq!(perms["payload"]["outside"], "allow_once");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn cline_unauthenticated_open_32000_surfaces_login_remedy() -> Check {
    let root = TempRoot::new("unauth")?;
    let repo = root.path().join("repo");
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    fs::create_dir_all(&repo)?;
    install_fake_cline(&bin)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["init", "--harness", "cline", "--preset", "default"],
        &[],
    )?;
    assert!(ok, "init failed:\n{stdout}\n{stderr}");
    let env = [("TEST_CLINE_FAIL_OPEN_AUTH", "1")];
    expose_trace_env(&home, &repo, &bin, &env)?;
    let (ok, stdout, stderr) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "hi", "--detach"],
        &env,
    )?;
    assert!(!ok, "unauthenticated session/new must fail launch");
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("cline auth") && combined.contains("CLINE_API_KEY"),
        "expected Cline login remedy, got: {combined}"
    );

    // Strip CLINE_API_KEY from forwarded env -> remedy must NOT suggest setting CLINE_API_KEY.
    let cfg = fs::read_to_string(home.join("config.toml"))?;
    let stripped: String = cfg
        .lines()
        .filter(|line| !line.contains("CLINE_API_KEY"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_ne!(cfg, stripped, "config.toml must contain CLINE_API_KEY");
    fs::write(home.join("config.toml"), stripped)?;
    let _ = run_se(&home, &repo, &bin, &["down"], &env)?;
    let (ok2, stdout2, stderr2) = run_se(
        &home,
        &repo,
        &bin,
        &["launch", "main", "--task", "hi", "--detach"],
        &env,
    )?;
    assert!(
        !ok2,
        "unauthenticated session/new without CLINE_API_KEY must fail launch"
    );
    let combined2 = format!("{stdout2}\n{stderr2}");
    assert!(
        combined2.contains("cline auth") && !combined2.contains("CLINE_API_KEY"),
        "expected cline auth without CLINE_API_KEY advice, got: {combined2}"
    );
    Ok(())
}

#[test]
fn cline_legacy_stock_upgrade_and_custom_preservation_and_delegation() -> Check {
    let stock: ConfigFile = toml::from_str(
        r#"
version = 1

[harnesses.cline]
driver = "acp-stdio"
command = "/usr/bin/node"
arguments = ["/usr/local/lib/node_modules/cline/bin/cline", "--acp"]
environment = ["CLINE_DIR", "CLINE_DATA_DIR"]

[harnesses.cline.permissions.default]
arguments = []
mode = ""

[harnesses.cline.permissions.full]
arguments = []
mode = ""

[delegation]
allow = ["cline"]
"#,
    )?;
    stock.validate()?;
    assert!(
        stock
            .delegation
            .is_allowed(Provider::Acp, Some("cline"), "default")
    );
    let settings = stock.acp_settings(Some("cline"), "default")?;
    assert_eq!(
        settings.arguments,
        vec![
            "/usr/local/lib/node_modules/cline/bin/cline",
            "--acp",
            "--auto-approve",
            "false"
        ]
    );
    assert_eq!(settings.mode, "act");
    assert_eq!(
        settings
            .values
            .get("CLINE_NO_AUTO_UPDATE")
            .map(String::as_str),
        Some("1")
    );
    // Legacy upgrade must NOT widen environment variables.
    assert_eq!(settings.environment, vec!["CLINE_DIR", "CLINE_DATA_DIR"]);

    // Customized environment allowlist is preserved untouched.
    let custom: ConfigFile = toml::from_str(
        r#"
version = 1

[harnesses.cline]
driver = "acp-stdio"
command = "/usr/bin/node"
arguments = ["/usr/local/lib/node_modules/cline/bin/cline", "--acp"]
environment = []

[harnesses.cline.permissions.default]
arguments = []
mode = ""
"#,
    )?;
    custom.validate()?;
    let custom_settings = custom.acp_settings(Some("cline"), "default")?;
    assert_eq!(
        custom_settings.arguments,
        vec!["/usr/local/lib/node_modules/cline/bin/cline", "--acp"]
    );
    assert_eq!(custom_settings.mode, "");
    assert!(custom_settings.values.is_empty());
    assert!(custom_settings.environment.is_empty());

    Ok(())
}

#[test]
fn cline_legacy_bare_node_exe_and_scriptless_handling() -> Check {
    // Bare Windows `node.exe` with absolute cline script upgrades cleanly.
    let win_bare: ConfigFile = toml::from_str(
        r#"
version = 1

[harnesses.cline]
driver = "acp-stdio"
command = "node.exe"
arguments = ["C:\\Users\\dev\\AppData\\Roaming\\npm\\node_modules\\cline\\bin\\cline", "--acp"]
environment = ["CLINE_DIR", "CLINE_DATA_DIR"]

[harnesses.cline.permissions.default]
arguments = []
mode = ""
"#,
    )?;
    win_bare.validate()?;
    let win_settings = win_bare.acp_settings(Some("cline"), "default")?;
    assert_eq!(win_settings.mode, "act");
    assert_eq!(
        win_settings.arguments.last().map(String::as_str),
        Some("false")
    );
    assert_eq!(
        win_settings
            .values
            .get("CLINE_NO_AUTO_UPDATE")
            .map(String::as_str),
        Some("1")
    );

    // Scriptless `node --acp` has no Cline entrypoint and must NOT be upgraded.
    let scriptless: ConfigFile = toml::from_str(
        r#"
version = 1

[harnesses.cline]
driver = "acp-stdio"
command = "node"
arguments = ["--acp"]
environment = ["CLINE_DIR", "CLINE_DATA_DIR"]

[harnesses.cline.permissions.default]
arguments = []
mode = ""
"#,
    )?;
    scriptless.validate()?;
    let scriptless_settings = scriptless.acp_settings(Some("cline"), "default")?;
    assert_eq!(scriptless_settings.arguments, vec!["--acp"]);
    assert_eq!(scriptless_settings.mode, "");
    assert!(scriptless_settings.values.is_empty());
    Ok(())
}
