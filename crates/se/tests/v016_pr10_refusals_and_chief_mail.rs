//! End-to-end real-binary verification for v0.1.6 PR #10:
//! - Permission refusals show in plain `se history` (without `--all`) and on the
//!   agent's line in `se status` (both live and after stop).
//! - Project mail aimed at the Chief of Staff is refused with a direct pointer
//!   to `se chief escalate` (`stateengine_chief_escalate`).
//! - The Chief of Staff can mail `owner` from its coordination home, and the
//!   Owner sees unread count in `se status --all` and reads/marks it cleanly.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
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
        let _ = Command::new(env!("CARGO_BIN_EXE_se"))
            .args(["--home", &self.0.join("home").display().to_string(), "down"])
            .output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_se_with_env(
    home: &Path,
    cwd: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.current_dir(cwd)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .arg("--home")
        .arg(home)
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

fn run_se(
    home: &Path,
    cwd: &Path,
    args: &[&str],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    run_se_with_env(home, cwd, &[], args)
}

fn run_se_json_with_env(
    home: &Path,
    cwd: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut full = args.to_vec();
    full.push("--json");
    let (ok, stdout, stderr) = run_se_with_env(home, cwd, extra_env, &full)?;
    if !ok {
        return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
    }
    Ok(serde_json::from_str(&stdout)?)
}

fn run_se_json(
    home: &Path,
    cwd: &Path,
    args: &[&str],
) -> Result<Value, Box<dyn std::error::Error>> {
    run_se_json_with_env(home, cwd, &[], args)
}

fn wait_file(path: &Path, timeout: Duration) -> Result<String, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            let trimmed = text.trim().to_owned();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {}", path.display()).into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

struct McpBridge {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}
impl McpBridge {
    fn connect(home: &Path, cwd: &Path, seat: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_se"))
            .current_dir(cwd)
            .env_remove("SE_SESSION")
            .env_remove("SE_HOME")
            .arg("--home")
            .arg(home)
            .args(["mcp", "--stdio", "--as", seat])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child.stdin.take().ok_or("mcp stdin missing")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("mcp stdout missing")?);
        let mut bridge = Self {
            child,
            stdin,
            stdout,
            next_id: 0,
        };
        let init = bridge.request(
            "initialize",
            serde_json::json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "pr10-test", "version": "1"}
            }),
        )?;
        assert!(
            init.get("result").is_some(),
            "mcp initialize failed: {init}"
        );
        Ok(bridge)
    }

    fn request(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<Value, Box<dyn std::error::Error>> {
        self.next_id += 1;
        let id = self.next_id;
        let frame = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        writeln!(self.stdin, "{frame}")?;
        self.stdin.flush()?;
        let mut line = String::new();
        loop {
            line.clear();
            let n = self.stdout.read_line(&mut line)?;
            if n == 0 {
                return Err(format!("mcp bridge closed before replying to {method}").into());
            }
            let msg: Value = serde_json::from_str(line.trim())?;
            if msg.get("id").and_then(Value::as_u64) == Some(id) {
                return Ok(msg);
            }
        }
    }

    fn call_tool(
        &mut self,
        name: &str,
        arguments: Value,
    ) -> Result<Value, Box<dyn std::error::Error>> {
        let reply = self.request(
            "tools/call",
            serde_json::json!({ "name": name, "arguments": arguments }),
        )?;
        let result = reply
            .get("result")
            .ok_or_else(|| format!("mcp tool {name} returned error: {reply}"))?;
        if result.get("isError").and_then(Value::as_bool) == Some(true) {
            return Err(format!("mcp tool {name} failed: {result}").into());
        }
        Ok(result
            .get("structuredContent")
            .cloned()
            .unwrap_or_else(|| result.clone()))
    }
}
impl Drop for McpBridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const FAKE_ACP_REFUSE_SCRIPT: &str = r#"
import json, os, sys

session_file = sys.argv[1] if len(sys.argv) > 1 else None
mode = sys.argv[2] if len(sys.argv) > 2 else "plain"
if session_file and os.environ.get("SE_SESSION") and not os.path.exists(session_file):
    with open(session_file, "w", encoding="utf-8") as fh:
        fh.write(os.environ["SE_SESSION"])

pending_prompt_id = None
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": 1,
                "agentCapabilities": {"loadSession": True},
            },
        }) + "\n")
        sys.stdout.flush()
    elif method == "session/new":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"sessionId": "fake-acp-conv-pr10"},
        }) + "\n")
        sys.stdout.flush()
    elif method == "session/prompt":
        if mode == "refuse":
            pending_prompt_id = req_id
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": 9001,
                "method": "session/request_permission",
                "params": {
                    "sessionId": "fake-acp-conv-pr10",
                    "toolCall": {
                        "toolCallId": "call-refuse-1",
                        "title": "Run shell command",
                        "kind": "execute",
                        "rawInput": {"command": "rm -rf /tmp/pr10-blocked"},
                    },
                    "options": [
                        {"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"},
                        {"optionId": "reject-once", "name": "Reject", "kind": "reject_once"},
                    ],
                },
            }) + "\n")
            sys.stdout.flush()
        else:
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": "fake-acp-conv-pr10",
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": "Ready."},
                    },
                },
            }) + "\n")
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"stopReason": "end_turn"},
            }) + "\n")
            sys.stdout.flush()
    elif method is None and req_id == 9001 and pending_prompt_id is not None:
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "fake-acp-conv-pr10",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "Command was refused by locked preset."},
                },
            },
        }) + "\n")
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": pending_prompt_id,
            "result": {"stopReason": "end_turn"},
        }) + "\n")
        sys.stdout.flush()
        pending_prompt_id = None
    elif req_id is not None:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}) + "\n")
        sys.stdout.flush()
"#;

fn setup_refusal_worker(root: &Path, home: &Path, repo: &Path) -> Check {
    let acp_script = root.join("fake_acp_refuse.py");
    fs::write(&acp_script, FAKE_ACP_REFUSE_SCRIPT)?;
    let session_file = root.join("agent_session.txt");

    let _init = run_se_json(
        home,
        repo,
        &[
            "init",
            "--repo",
            &repo.display().to_string(),
            "--preset",
            "locked",
        ],
    )?;
    let _harness = run_se_json(
        home,
        repo,
        &[
            "harness",
            "add",
            "refuse-acp",
            "--command",
            "python3",
            "--arg=-u",
            &format!("--arg={}", acp_script.display()),
            &format!("--arg={}", session_file.display()),
            "--arg=refuse",
        ],
    )?;
    let cfg_path = home.join("config.toml");
    let cfg = fs::read_to_string(&cfg_path)?;
    assert!(
        cfg.contains("[profiles.default]"),
        "missing default profile:\n{cfg}"
    );
    let cfg = cfg
        .replace(
            "[profiles.default]\nsandbox = \"workspace-write\"",
            "[profiles.default]\npreset = \"locked\"\nsandbox = \"read-only\"",
        )
        .replace("preset = \"default\"", "preset = \"locked\"");
    fs::write(&cfg_path, cfg)?;
    let _agent = run_se_json(
        home,
        repo,
        &["agent", "add", "locked-worker", "--harness", "refuse-acp"],
    )?;
    let _up = run_se_json(home, repo, &["up"])?;
    let _launch = run_se_json(
        home,
        repo,
        &[
            "launch",
            "locked-worker",
            "--detach",
            "--task",
            "try the blocked command",
        ],
    )?;
    let _session = wait_file(&session_file, Duration::from_secs(15))?;
    Ok(())
}

fn wait_plain_refusal_history(
    home: &Path,
    repo: &Path,
) -> Result<String, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut plain_history = String::new();
    while Instant::now() < deadline {
        let (ok, out, _) = run_se(home, repo, &["history", "--agent", "locked-worker"])?;
        if ok {
            plain_history = out;
            if plain_history.contains("Permission refused") {
                return Ok(plain_history);
            }
        }
        thread::sleep(Duration::from_millis(150));
    }
    let (_, all_out, all_err) = run_se(
        home,
        repo,
        &["history", "--all", "--agent", "locked-worker"],
    )?;
    let (_, st_out, _) = run_se(home, repo, &["status"])?;
    Err(format!(
        "plain history never showed refusal:\nPLAIN:\n{plain_history}\nALL:\n{all_out}\nALL_ERR:\n{all_err}\nSTATUS:\n{st_out}"
    )
    .into())
}

#[test]
fn plain_history_and_status_show_permission_refusals_end_to_end() -> Check {
    let root = TempRoot::new("v016-pr10-refusal")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;
    setup_refusal_worker(root.path(), &home, &repo)?;

    let plain_history = wait_plain_refusal_history(&home, &repo)?;
    assert!(
        plain_history.contains("Permission refused")
            && plain_history.contains("rm -rf /tmp/pr10-blocked")
            && plain_history.contains("Command was refused by locked preset."),
        "plain `se history` must show both refusal and chat turn:\n{plain_history}"
    );
    assert!(
        !plain_history.contains("Session prepared"),
        "plain `se history` must not leak non-refusal lifecycle events:\n{plain_history}"
    );

    let (ok_chat_only, chat_only, err_chat_only) = run_se(
        &home,
        &repo,
        &[
            "history",
            "--agent",
            "locked-worker",
            "--kind",
            "session.turn",
        ],
    )?;
    assert!(
        ok_chat_only,
        "explicit --kind session.turn failed: {err_chat_only}"
    );
    assert!(
        !chat_only.contains("Permission refused"),
        "explicit `--kind session.turn` must remain chat-only:\n{chat_only}"
    );

    let (ok_live_status, live_status, err_live_status) = run_se(&home, &repo, &["status"])?;
    assert!(ok_live_status, "live se status failed: {err_live_status}");
    assert!(
        live_status.contains("Agent locked-worker:")
            && live_status.contains("tool request refused")
            && live_status.contains("Tool request refused:")
            && live_status.contains("rm -rf /tmp/pr10-blocked"),
        "live `se status` must flag refusal on agent line and detail:\n{live_status}"
    );
    assert_eq!(
        live_status.matches("Tool request refused:").count(),
        1,
        "live `se status` must not duplicate refusal line:\n{live_status}"
    );

    let _stop = run_se_json(&home, &repo, &["stop", "locked-worker"])?;
    let (ok_stopped_status, stopped_status, err_stopped_status) =
        run_se(&home, &repo, &["status"])?;
    assert!(
        ok_stopped_status,
        "post-stop se status failed: {err_stopped_status}"
    );
    assert!(
        stopped_status.contains("Agent locked-worker: stopped")
            && stopped_status.contains("tool request refused")
            && stopped_status.contains("Tool request refused:")
            && stopped_status.contains("rm -rf /tmp/pr10-blocked"),
        "stopped `se status` must keep refusal on agent line and detail:\n{stopped_status}"
    );

    let (ok_down, _, err_down) = run_se(&home, &repo, &["down"])?;
    assert!(ok_down, "se down failed: {err_down}");
    Ok(())
}

fn setup_chief_and_captain(
    root: &Path,
    home: &Path,
    repo: &Path,
) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    let acp_script = root.join("fake_acp.py");
    fs::write(&acp_script, FAKE_ACP_REFUSE_SCRIPT)?;
    let captain_session_file = root.join("captain_session.txt");

    let _init = run_se_json(home, repo, &["init", "--repo", &repo.display().to_string()])?;
    let _cap_harness = run_se_json(
        home,
        repo,
        &[
            "harness",
            "add",
            "cap-acp",
            "--command",
            "python3",
            "--arg=-u",
            &format!("--arg={}", acp_script.display()),
            &format!("--arg={}", captain_session_file.display()),
            "--arg=plain",
        ],
    )?;
    let _cap_agent = run_se_json(home, repo, &["agent", "add", "cap", "--harness", "cap-acp"])?;
    let _set_cap = run_se_json(home, repo, &["captain", "set", "cap"])?;

    let chief_init = run_se_json(home, repo, &["chief", "init", "--name", "boss"])?;
    let coord_home_id = chief_init["home"]["project"]
        .as_str()
        .ok_or("coordination home id missing")?
        .to_owned();
    let chief_id = chief_init["home"]["chief"]["id"]
        .as_str()
        .ok_or("chief agent id missing")?
        .to_owned();
    let _attach = run_se_json(home, repo, &["chief", "attach", "repo"])?;
    let _up = run_se_json(home, repo, &["up"])?;
    let _launch_cap = run_se_json(home, repo, &["launch", "cap", "--detach"])?;
    let cap_session = wait_file(&captain_session_file, Duration::from_secs(15))?;
    Ok((coord_home_id, chief_id, cap_session))
}

fn assert_project_chief_mail_refusals(
    home: &Path,
    repo: &Path,
    cap_session: &str,
    chief_id: &str,
    directive_msg_id: &str,
) -> Check {
    for (label, args) in [
        ("literal chief", vec!["msg", "send", "chief", "hello"]),
        ("custom chief name", vec!["msg", "send", "boss", "hello"]),
        ("exact chief id", vec!["msg", "send", chief_id, "hello"]),
        (
            "reply to chief directive",
            vec![
                "msg",
                "send",
                "unknown-name",
                "--reply-to",
                directive_msg_id,
                "hello",
            ],
        ),
    ] {
        let (ok, stdout, stderr) =
            run_se_with_env(home, repo, &[("SE_SESSION", cap_session)], &args)?;
        assert!(
            !ok,
            "{label} should be refused: stdout={stdout} stderr={stderr}"
        );
        let combined = format!("{stdout}{stderr}");
        assert!(
            combined.contains("se chief escalate")
                && combined.contains("stateengine_chief_escalate"),
            "{label} refusal must point to se chief escalate:\n{combined}"
        );
    }

    let (ok_owner_send, out_owner_send, err_owner_send) =
        run_se(home, repo, &["msg", "send", "chief", "hello"])?;
    assert!(
        !ok_owner_send,
        "owner project msg send chief should be refused"
    );
    let combined_owner = format!("{out_owner_send}{err_owner_send}");
    assert!(
        combined_owner.contains("se chief escalate")
            && combined_owner.contains("stateengine_chief_escalate"),
        "owner refusal must point to se chief escalate:\n{combined_owner}"
    );

    let (ok_other, out_other, err_other) = run_se_with_env(
        home,
        repo,
        &[("SE_SESSION", cap_session)],
        &["msg", "send", "no-such-agent", "hello"],
    )?;
    assert!(!ok_other, "unknown agent should still fail");
    assert!(
        !format!("{out_other}{err_other}").contains("se chief escalate"),
        "unrelated unknown target must not mention se chief escalate"
    );
    Ok(())
}

#[test]
fn chief_mail_refusal_points_to_escalate_and_chief_can_mail_owner() -> Check {
    let root = TempRoot::new("v016-pr10-chief-mail")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;

    let (coord_home_id, chief_id, cap_session) =
        setup_chief_and_captain(root.path(), &home, &repo)?;
    let mut chief_mcp = McpBridge::connect(&home, &repo, "boss")?;
    let directive = chief_mcp.call_tool(
        "stateengine_chief_send",
        serde_json::json!({
            "target_project": "repo",
            "body": "check build",
            "idempotency_key": "pr10-chief-directive-1"
        }),
    )?;
    let directive_msg_id = directive["message_id"]
        .as_str()
        .ok_or_else(|| format!("directive message_id missing: {directive}"))?
        .to_owned();

    assert_project_chief_mail_refusals(&home, &repo, &cap_session, &chief_id, &directive_msg_id)?;

    let escalated = run_se_json_with_env(
        &home,
        &repo,
        &[("SE_SESSION", cap_session.as_str())],
        &["chief", "escalate", "build failed on step 2"],
    )?;
    assert!(escalated["message_id"].as_str().is_some());

    let chief_to_owner = chief_mcp.call_tool(
        "stateengine_msg_send",
        serde_json::json!({
            "to": "owner",
            "body": "Chief report: release is ready",
            "idempotency_key": "pr10-chief-to-owner-1"
        }),
    )?;
    let owner_msg_id = chief_to_owner["message_id"]
        .as_str()
        .ok_or("chief->owner message_id missing")?
        .to_owned();

    let status_all_json = run_se_json(&home, &repo, &["status", "--all"])?;
    assert_eq!(status_all_json["chief"]["owner_unread"], 1);
    let (ok_status_all, status_all_text, err_status_all) =
        run_se(&home, &repo, &["status", "--all"])?;
    assert!(ok_status_all, "se status --all failed: {err_status_all}");
    assert!(
        status_all_text.contains("1 unread for owner"),
        "{status_all_text}"
    );

    let inbox = run_se_json(&home, &repo, &["--project", &coord_home_id, "msg", "inbox"])?;
    let items = inbox["items"].as_array().ok_or("inbox items missing")?;
    assert!(
        items.iter().any(|m| {
            m["id"].as_str() == Some(owner_msg_id.as_str())
                && m["body"]["text"]
                    .as_str()
                    .is_some_and(|b| b.contains("Chief report: release is ready"))
        }),
        "owner coordination home inbox missing chief message: {inbox}"
    );

    let _read = run_se_json(
        &home,
        &repo,
        &["--project", &coord_home_id, "msg", "read", &owner_msg_id],
    )?;
    assert_eq!(
        run_se_json(&home, &repo, &["status", "--all"])?["chief"]["owner_unread"],
        0
    );

    let reply = run_se_json(
        &home,
        &repo,
        &[
            "--project",
            &coord_home_id,
            "msg",
            "send",
            "boss",
            "Looks good",
        ],
    )?;
    assert!(reply["message_id"].as_str().is_some());

    drop(chief_mcp);
    let (ok_down, _, err_down) = run_se(&home, &repo, &["down"])?;
    assert!(ok_down, "se down failed: {err_down}");
    Ok(())
}
