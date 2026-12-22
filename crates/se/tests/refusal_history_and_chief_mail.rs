//! End-to-end real-binary verification for:
//! - Permission refusals in plain `se history` (without `--all`) and on the
//!   agent's line in `se status` (cleared after a clean turn, retained after stop).
//! - Caller-specific refusals when project mail targets the Chief of Staff,
//!   including detached projects, non-captain agents, Owners, and local agents
//!   named `chief`.
//! - Chief of Staff mailing `owner` from its coordination home (send, unread
//!   count, inbox, read, supersede, dismiss, and Owner reply).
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
                "clientInfo": {"name": "chief-mail-test", "version": "1"}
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

const FAKE_ACP_SCRIPT: &str = r#"
import json, os, sys

session_file = sys.argv[1] if len(sys.argv) > 1 else None
mode = sys.argv[2] if len(sys.argv) > 2 else "plain"
if session_file and os.environ.get("SE_SESSION") and not os.path.exists(session_file):
    with open(session_file, "w", encoding="utf-8") as fh:
        fh.write(os.environ["SE_SESSION"])

pending_prompt_id = None
prompt_count = 0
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
            "result": {"sessionId": "fake-acp-conv-refusal"},
        }) + "\n")
        sys.stdout.flush()
    elif method == "session/prompt":
        prompt_count += 1
        if mode == "refuse" and prompt_count == 1:
            pending_prompt_id = req_id
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": 9001,
                "method": "session/request_permission",
                "params": {
                    "sessionId": "fake-acp-conv-refusal",
                    "toolCall": {
                        "toolCallId": "call-refuse-1",
                        "title": "Run shell command",
                        "kind": "execute",
                        "rawInput": {"command": "rm -rf /tmp/blocked-cmd"},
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
                    "sessionId": "fake-acp-conv-refusal",
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": f"Clean turn {prompt_count}."},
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
                "sessionId": "fake-acp-conv-refusal",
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
    fs::write(&acp_script, FAKE_ACP_SCRIPT)?;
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
    use_ephemeral_listen_port(home)?;
    let cfg_path = home.join("config.toml");
    let mut cfg = fs::read_to_string(&cfg_path)?;
    cfg.push_str("\n[harnesses.refuse-acp.permissions.locked]\narguments = []\nmode = \"\"\n");
    fs::write(&cfg_path, cfg)?;
    let _agent = run_se_json(
        home,
        repo,
        &[
            "agent",
            "add",
            "locked-worker",
            "--harness",
            "refuse-acp",
            "--profile",
            "locked",
        ],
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
    let _session = wait_file(&session_file, Duration::from_secs(30))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut denied = false;
    while Instant::now() < deadline {
        let (ok, out, _) = run_se(home, repo, &["approve", "--json"])?;
        if ok && out.contains("locked-worker") {
            let _ = run_se_json(home, repo, &["deny", "locked-worker"])?;
            denied = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        denied,
        "locked-worker approval never arrived for Owner deny"
    );
    Ok(())
}

/// Remove the static `listen_port` written by `se init` so parallel test hosts
/// bind OS-selected ephemeral loopback ports instead of colliding.
fn use_ephemeral_listen_port(home: &Path) -> Check {
    let path = home.join("config.toml");
    let text = fs::read_to_string(&path)?;
    let mut table: toml::Table = toml::from_str(&text)?;
    if let Some(runtime) = table.get_mut("runtime").and_then(toml::Value::as_table_mut) {
        runtime.remove("listen_port");
    }
    fs::write(&path, toml::to_string_pretty(&table)?)?;
    Ok(())
}

fn wait_history_contains_all(
    home: &Path,
    repo: &Path,
    needles: &[&str],
) -> Result<String, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut plain_history = String::new();
    while Instant::now() < deadline {
        let (ok, out, _) = run_se(home, repo, &["history", "--agent", "locked-worker"])?;
        if ok {
            plain_history = out;
            if needles.iter().all(|needle| plain_history.contains(needle)) {
                return Ok(plain_history);
            }
        }
        thread::sleep(Duration::from_millis(150));
    }
    Err(format!("plain history never contained {needles:?}:\n{plain_history}").into())
}

fn wait_status(
    home: &Path,
    repo: &Path,
    label: &str,
    predicate: impl Fn(&str) -> bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut last = String::new();
    while Instant::now() < deadline {
        let (ok, out, err) = run_se(home, repo, &["status"])?;
        if ok {
            if predicate(&out) {
                return Ok(out);
            }
            last = out;
        } else {
            last = format!("status failed: {err}\n{out}");
        }
        thread::sleep(Duration::from_millis(120));
    }
    Err(format!("se status never satisfied {label}:\n{last}").into())
}

#[test]
fn plain_history_and_status_show_permission_refusals_end_to_end() -> Check {
    let root = TempRoot::new("refusal-history")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;
    setup_refusal_worker(root.path(), &home, &repo)?;

    let plain_history = wait_history_contains_all(
        &home,
        &repo,
        &[
            "Permission refused",
            "rm -rf /tmp/blocked-cmd",
            "Command was refused by locked preset.",
        ],
    )?;
    assert!(
        !plain_history.contains("Session prepared"),
        "plain `se history` should show refusal and chat turn without lifecycle noise:\n{plain_history}"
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

    let _live_status = wait_status(
        &home,
        &repo,
        "live refusal shown once on header and detail",
        |status| {
            status.contains("Agent locked-worker:")
                && status.contains("tool request refused")
                && status.contains("rm -rf /tmp/blocked-cmd")
                && status.matches("Tool request refused:").count() == 1
        },
    )?;

    // Trigger a second clean turn: the live refusal clears, so live status must
    // no longer flag the agent with the stale turn-1 refusal.
    let _follow_up = run_se_json(&home, &repo, &["msg", "send", "locked-worker", "follow up"])?;
    let _turn2 = wait_history_contains_all(&home, &repo, &["Clean turn 2."])?;
    let _clean_status = wait_status(
        &home,
        &repo,
        "live refusal cleared after clean turn",
        |status| {
            status.contains("Agent locked-worker:")
                && !status.contains("tool request refused")
                && !status.contains("Tool request refused:")
        },
    )?;

    // After stop, the saved session refusal remains visible for inspection.
    let _stop = run_se_json(&home, &repo, &["stop", "locked-worker"])?;
    let (ok_stopped, stopped_status, err_stopped) = run_se(&home, &repo, &["status"])?;
    assert!(ok_stopped, "post-stop se status failed: {err_stopped}");
    assert!(
        stopped_status.contains("Agent locked-worker: stopped")
            && stopped_status.contains("tool request refused")
            && stopped_status.contains("Tool request refused:")
            && stopped_status.contains("rm -rf /tmp/blocked-cmd"),
        "stopped `se status` must retain refusal visibility:\n{stopped_status}"
    );

    let (ok_down, _, err_down) = run_se(&home, &repo, &["down"])?;
    assert!(ok_down, "se down failed: {err_down}");
    Ok(())
}

struct ChiefFixture {
    coord_home_id: String,
    chief_id: String,
    cap_session: String,
    worker_session: String,
}

fn setup_chief_and_crew(
    root: &Path,
    home: &Path,
    repo: &Path,
) -> Result<ChiefFixture, Box<dyn std::error::Error>> {
    let acp_script = root.join("fake_acp.py");
    fs::write(&acp_script, FAKE_ACP_SCRIPT)?;
    let cap_session_file = root.join("captain_session.txt");
    let worker_session_file = root.join("worker_session.txt");

    let _init = run_se_json(home, repo, &["init", "--repo", &repo.display().to_string()])?;
    use_ephemeral_listen_port(home)?;
    for (name, file) in [
        ("cap-acp", &cap_session_file),
        ("worker-acp", &worker_session_file),
    ] {
        let _h = run_se_json(
            home,
            repo,
            &[
                "harness",
                "add",
                name,
                "--command",
                "python3",
                "--arg=-u",
                &format!("--arg={}", acp_script.display()),
                &format!("--arg={}", file.display()),
                "--arg=plain",
            ],
        )?;
    }
    let _cap = run_se_json(home, repo, &["agent", "add", "cap", "--harness", "cap-acp"])?;
    let _worker = run_se_json(
        home,
        repo,
        &["agent", "add", "worker", "--harness", "worker-acp"],
    )?;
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
    let _launch_worker = run_se_json(home, repo, &["launch", "worker", "--detach"])?;
    Ok(ChiefFixture {
        coord_home_id,
        chief_id,
        cap_session: wait_file(&cap_session_file, Duration::from_secs(15))?,
        worker_session: wait_file(&worker_session_file, Duration::from_secs(15))?,
    })
}

fn assert_project_chief_mail_refusals(
    home: &Path,
    repo: &Path,
    fx: &ChiefFixture,
    directive_msg_id: &str,
) -> Check {
    // Captain naming "chief" or replying to a Chief directive gets `se chief escalate`.
    for (label, args) in [
        (
            "captain literal chief",
            vec!["msg", "send", "chief", "hello"],
        ),
        (
            "captain reply to chief directive",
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
            run_se_with_env(home, repo, &[("SE_SESSION", &fx.cap_session)], &args)?;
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

    // Agents cannot probe the Chief's private custom name or ID across the boundary.
    for probe in ["boss", fx.chief_id.as_str()] {
        let (ok, stdout, stderr) = run_se_with_env(
            home,
            repo,
            &[("SE_SESSION", &fx.cap_session)],
            &["msg", "send", probe, "hello"],
        )?;
        assert!(!ok, "probe {probe} should fail");
        assert!(
            !format!("{stdout}{stderr}").contains("se chief escalate"),
            "agent probing private Chief name/id {probe} must not get a Chief oracle"
        );
    }

    // Non-captain agent is directed to tell its captain instead of dead-ending at escalate.
    let (ok_w, out_w, err_w) = run_se_with_env(
        home,
        repo,
        &[("SE_SESSION", &fx.worker_session)],
        &["msg", "send", "chief", "hello"],
    )?;
    assert!(!ok_w, "worker msg send chief should be refused");
    let combined_w = format!("{out_w}{err_w}");
    assert!(
        combined_w.contains("Tell your captain instead"),
        "non-captain refusal should direct to captain:\n{combined_w}"
    );

    // Owner gets the exact working coordination-home mail command (NOT `se chief escalate`).
    let (ok_owner, out_owner, err_owner) = run_se(home, repo, &["msg", "send", "chief", "hello"])?;
    assert!(!ok_owner, "owner project msg send chief should be refused");
    let combined_owner = format!("{out_owner}{err_owner}");
    assert!(
        combined_owner.contains("--home")
            && combined_owner.contains(&home.display().to_string())
            && combined_owner.contains(&format!("--project {} msg send boss", fx.coord_home_id))
            && !combined_owner.contains("se chief escalate"),
        "owner refusal must preserve --home and name working coordination-home command:\n{combined_owner}"
    );
    Ok(())
}

fn verify_chief_to_owner_mail_lifecycle(
    home: &Path,
    repo: &Path,
    coord_home_id: &str,
    chief_mcp: &mut McpBridge,
) -> Check {
    // Send -> unread 1 -> inbox -> read -> unread 0.
    let first = chief_mcp.call_tool(
        "stateengine_msg_send",
        serde_json::json!({
            "to": "owner",
            "body": "Chief report: release is ready",
            "idempotency_key": "chief-owner-send-1"
        }),
    )?;
    let first_id = first["message_id"]
        .as_str()
        .ok_or("first message_id missing")?
        .to_owned();
    assert_eq!(
        run_se_json(home, repo, &["status", "--all"])?["chief"]["owner_unread"],
        1
    );
    let inbox = run_se_json(home, repo, &["--project", coord_home_id, "msg", "inbox"])?;
    let items = inbox["items"].as_array().ok_or("inbox items missing")?;
    assert!(
        items.iter().any(|m| {
            m["id"].as_str() == Some(first_id.as_str())
                && m["body"]["text"]
                    .as_str()
                    .is_some_and(|b| b.contains("Chief report: release is ready"))
        }),
        "owner coordination home inbox missing chief message: {inbox}"
    );
    let _read = run_se_json(
        home,
        repo,
        &["--project", coord_home_id, "msg", "read", &first_id],
    )?;
    assert_eq!(
        run_se_json(home, repo, &["status", "--all"])?["chief"]["owner_unread"],
        0
    );

    // Send -> supersede -> unread stays 1 -> dismiss -> unread 0.
    let second = chief_mcp.call_tool(
        "stateengine_msg_send",
        serde_json::json!({
            "to": "owner",
            "body": "Draft status",
            "idempotency_key": "chief-owner-send-2"
        }),
    )?;
    let second_id = second["message_id"]
        .as_str()
        .ok_or("second message_id missing")?
        .to_owned();
    let third = chief_mcp.call_tool(
        "stateengine_msg_send",
        serde_json::json!({
            "to": "owner",
            "body": "Updated status",
            "supersedes": second_id,
            "idempotency_key": "chief-owner-send-3"
        }),
    )?;
    let third_id = third["message_id"]
        .as_str()
        .ok_or("third message_id missing")?
        .to_owned();
    assert_eq!(
        run_se_json(home, repo, &["status", "--all"])?["chief"]["owner_unread"],
        1
    );
    let _dismiss = run_se_json(
        home,
        repo,
        &["--project", coord_home_id, "msg", "dismiss", &third_id],
    )?;
    assert_eq!(
        run_se_json(home, repo, &["status", "--all"])?["chief"]["owner_unread"],
        0
    );

    // Owner replies using the exact coordination-home command.
    let reply = run_se_json(
        home,
        repo,
        &[
            "--project",
            coord_home_id,
            "msg",
            "send",
            "boss",
            "Looks good",
        ],
    )?;
    assert!(reply["message_id"].as_str().is_some());
    Ok(())
}

#[test]
fn chief_mail_refusals_and_owner_coordination_mail_work_end_to_end() -> Check {
    let root = TempRoot::new("chief-mail-lifecycle")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;

    let fx = setup_chief_and_crew(root.path(), &home, &repo)?;
    let mut chief_mcp = McpBridge::connect(&home, &repo, "boss")?;
    let directive = chief_mcp.call_tool(
        "stateengine_chief_send",
        serde_json::json!({
            "target_project": "repo",
            "body": "check build",
            "idempotency_key": "chief-directive-1"
        }),
    )?;
    let directive_msg_id = directive["message_id"]
        .as_str()
        .ok_or_else(|| format!("directive message_id missing: {directive}"))?
        .to_owned();

    assert_project_chief_mail_refusals(&home, &repo, &fx, &directive_msg_id)?;

    let escalated = run_se_json_with_env(
        &home,
        &repo,
        &[("SE_SESSION", fx.cap_session.as_str())],
        &["chief", "escalate", "build failed on step 2"],
    )?;
    assert!(escalated["message_id"].as_str().is_some());

    verify_chief_to_owner_mail_lifecycle(&home, &repo, &fx.coord_home_id, &mut chief_mcp)?;

    // Detach the project: replying to an older Chief directive now says the project is not attached.
    let _revoke = run_se_json(&home, &repo, &["chief", "revoke", "repo"])?;
    let (ok_det, out_det, err_det) = run_se_with_env(
        &home,
        &repo,
        &[("SE_SESSION", fx.cap_session.as_str())],
        &[
            "msg",
            "send",
            "unknown-name",
            "--reply-to",
            &directive_msg_id,
            "late reply",
        ],
    )?;
    assert!(!ok_det, "detached reply should be refused");
    let combined_det = format!("{out_det}{err_det}");
    assert!(
        combined_det.contains("not attached") && combined_det.contains("se chief attach"),
        "detached reply refusal should name se chief attach:\n{combined_det}"
    );

    // A local project agent named `chief` still receives project mail normally.
    let _local_chief = run_se_json(
        &home,
        &repo,
        &["agent", "add", "chief", "--harness", "cap-acp"],
    )?;
    let local_mail = run_se_json_with_env(
        &home,
        &repo,
        &[("SE_SESSION", fx.cap_session.as_str())],
        &["msg", "send", "chief", "hello local teammate"],
    )?;
    assert!(local_mail["message_id"].as_str().is_some());

    drop(chief_mcp);
    let (ok_down, _, err_down) = run_se(&home, &repo, &["down"])?;
    assert!(ok_down, "se down failed: {err_down}");
    Ok(())
}
