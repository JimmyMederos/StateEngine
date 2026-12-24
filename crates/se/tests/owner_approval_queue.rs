//! End-to-end verification for the Owner approval queue:
//! - A stricter-level helper's tool call pauses for Owner approval.
//! - Owner `se status` shows "needs your approval" with `se approve`/`se deny`.
//! - Owner `se msg inbox` receives an automated approval notice with exact commands.
//! - A parent agent sees waiting state (`approval-needed`) but is refused if it
//!   attempts `se approve` or `se deny`.
//! - Owner `se approve` allows turn 1 to complete; Owner `se deny` refuses turn 2
//!   and records the refusal in status and history.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

type Check = Result<(), Box<dyn std::error::Error>>;
static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

struct TempRoot(PathBuf);
impl TempRoot {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let dir = std::env::temp_dir().join(format!(
            "se-{tag}-{}-{}",
            std::process::id(),
            NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_se_env(
    home: &Path,
    repo: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.current_dir(repo)
        .env_remove("SE_SESSION")
        .env_remove("STATEENGINE_HOME")
        .env("SE_HOME", home)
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

fn run_se_json(
    home: &Path,
    repo: &Path,
    args: &[&str],
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.extend_from_slice(args);
    full.push("--json");
    let (ok, out, err) = run_se_env(home, repo, &full, &[])?;
    if !ok {
        return Err(format!("se {args:?} failed:\nstdout: {out}\nstderr: {err}").into());
    }
    Ok(serde_json::from_str(&out)?)
}

fn wait_file(path: &Path, timeout: Duration) -> Result<String, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(path)
            && !text.trim().is_empty()
        {
            return Ok(text.trim().to_owned());
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(format!("timed out waiting for {}", path.display()).into())
}

fn wait_approval(
    home: &Path,
    repo: &Path,
    agent: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        let (ok, out, _) = run_se_env(home, repo, &["approve", "--json"], &[])?;
        if ok
            && let Ok(v) = serde_json::from_str::<Value>(&out)
            && let Some(items) = v["approvals"].as_array()
            && let Some(found) = items
                .iter()
                .find(|a| a["agent_name"].as_str() == Some(agent))
            && let Some(id) = found["approval_id"].as_str()
        {
            return Ok(id.to_owned());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!("timed out waiting for pending approval from {agent}").into())
}

fn wait_history(
    home: &Path,
    repo: &Path,
    agent: &str,
    needle: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        let (ok, out, _) = run_se_env(home, repo, &["history", "--agent", agent], &[])?;
        if ok && out.contains(needle) {
            return Ok(out);
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!("history for {agent} never contained {needle:?}").into())
}

const FAKE_ACP_APPROVAL: &str = r#"import json, os, sys

session_file = sys.argv[1]
mode = sys.argv[2]
with open(session_file, "w", encoding="utf-8") as fh:
    fh.write(os.environ.get("SE_SESSION", ""))

prompt_count = 0
pending_prompt_id = None
pending_perm_id = None

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"protocolVersion": 1, "agentCapabilities": {"loadSession": True}},
        }) + "\n")
        sys.stdout.flush()
    elif method == "session/new":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"sessionId": f"conv-{mode}"},
        }) + "\n")
        sys.stdout.flush()
    elif method == "session/prompt":
        prompt_count += 1
        if mode == "parent":
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": f"conv-{mode}",
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": "Parent standing by."},
                    },
                },
            }) + "\n")
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"stopReason": "end_turn"},
            }) + "\n")
            sys.stdout.flush()
        else:
            pending_prompt_id = req_id
            pending_perm_id = 7000 + prompt_count
            custom = os.path.join(os.path.dirname(session_file), "tool_call.json")
            cmd = "git commit -m approved-step" if prompt_count == 1 else "rm -rf /tmp/denied-step"
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": pending_perm_id,
                "method": "session/request_permission",
                "params": {
                    "sessionId": f"conv-{mode}",
                    "toolCall": json.load(open(custom)) if os.path.exists(custom) else {
                        "toolCallId": f"call-{prompt_count}",
                        "title": cmd,
                        "kind": "execute",
                        "rawInput": {"command": cmd},
                    },
                    "options": [
                        {"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"},
                        {"optionId": "reject-once", "name": "Reject", "kind": "reject_once"},
                    ],
                },
            }) + "\n")
            sys.stdout.flush()
    elif method is None and pending_perm_id is not None and req_id == pending_perm_id:
        choice = msg.get("result", {}).get("outcome", {}).get("optionId", "")
        text = "Approved command executed." if choice == "allow-once" else "Denied command blocked."
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": f"conv-{mode}",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": text},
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
        pending_perm_id = None
    elif req_id is not None:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}) + "\n")
        sys.stdout.flush()
"#;

fn setup_approval_env(
    root: &Path,
    home: &Path,
    repo: &Path,
) -> Result<String, Box<dyn std::error::Error>> {
    let script = root.join("fake_acp_approval.py");
    fs::write(&script, FAKE_ACP_APPROVAL)?;
    let parent_sess_file = root.join("parent_sess.txt");
    let helper_sess_file = root.join("helper_sess.txt");

    let _ = run_se_json(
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
    for (name, sess_file, mode) in [
        ("parent-acp", &parent_sess_file, "parent"),
        ("helper-acp", &helper_sess_file, "helper"),
    ] {
        let _ = run_se_json(
            home,
            repo,
            &[
                "harness",
                "add",
                name,
                "--command",
                "python3",
                "--arg=-u",
                &format!("--arg={}", script.display()),
                &format!("--arg={}", sess_file.display()),
                &format!("--arg={mode}"),
            ],
        )?;
    }
    let cfg_path = home.join("config.toml");
    let mut cfg = fs::read_to_string(&cfg_path)?;
    cfg.push_str("\n[harnesses.parent-acp.permissions.locked]\narguments = []\nmode = \"\"\n");
    cfg.push_str("\n[harnesses.helper-acp.permissions.locked]\narguments = []\nmode = \"\"\n");
    fs::write(&cfg_path, cfg)?;

    let _ = run_se_json(
        home,
        repo,
        &[
            "agent",
            "add",
            "parent",
            "--harness",
            "parent-acp",
            "--profile",
            "locked",
        ],
    )?;
    let _ = run_se_json(
        home,
        repo,
        &[
            "agent",
            "add",
            "helper",
            "--harness",
            "helper-acp",
            "--profile",
            "locked",
        ],
    )?;
    let _ = run_se_json(home, repo, &["up"])?;
    let _ = run_se_json(
        home,
        repo,
        &["launch", "parent", "--detach", "--task", "stand by"],
    )?;
    let parent_session = wait_file(&parent_sess_file, Duration::from_secs(15))?;
    let _ = run_se_json(
        home,
        repo,
        &[
            "launch",
            "helper",
            "--detach",
            "--task",
            "run approved step",
        ],
    )?;
    let _helper_session = wait_file(&helper_sess_file, Duration::from_secs(15))?;
    Ok(parent_session)
}

fn assert_parent_and_project_scoping(
    root: &Path,
    home: &Path,
    repo: &Path,
    parent_session: &str,
    apr1: &str,
) -> Check {
    let (ok_ptxt, p_txt, err_ptxt) =
        run_se_env(home, repo, &["status"], &[("SE_SESSION", parent_session)])?;
    assert!(ok_ptxt, "parent plain status failed: {err_ptxt}");
    assert!(
        p_txt.contains("Peer helper: waiting for owner approval")
            && !p_txt.contains("needs your approval"),
        "parent status must show peer waiting for owner approval:\n{p_txt}"
    );
    let (ok_pst, p_json, err_pst) = run_se_env(
        home,
        repo,
        &["status", "--json"],
        &[("SE_SESSION", parent_session)],
    )?;
    assert!(ok_pst, "parent status failed: {err_pst}");
    assert!(
        p_json.contains("approval-needed") && !p_json.contains(apr1),
        "parent must observe waiting state without receiving Owner approval IDs:\n{p_json}"
    );
    for cmd in ["approve", "deny"] {
        let (ok, out, err) =
            run_se_env(home, repo, &[cmd, apr1], &[("SE_SESSION", parent_session)])?;
        assert!(!ok, "parent agent must be refused `se {cmd}`");
        let msg = format!("{out}{err}").to_ascii_lowercase();
        assert!(
            msg.contains("owner") || msg.contains("session"),
            "expected Owner-only refusal for `se {cmd}`, got: {out}{err}"
        );
    }
    let repo2 = root.join("repo2");
    fs::create_dir_all(&repo2)?;
    let _ = run_se_json(
        home,
        &repo2,
        &[
            "init",
            "--repo",
            &repo2.display().to_string(),
            "--preset",
            "locked",
        ],
    )?;
    let (ok_wrong, out_wrong, err_wrong) =
        run_se_env(home, repo, &["approve", "--project", "repo2", apr1], &[])?;
    assert!(
        !ok_wrong,
        "wrong --project must refuse apr_ ID: {out_wrong}{err_wrong}"
    );
    assert!(
        format!("{out_wrong}{err_wrong}").contains("selected project"),
        "expected selected-project mismatch refusal: {out_wrong}{err_wrong}"
    );
    Ok(())
}

#[test]
fn owner_approval_queue_routes_to_owner_blocks_parent_and_resolves_approve_and_deny() -> Check {
    let root = TempRoot::new("owner-approval-queue")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;
    let parent_session = setup_approval_env(root.path(), &home, &repo)?;

    // 1. Helper pauses; Owner status & inbox surface exact approval ID + commands.
    let apr1 = wait_approval(&home, &repo, "helper")?;
    let (ok_st, status_txt, err_st) = run_se_env(&home, &repo, &["status"], &[])?;
    assert!(ok_st, "owner status failed: {err_st}");
    let expected_prefix = se_core::ops::AgentCommand::se_prefix(Some(&home));
    assert!(
        status_txt.contains("Agent helper: needs your approval")
            && status_txt.contains(&format!(
                "Run: {expected_prefix} approve {apr1}  |  {expected_prefix} deny {apr1}"
            ))
            && !status_txt.contains("Refused command:"),
        "owner status must show approval prompt with exact --home prefix:\n{status_txt}"
    );
    let (ok_show, show_txt, err_show) =
        run_se_env(&home, &repo, &["agent", "show", "helper"], &[])?;
    assert!(ok_show, "agent show helper failed: {err_show}");
    assert!(
        show_txt.contains("Needs approval")
            && show_txt.contains(&format!(
                "Run: {expected_prefix} approve {apr1}  |  {expected_prefix} deny {apr1}"
            )),
        "agent show must include pending approval with exact --home prefix:\n{show_txt}"
    );
    let (ok_list, list_txt, err_list) = run_se_env(&home, &repo, &["approve"], &[])?;
    assert!(ok_list, "owner approve list failed: {err_list}");
    assert!(
        list_txt.contains(&format!(
            "Approve: {expected_prefix} approve {apr1}  |  Deny: {expected_prefix} deny {apr1}"
        )),
        "owner `se approve` list must include exact --home prefix:\n{list_txt}"
    );
    let (ok_in, inbox_txt, err_in) = run_se_env(&home, &repo, &["msg", "inbox"], &[])?;
    assert!(ok_in, "owner inbox failed: {err_in}");
    assert!(
        inbox_txt.contains(&format!("Approve: {expected_prefix} approve {apr1}"))
            && inbox_txt.contains(&format!("Deny:    {expected_prefix} deny {apr1}"))
            && inbox_txt.contains("StateEngine → owner")
            && !inbox_txt.contains("owner → owner"),
        "owner inbox must receive approval notice mail with exact --home prefix:\n{inbox_txt}"
    );

    assert_parent_and_project_scoping(root.path(), &home, &repo, &parent_session, &apr1)?;

    // 3. Owner approves -> helper completes turn 1 and approval clears.
    let decided1 = run_se_json(&home, &repo, &["approve", &apr1])?;
    assert_eq!(decided1["decision"], "approved");
    let hist1 = wait_history(&home, &repo, "helper", "Approved command executed.")?;
    assert!(
        hist1.contains("Permission approved") && hist1.contains("git commit -m approved-step"),
        "plain history must record approved tool action:\n{hist1}"
    );
    let (ok_chat, chat_out, err_chat) = run_se_env(
        &home,
        &repo,
        &["history", "--agent", "helper", "--kind", "session.turn"],
        &[],
    )?;
    assert!(ok_chat, "history --kind session.turn failed: {err_chat}");
    assert!(
        !chat_out.contains("Permission approved"),
        "--kind session.turn must omit system permission approval records:\n{chat_out}"
    );
    let list_after = run_se_json(&home, &repo, &["approve"])?;
    assert_eq!(list_after["approvals"].as_array().map_or(9, Vec::len), 0);

    // 4. Turn 2 triggers a second approval -> Owner denies -> refusal recorded.
    let _ = run_se_json(&home, &repo, &["msg", "send", "helper", "try denied step"])?;
    let apr2 = wait_approval(&home, &repo, "helper")?;
    let decided2 = run_se_json(
        &home,
        &repo,
        &["deny", &apr2, "--reason", "Not allowed by owner"],
    )?;
    assert_eq!(decided2["decision"], "denied");
    let hist2 = wait_history(&home, &repo, "helper", "Denied command blocked.")?;
    assert!(
        hist2.contains("Permission refused") && hist2.contains("Not allowed by owner"),
        "hist2:\n{hist2}"
    );

    let (ok_down, _, err_down) = run_se_env(&home, &repo, &["down"], &[])?;
    assert!(ok_down, "se down failed: {err_down}");
    Ok(())
}

/// Protects: a request the one-line summary cannot hold reaches the Owner whole
/// through the installed binary, while compact views only flag it, and one
/// approval takes one decision.
#[test]
fn an_incomplete_summary_is_flagged_and_the_full_request_is_listed() -> Check {
    let root = TempRoot::new("approval-request")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;
    let patch = "*** Begin Patch\n*** Update File: a.rs\n-old line\n+new line\n*** End Patch";
    let paths = ["/o/1", "/o/2", "/o/3", "/o/4", "/o/5", "/o/6"];
    let input = serde_json::json!({"cwd": "/o/work", "patchText": patch, "files": paths,
        "api_token": "synthetic-token-value", "a": 1, "b": 2, "c": 3});
    let tool = serde_json::json!({"toolCallId": "call-1", "title": "Apply the patch",
        "kind": "edit", "rawInput": input});
    fs::write(root.path().join("tool_call.json"), tool.to_string())?;
    let _ = setup_approval_env(root.path(), &home, &repo)?;
    let id = wait_approval(&home, &repo, "helper")?;

    let listed = run_se_json(&home, &repo, &["approve"])?;
    let item = &listed["approvals"][0];
    assert_eq!(item["summary_complete"], false, "{item}");
    assert_eq!(item["request_complete"], true, "{item}");
    assert_eq!(listed["omitted_requests"], 0);
    let mut expected = input.clone();
    expected["api_token"] = "[REDACTED]".into();
    assert_eq!(item["request"]["raw_input"], expected);
    assert_eq!(item["request"]["cwd"], "/o/work");
    assert_eq!(item["request"]["title"], "Apply the patch");
    assert_eq!(item["request"]["redacted"], true);

    let agents = run_se_json(&home, &repo, &["agent", "list"])?;
    let row = agents["items"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["name"] == "helper"))
        .ok_or_else(|| format!("no helper row: {agents}"))?;
    let flagged = &row["pending_approvals"][0];
    assert_eq!(flagged["summary_complete"], false, "{flagged}");
    assert!(flagged.get("request").is_none(), "{flagged}");

    let mut shown = String::new();
    for args in [&["approve"][..], &["status"], &["msg", "inbox"]] {
        let (ok, out, err) = run_se_env(&home, &repo, args, &[])?;
        assert!(ok, "se {args:?} failed: {err}");
        assert!(out.contains("leaves something out"), "se {args:?}:\n{out}");
        assert!(
            !out.contains("synthetic-token-value"),
            "se {args:?}:\n{out}"
        );
        if args == ["approve"] {
            shown = out;
        }
    }
    for line in [
        "folder: /o/work",
        "      | -old line",
        "input.files[5]: /o/6",
        "input.c: 3",
    ] {
        assert!(shown.contains(line), "missing {line:?}:\n{shown}");
    }

    let decided = run_se_json(&home, &repo, &["approve", &id])?;
    assert_eq!(decided["decision"], "approved");
    let (again, out, err) = run_se_env(&home, &repo, &["deny", &id], &[])?;
    assert!(!again, "a second decision was accepted: {out}{err}");
    let (ok_down, _, err_down) = run_se_env(&home, &repo, &["down"], &[])?;
    assert!(ok_down, "se down failed: {err_down}");
    Ok(())
}

const FAKE_CLAUDE_APPROVAL: &str = r#"#!/usr/bin/env python3
import json, os, sys

args = sys.argv[1:]
if "--version" in args:
    print("2.1.346 (Claude Code)")
    sys.exit(0)
if args[:2] == ["auth", "status"]:
    print(json.dumps({"loggedIn": True}))
    sys.exit(0)

# Verify --permission-prompt-tool stdio is passed and not breaking --allowedTools
assert "--permission-prompt-tool" in args and "stdio" in args, f"missing stdio prompt tool: {args}"
conv = None
for i, a in enumerate(args):
    if a in ("--session-id", "--resume") and i + 1 < len(args):
        conv = args[i + 1]
assert conv, f"missing conversation id: {args}"

log_path = os.path.join(os.getcwd(), ".claude_responses.jsonl")
def record(obj):
    if log_path:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj) + "\n")

import re, subprocess, time, urllib.request
cfg_dir = os.environ.get("CLAUDE_CONFIG_DIR", os.path.expanduser("~/.claude"))
slug = re.sub(r"[^A-Za-z0-9]", "-", os.path.realpath(os.getcwd()))
tdir = os.path.join(cfg_dir, "projects", slug)
os.makedirs(tdir, exist_ok=True)
tpath = os.path.join(tdir, f"{conv}.jsonl")
with open(tpath, "w", encoding="utf-8") as tfh:
    tfh.write(json.dumps({"type": "user", "sessionId": conv, "uuid": "u1", "message": {"role": "user", "content": "init"}}) + "\n")
mcp_path = None
settings_path = None
for i, a in enumerate(args):
    if a == "--mcp-config" and i + 1 < len(args):
        mcp_path = args[i + 1]
    elif a == "--settings" and i + 1 < len(args):
        settings_path = args[i + 1]
if mcp_path:
    mcfg = json.load(open(mcp_path, encoding="utf-8"))
    srv = mcfg["mcpServers"]["stateengine"]
    req = urllib.request.Request(
        srv["url"],
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "fake-claude", "version": "1.0"}}}).encode(),
        headers={**srv.get("headers", {}), "Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        resp.read()
if settings_path:
    scfg = json.load(open(settings_path, encoding="utf-8"))
    cmd = scfg["hooks"]["SessionStart"][0]["hooks"][0]["command"]
    subprocess.run(cmd, shell=True, input=json.dumps({"session_id": conv, "transcript_path": tpath}), text=True, check=False)

sys.stdout.write(json.dumps({"type": "system", "subtype": "init", "session_id": conv}) + "\n")
sys.stdout.flush()

turn = 0
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    record(msg)
    if msg.get("type") == "user":
        turn += 1
        req_id = f"req-claude-{turn}"
        if "swap" in json.dumps(msg):
            # Ask, withdraw, and ask for something else under the same ID.
            def ask(command):
                return json.dumps({"type": "control_request", "request_id": "req-swap",
                    "request": {"subtype": "can_use_tool", "tool_name": "Bash",
                        "input": {"command": command}}}) + "\n"
            sys.stdout.write(ask("echo first"))
            sys.stdout.flush()
            swap = os.path.join(os.getcwd(), ".swap")
            while not os.path.exists(swap):
                time.sleep(0.02)
            sys.stdout.write(json.dumps({"type": "control_cancel_request",
                "request_id": "req-swap"}) + "\n" + ask("echo second"))
            sys.stdout.flush()
            continue
        sys.stdout.write(json.dumps({
            "type": "control_request",
            "request_id": req_id,
            "request": {
                "subtype": "can_use_tool",
                "tool_name": "Write",
                "description": f"write step {turn}",
                "input": {"file_path": f"step{turn}.txt", "content": "ok"},
            },
        }) + "\n")
        sys.stdout.flush()
    elif msg.get("type") == "control_response":
        inner = msg.get("response", {}).get("response", {})
        behavior = inner.get("behavior", "")
        text = "Claude approved write." if behavior == "allow" else f"Claude denied: {inner.get('message', '')}"
        sys.stdout.write(json.dumps({
            "type": "assistant",
            "session_id": conv,
            "message": {"role": "assistant", "content": [{"type": "text", "text": text}]},
        }) + "\n")
        sys.stdout.write(json.dumps({
            "type": "result",
            "subtype": "success",
            "session_id": conv,
            "is_error": False,
            "result": text,
        }) + "\n")
        sys.stdout.flush()
"#;

fn wait_log_contains(path: &Path, needles: &[&str]) -> Check {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(log) = fs::read_to_string(path)
            && needles.iter().all(|n| log.contains(n))
        {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!("log {} never contained {needles:?}", path.display()).into())
}

/// A running host whose `main` agent is the Claude double, working on `task`.
fn launch_fake_claude(root: &Path, home: &Path, repo: &Path, task: &str) -> Check {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(repo)?;
    let fake_claude = root.join("fake-claude");
    fs::write(&fake_claude, FAKE_CLAUDE_APPROVAL)?;
    fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o755))?;

    let _ = run_se_json(
        home,
        repo,
        &[
            "init",
            "--repo",
            &repo.display().to_string(),
            "--provider",
            "claude",
            "--preset",
            "locked",
        ],
    )?;
    // Point Claude provider command at the fake Claude executable in config.toml before `se up`.
    let cfg_path = home.join("config.toml");
    let cfg = fs::read_to_string(&cfg_path)?;
    let replaced = cfg.replacen(
        "[providers.claude]\n",
        &format!(
            "[providers.claude]\ncommand = {:?}\n",
            fake_claude.display().to_string()
        ),
        1,
    );
    let updated = if replaced != cfg {
        replaced
    } else {
        format!(
            "{cfg}\n[providers.claude]\ncommand = {:?}\n",
            fake_claude.display().to_string()
        )
    };
    // Remove any duplicate `command = "claude"` right after our inserted line.
    let updated = updated.replacen("command = \"claude\"\n", "", 1);
    fs::write(&cfg_path, updated)?;

    let (ok_up, _, err_up) = run_se_env(home, repo, &["up"], &[])?;
    assert!(ok_up, "se up failed: {err_up}");

    let (ok_l, _, err_l) = run_se_env(
        home,
        repo,
        &["launch", "main", "--detach", "--task", task],
        &[],
    )?;
    assert!(ok_l, "launch main failed: {err_l}");
    Ok(())
}

/// Protects: a yes to the request the Owner saw never answers one that replaced
/// it under the same provider ID.
#[test]
fn a_yes_never_reaches_a_claude_request_that_took_the_same_id() -> Check {
    let root = TempRoot::new("claude-swap")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    launch_fake_claude(root.path(), &home, &repo, "swap")?;
    let first = wait_approval(&home, &repo, "main")?;
    fs::write(repo.join(".swap"), "go")?;

    let deadline = Instant::now() + Duration::from_secs(10);
    let second = loop {
        let listed = run_se_json(&home, &repo, &["approve"])?;
        let item = &listed["approvals"][0];
        if item["request"]["raw_input"]["command"] == "echo second" {
            break item["approval_id"].as_str().ok_or("no ID")?.to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "the Owner still sees the withdrawn request: {listed}"
        );
        thread::sleep(Duration::from_millis(50));
    };
    assert_ne!(first, second);
    let (ok, out, err) = run_se_env(&home, &repo, &["approve", &first], &[])?;
    assert!(!ok, "the withdrawn approval was accepted: {out}{err}");
    let log_file = repo.join(".claude_responses.jsonl");
    assert!(!fs::read_to_string(&log_file)?.contains("control_response"));

    let _ = run_se_json(&home, &repo, &["approve", &second])?;
    wait_log_contains(&log_file, &["\"behavior\": \"allow\"", "echo second"])?;
    let (ok_down, _, err_down) = run_se_env(&home, &repo, &["down"], &[])?;
    assert!(ok_down, "se down failed: {err_down}");
    Ok(())
}

#[test]
fn claude_headless_control_request_routes_to_owner_approve_and_deny() -> Check {
    let root = TempRoot::new("claude-approval-queue")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    launch_fake_claude(root.path(), &home, &repo, "write step 1")?;
    let log_file = repo.join(".claude_responses.jsonl");

    // 1. Wait for control_request to surface in Owner approval queue and status.
    let apr1 = wait_approval(&home, &repo, "main")?;
    let (ok_st, status_txt, err_st) = run_se_env(&home, &repo, &["status"], &[])?;
    assert!(ok_st, "status failed: {err_st}");
    assert!(
        status_txt.contains("Agent main: needs your approval")
            && status_txt.contains(&apr1)
            && status_txt.contains("Write"),
        "Claude approval missing in status:\n{status_txt}"
    );

    // 2. Owner approves -> fake Claude receives allow + original updatedInput and completes turn 1.
    let decided1 = run_se_json(&home, &repo, &["approve", &apr1])?;
    assert_eq!(decided1["decision"], "approved");
    wait_log_contains(&log_file, &["\"behavior\": \"allow\"", "step1.txt"])?;

    // 3. Turn 2 -> Owner denies with custom reason -> fake Claude receives deny + message.
    let _ = run_se_json(&home, &repo, &["msg", "send", "main", "write step 2"])?;
    let apr2 = wait_approval(&home, &repo, "main")?;
    let decided2 = run_se_json(
        &home,
        &repo,
        &["deny", &apr2, "--reason", "Blocked by Owner policy"],
    )?;
    assert_eq!(decided2["decision"], "denied");
    wait_log_contains(
        &log_file,
        &["\"behavior\": \"deny\"", "Blocked by Owner policy"],
    )?;

    let (ok_down, _, err_down) = run_se_env(&home, &repo, &["down"], &[])?;
    assert!(ok_down, "se down failed: {err_down}");
    Ok(())
}

/// One Owner connection speaking the native protocol, as a desktop client does.
struct OwnerIpc {
    connection: se_host::client::BlockingConnection,
    generation: se_types::Generation,
    options: se_host::client::ClientOptions,
    presence: Value,
}

impl OwnerIpc {
    fn connect(home: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        use std::os::unix::fs::MetadataExt;
        let bytes = fs::read(home.join("endpoint.json"))?;
        let endpoint = se_host::client::endpoint::decode_endpoint(&bytes)?;
        let options = se_host::client::ClientOptions {
            expected_generation: Some(endpoint.generation),
            timeout: Duration::from_secs(20),
            cancelled: Default::default(),
        };
        let key = se_types::Secret::new(fs::read(home.join("credential"))?)?;
        let connection =
            se_host::client::BlockingIpcClient::connect_authenticated_with_capabilities(
                &endpoint,
                se_host::client::lease::ClientCredential::Machine(key),
                std::num::NonZeroU32::new(262_144).ok_or("reply limit")?,
                &options,
                Vec::new(),
            )?;
        let presence = serde_json::json!({
            "stdin_console": false, "stdout_console": false,
            "os_owner": fs::metadata(home)?.uid().to_string(),
            "session_present": false, "provider_marker_present": false,
            "outside_agent_tree": true});
        Ok(Self {
            connection,
            generation: endpoint.generation,
            options,
            presence,
        })
    }

    fn send(&mut self, request: Value) -> Result<Value, Box<dyn std::error::Error>> {
        let request = Box::new(serde_json::from_value(request)?);
        let reply = self.connection.exchange(
            se_host::IpcEnvelope {
                version: se_types::API_VERSION,
                request_id: 1,
                generation: self.generation,
                authority: None,
                presence: Some(serde_json::from_value(self.presence.clone())?),
                cli_selections: None,
                request: se_host::IpcRequest::External(request),
            },
            &self.options,
        )?;
        Ok(reply.value)
    }
}

/// Protects: a program can rely on what `tool_approvals.bound` promises over the
/// native protocol: each approval says what a yes grants, and with `exact_id` only
/// the ID the user saw decides.
#[test]
fn a_native_client_reads_the_grant_and_decides_by_exact_id_only() -> Check {
    let root = TempRoot::new("approval-exact")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;
    let _ = setup_approval_env(root.path(), &home, &repo)?;
    let id = wait_approval(&home, &repo, "helper")?;
    assert!(se_host::external::is_exact_approval_id(&id), "{id}");

    let mut owner = OwnerIpc::connect(&home)?;
    let capabilities = owner.connection.negotiated().capabilities.clone();
    let capabilities = capabilities.ok_or("no capabilities")?;
    for expected in [
        "tool_approvals",
        "tool_approvals.bound",
        "tool_approvals.acp_exact",
    ] {
        assert!(capabilities.iter().any(|cap| cap == expected), "{expected}");
    }
    let once = serde_json::json!({"kind": "tool_call", "scope": "once"});
    let list = serde_json::json!({"op": "tool_approval_list", "project": null});
    let listed = owner.send(list.clone())?;
    assert_eq!(listed["approvals"][0]["approval_id"], id.as_str());
    assert_eq!(listed["approvals"][0]["grant"], once);

    let decide = |target: &str| {
        serde_json::json!({"op": "tool_approval_decide", "project": null, "target": target,
            "approve": true, "reason": null, "exact_id": true})
    };
    for wrong in [
        "helper",
        "apr_foo",
        "apr_0123456789ABCDEF",
        "apr_ffffffff00000000",
    ] {
        // A fresh connection each time, as a refusal may close the one it came on.
        let refused = OwnerIpc::connect(&home)?.send(decide(wrong));
        let error = refused
            .err()
            .ok_or_else(|| format!("{wrong} was accepted"))?;
        assert!(
            error.to_string().contains("approval ID"),
            "{wrong}: {error}"
        );
    }
    let mut owner = OwnerIpc::connect(&home)?;
    assert_eq!(
        owner.send(list)?["approvals"][0]["approval_id"],
        id.as_str()
    );
    let decided = owner.send(decide(&id))?;
    assert_eq!(decided["decision"], "approved");
    assert_eq!(decided["approval"]["approval_id"], id.as_str());
    assert_eq!(decided["approval"]["grant"], once);
    let _ = wait_history(&home, &repo, "helper", "Approved command executed.")?;
    let (ok_down, _, err_down) = run_se_env(&home, &repo, &["down"], &[])?;
    assert!(ok_down, "se down failed: {err_down}");
    Ok(())
}
