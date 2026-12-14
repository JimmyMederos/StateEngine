//! End-to-end Journey 5 verification for the Owner approval queue:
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
            cmd = "git commit -m approved-step" if prompt_count == 1 else "rm -rf /tmp/denied-step"
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": pending_perm_id,
                "method": "session/request_permission",
                "params": {
                    "sessionId": f"conv-{mode}",
                    "toolCall": {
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

#[test]
fn journey5_stricter_approval_reaches_owner_blocks_parent_and_resolves_approve_and_deny() -> Check {
    let root = TempRoot::new("journey5-approval")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;
    let parent_session = setup_approval_env(root.path(), &home, &repo)?;

    // 1. Helper pauses; Owner status & inbox surface exact approval ID + commands.
    let apr1 = wait_approval(&home, &repo, "helper")?;
    let (ok_st, status_txt, err_st) = run_se_env(&home, &repo, &["status"], &[])?;
    assert!(ok_st, "owner status failed: {err_st}");
    assert!(
        status_txt.contains("Agent helper: needs your approval")
            && status_txt.contains(&apr1)
            && status_txt.contains(&format!("se approve {apr1}"))
            && status_txt.contains(&format!("se deny {apr1}"))
            && !status_txt.contains("Refused command:"),
        "owner status must show approval prompt without premature Refused prefix:\n{status_txt}"
    );
    let (ok_show, show_txt, err_show) =
        run_se_env(&home, &repo, &["agent", "show", "helper"], &[])?;
    assert!(ok_show, "agent show helper failed: {err_show}");
    assert!(
        show_txt.contains(&apr1) && show_txt.contains("Needs approval"),
        "agent show must include pending approval:\n{show_txt}"
    );
    let (ok_in, inbox_txt, err_in) = run_se_env(&home, &repo, &["msg", "inbox"], &[])?;
    assert!(ok_in, "owner inbox failed: {err_in}");
    assert!(
        inbox_txt.contains(&apr1)
            && inbox_txt.contains("se approve")
            && inbox_txt.contains("se deny"),
        "owner inbox must receive approval notice mail:\n{inbox_txt}"
    );

    // 2. Parent agent sees waiting state (both JSON and plain peer text), but cannot approve or deny.
    let (ok_ptxt, p_txt, err_ptxt) = run_se_env(
        &home,
        &repo,
        &["status"],
        &[("SE_SESSION", &parent_session)],
    )?;
    assert!(ok_ptxt, "parent plain status failed: {err_ptxt}");
    assert!(
        p_txt.contains("Peer helper: waiting for owner approval")
            && !p_txt.contains("needs your approval"),
        "parent status must show peer waiting for owner approval:\n{p_txt}"
    );
    let (ok_pst, p_json, err_pst) = run_se_env(
        &home,
        &repo,
        &["status", "--json"],
        &[("SE_SESSION", &parent_session)],
    )?;
    assert!(ok_pst, "parent status failed: {err_pst}");
    assert!(
        p_json.contains("approval-needed") || p_json.contains(&apr1),
        "parent must observe helper waiting state:\n{p_json}"
    );
    let (ok_pa, _, _) = run_se_env(
        &home,
        &repo,
        &["approve", &apr1],
        &[("SE_SESSION", &parent_session)],
    )?;
    assert!(!ok_pa, "parent agent must be refused `se approve`");
    let (ok_pd, _, _) = run_se_env(
        &home,
        &repo,
        &["deny", &apr1],
        &[("SE_SESSION", &parent_session)],
    )?;
    assert!(!ok_pd, "parent agent must be refused `se deny`");

    // 3. Owner approves -> helper completes turn 1 and approval clears.
    let decided1 = run_se_json(&home, &repo, &["approve", &apr1])?;
    assert_eq!(decided1["decision"], "approved");
    let _ = wait_history(&home, &repo, "helper", "Approved command executed.")?;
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
