//! Real host/store/capture end-to-end verification for ACP session durability:
//! 1. Mail prompt receiving 429 -> input & error captured, mail flight reconciles,
//!    and subsequent mail is delivered on the same live session.
//! 2. Partial streamed reply before 529 -> user input + partial reply saved in
//!    history, and the next prompt succeeds on the same session.
//! 3. Background `tool_call` opened while idle or during an errored prompt whose
//!    late `tool_call_update completed` arrives during the next prompt -> succeeds
//!    without fatal error and without fabricating `cancelled`.
//! 4. 1 MiB autonomous message with JSON-expanding newlines/quotes -> captured
//!    cleanly through `Binding::items` / host capture, reassembles to the exact
//!    1 MiB payload, and `se stop` settles.
//! 5. Resume (`session/load` replay) after trailing autonomous text -> succeeds
//!    both when the agent replays the autonomous text and when it omits it,
//!    while forged trailing assistant text is still refused.
//! 6. Resume after a 429 prompt error followed by a successful prompt (with or
//!    without divergent echo) -> succeeds when the provider rolls back the
//!    errored prompt, and refuses when the provider drops the subsequent turn.
//! 7. A new launch quotes the earlier conversation -> no saved record keeps the
//!    quote, not even of an interrupted prompt, and the launch still resumes.
#![cfg(target_os = "linux")]

#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[path = "../../test-support/host_guard.rs"]
mod host_guard;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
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
            "se-acp-dur-{tag}-{}-{}",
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

fn isolated_se_cmd(home: &Path, repo: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.current_dir(repo);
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
    ] {
        cmd.env_remove(key);
    }
    cmd.env("SE_HOME", home);
    provider_home::for_state(&mut cmd, home);
    cmd
}

fn arm_host_guard(home: &Path, repo: &Path) -> Result<host_guard::HostGuard, std::io::Error> {
    let mut down = isolated_se_cmd(home, repo);
    down.arg("down");
    host_guard::HostGuard::arm(down, home, false)
}

fn run_se(
    home: &Path,
    repo: &Path,
    args: &[&str],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let out = isolated_se_cmd(home, repo).args(args).output()?;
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
    let (ok, out, err) = run_se(home, repo, &full)?;
    if !ok {
        return Err(format!("se {args:?} failed:\nstdout: {out}\nstderr: {err}").into());
    }
    Ok(serde_json::from_str(&out)?)
}

fn init_git_repo(repo: &Path) -> Check {
    fs::create_dir_all(repo)?;
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "durability@example.com"],
        &["config", "user.name", "Durability Test"],
    ] {
        assert!(
            Command::new("git")
                .current_dir(repo)
                .args(args)
                .status()?
                .success()
        );
    }
    fs::write(repo.join("README.md"), "durability test\n")?;
    assert!(
        Command::new("git")
            .current_dir(repo)
            .args(["add", "README.md"])
            .status()?
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(repo)
            .args(["commit", "-q", "-m", "init"])
            .status()?
            .success()
    );
    Ok(())
}

fn wait_until<T>(
    timeout: Duration,
    label: &str,
    mut f: impl FnMut() -> Option<T>,
) -> Result<T, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(val) = f() {
            return Ok(val);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(format!("timed out waiting for {label}").into())
}

const FAKE_ACP_SCRIPT: &str = r#"#!/usr/bin/env python3
import json, os, sys

scenario = sys.argv[1]
state_file = sys.argv[2]
session_id = f"conv-{scenario}-{os.getpid()}"
loaded = False
prompt_num = 0

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def load_hist():
    if not os.path.exists(state_file):
        return []
    with open(state_file, "r", encoding="utf-8") as fh:
        return json.load(fh)

def save_hist(items):
    with open(state_file, "w", encoding="utf-8") as fh:
        json.dump(items, fh)

def prompt_text(params):
    return "".join(
        item.get("text", "")
        for item in params.get("prompt", [])
        if isinstance(item, dict) and item.get("type") == "text"
    )

def emit_text(text):
    send({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": session_id,
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}},
        },
    })

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "agentCapabilities": {"loadSession": True}}})
    elif method == "session/new":
        session_id = f"conv-{scenario}-{os.getpid()}"
        loaded = False
        save_hist([])
        send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": session_id}})
    elif method == "session/load":
        session_id = msg.get("params", {}).get("sessionId", session_id)
        loaded = True
        for role, text in load_hist():
            kind = "user_message_chunk" if role == "user" else "agent_message_chunk"
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": session_id,
                    "update": {"sessionUpdate": kind, "content": {"type": "text", "text": text}},
                },
            })
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif method == "session/prompt":
        prompt_num += 1
        text = prompt_text(msg.get("params", {}))
        if scenario == "mail-429":
            if prompt_num == 2:
                send({
                    "jsonrpc": "2.0",
                    "id": mid,
                    "error": {
                        "code": 429,
                        "message": "Rate limit exceeded",
                        "data": {"retry_after": 30, "reset_at": "2026-06-01T00:00:00Z"},
                    },
                })
            elif prompt_num == 3:
                emit_text(f"second-mail-ok-pid={os.getpid()}")
                send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
            else:
                emit_text(f"init-ok-pid={os.getpid()}")
                send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif scenario == "partial-529":
            if prompt_num == 2:
                emit_text("Partial analysis before overload")
                send({
                    "jsonrpc": "2.0",
                    "id": mid,
                    "error": {
                        "code": 529,
                        "message": "API overloaded, retry after 10 seconds",
                    },
                })
            elif prompt_num == 3:
                emit_text("Recovered cleanly after 529")
                send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
            else:
                emit_text("ready")
                send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif scenario == "bg-tools":
            if prompt_num == 2:
                send({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": session_id,
                        "update": {"sessionUpdate": "tool_call", "toolCallId": "bg-err-2", "title": "Errored bg", "status": "in_progress"},
                    },
                })
                send({"jsonrpc": "2.0", "id": mid, "error": {"code": 429, "message": "Rate limit"}})
            elif prompt_num == 3:
                send({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": session_id,
                        "update": {"sessionUpdate": "tool_call_update", "toolCallId": "bg-idle-1", "status": "completed"},
                    },
                })
                send({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": session_id,
                        "update": {"sessionUpdate": "tool_call_update", "toolCallId": "bg-err-2", "status": "completed"},
                    },
                })
                emit_text("Both background tools completed cleanly")
                send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
            else:
                emit_text("Initial bg reply")
                send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
                send({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": session_id,
                        "update": {"sessionUpdate": "tool_call", "toolCallId": "bg-idle-1", "title": "Idle watch", "kind": "edit", "status": "in_progress"},
                    },
                })
                emit_text("Started idle watch")
        elif scenario == "auto-1mib":
            emit_text("Ready for 1 MiB autonomous")
            send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
            # 1 MiB of newlines + quotes -> ~2 MiB once JSON-escaped inside Record::body
            emit_text("\n\"" * 524288)
        elif scenario in ("resume-auto-replayed", "resume-auto-omitted", "resume-auto-forged"):
            if loaded:
                emit_text("Resumed after autonomous ok")
                send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
            else:
                reply = "Initial resume answer"
                auto = "Trailing autonomous note"
                hist = [["user", text], ["assistant", reply]]
                if scenario == "resume-auto-replayed":
                    hist.append(["assistant", auto])
                elif scenario == "resume-auto-forged":
                    hist.append(["assistant", "Forged text never emitted"])
                save_hist(hist)
                emit_text(reply)
                send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
                emit_text(auto)
        elif scenario == "quoted":
            task = text.rsplit("\n", 1)[-1]
            if task == "cut":
                send({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": session_id,
                        "update": {"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": text}},
                    },
                })
                emit_text("partial " + task)
                with open(state_file + ".cut", "w", encoding="utf-8") as fh:
                    fh.write(text)
                sys.exit(1)
            save_hist(load_hist() + [["user", text], ["assistant", "reply to " + task]])
            emit_text("reply to " + task)
            send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif scenario in ("resume-err-rollback", "resume-err-dropped", "resume-err-echo"):
            if loaded:
                emit_text("Resumed after error ok")
                send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
            elif prompt_num == 1:
                save_hist([["user", text], ["assistant", "reply-1"]])
                emit_text("reply-1")
                send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
            elif prompt_num == 2:
                send({"jsonrpc": "2.0", "id": mid, "error": {"code": 429, "message": "Rate limit exceeded"}})
            else:
                hist = load_hist()
                if scenario == "resume-err-rollback":
                    hist.extend([["user", text], ["assistant", "reply-3"]])
                    save_hist(hist)
                elif scenario == "resume-err-echo":
                    echoed = "u3-rephrased [expanded]"
                    send({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": session_id,
                            "update": {"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": echoed}},
                        },
                    })
                    hist.extend([["user", echoed], ["assistant", "reply-3"]])
                    save_hist(hist)
                emit_text("reply-3")
                send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
    elif mid is not None:
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
"#;

fn write_fake_acp(path: &Path) -> Check {
    fs::write(path, FAKE_ACP_SCRIPT)?;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)?;
    Ok(())
}

fn setup_agent(
    home: &Path,
    repo: &Path,
    fake: &Path,
    agent: &str,
    scenario: &str,
    state_file: &Path,
) -> Check {
    let _ = run_se_json(
        home,
        repo,
        &[
            "harness",
            "add",
            scenario,
            "--command",
            fake.to_str().ok_or("utf8")?,
            "--arg",
            scenario,
            "--arg",
            state_file.to_str().ok_or("utf8")?,
        ],
    )?;
    let _ = run_se_json(
        home,
        repo,
        &[
            "agent",
            "add",
            agent,
            "--provider",
            "acp",
            "--harness",
            scenario,
        ],
    )?;
    Ok(())
}

fn history_json(home: &Path, repo: &Path, agent: &str) -> Option<Value> {
    run_se_json(
        home,
        repo,
        &["history", "--agent", agent, "--all", "--limit", "50"],
    )
    .ok()
}

fn history_contains(home: &Path, repo: &Path, agent: &str, needle: &str) -> bool {
    history_json(home, repo, agent).is_some_and(|val| val.to_string().contains(needle))
}

#[test]
fn mail_prompt_429_reconciles_flight_captures_error_and_delivers_next_mail() -> Check {
    let root = TempRoot::new("mail-429")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let fake = root.path().join("fake-acp.py");
    init_git_repo(&repo)?;
    write_fake_acp(&fake)?;
    let _guard = arm_host_guard(&home, &repo)?;
    let _ = run_se_json(
        &home,
        &repo,
        &[
            "init",
            "--repo",
            repo.to_str().ok_or("utf8")?,
            "--preset",
            "default",
        ],
    )?;
    setup_agent(
        &home,
        &repo,
        &fake,
        "worker",
        "mail-429",
        &root.path().join("s.json"),
    )?;

    let _ = run_se_json(
        &home,
        &repo,
        &["launch", "worker", "--detach", "--task", "boot"],
    )?;
    wait_until(Duration::from_secs(15), "init captured", || {
        history_contains(&home, &repo, "worker", "init-ok-pid=").then_some(())
    })?;

    // Send mail #1 that receives a 429 RPC error.
    let _ = run_se_json(&home, &repo, &["msg", "send", "worker", "trigger-429-mail"])?;
    wait_until(Duration::from_secs(15), "429 prompt error captured", || {
        let text = history_json(&home, &repo, "worker")?.to_string();
        (text.contains("message_id") && text.contains("acp-prompt-error")).then_some(())
    })?;

    // Status surfaces usage-limit while keeping the live session running.
    let status = run_se_json(&home, &repo, &["status"])?;
    let row = status["agents"]["items"]
        .as_array()
        .and_then(|a| a.iter().find(|r| r["name"] == "worker"))
        .ok_or("worker row missing")?;
    assert_eq!(row["session"]["state"], "running", "row={row}");
    assert_eq!(
        row["acp_runtime"]["value"]["activity"], "usage-limit",
        "row={row}"
    );

    // Send mail #2 on the SAME live session -> must deliver and complete cleanly!
    let _ = run_se_json(
        &home,
        &repo,
        &["msg", "send", "worker", "followup-after-429"],
    )?;
    wait_until(
        Duration::from_secs(15),
        "second mail delivered on same session",
        || history_contains(&home, &repo, "worker", "second-mail-ok-pid=").then_some(()),
    )?;

    let joined = history_json(&home, &repo, "worker")
        .ok_or("missing history")?
        .to_string();
    let init_pid = joined
        .split("init-ok-pid=")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
        .ok_or("missing init pid")?;
    assert!(
        joined.contains(&format!("second-mail-ok-pid={init_pid}")),
        "second mail must run on the exact same live ACP process (pid {init_pid}): {joined}"
    );

    let _ = run_se_json(&home, &repo, &["stop", "worker"])?;
    Ok(())
}

#[test]
fn partial_streamed_reply_before_529_is_saved_and_next_prompt_succeeds() -> Check {
    let root = TempRoot::new("partial-529")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let fake = root.path().join("fake-acp.py");
    init_git_repo(&repo)?;
    write_fake_acp(&fake)?;
    let _guard = arm_host_guard(&home, &repo)?;
    let _ = run_se_json(
        &home,
        &repo,
        &[
            "init",
            "--repo",
            repo.to_str().ok_or("utf8")?,
            "--preset",
            "default",
        ],
    )?;
    setup_agent(
        &home,
        &repo,
        &fake,
        "worker",
        "partial-529",
        &root.path().join("s.json"),
    )?;

    let _ = run_se_json(
        &home,
        &repo,
        &["launch", "worker", "--detach", "--task", "boot"],
    )?;
    wait_until(Duration::from_secs(15), "ready captured", || {
        history_contains(&home, &repo, "worker", "ready").then_some(())
    })?;

    let _ = run_se_json(
        &home,
        &repo,
        &["msg", "send", "worker", "trigger-partial-529"],
    )?;
    wait_until(
        Duration::from_secs(15),
        "partial reply + 529 captured",
        || {
            let text = history_json(&home, &repo, "worker")?.to_string();
            (text.contains("trigger-partial-529")
                && text.contains("Partial analysis before overload")
                && text.contains("acp-prompt-error"))
            .then_some(())
        },
    )?;

    let _ = run_se_json(
        &home,
        &repo,
        &["msg", "send", "worker", "recover-after-529"],
    )?;
    wait_until(Duration::from_secs(15), "recovery prompt succeeded", || {
        history_contains(&home, &repo, "worker", "Recovered cleanly after 529").then_some(())
    })?;

    let _ = run_se_json(&home, &repo, &["stop", "worker"])?;
    Ok(())
}

#[test]
fn background_tool_opened_idle_or_errored_completes_during_next_prompt() -> Check {
    let root = TempRoot::new("bg-tools")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let fake = root.path().join("fake-acp.py");
    init_git_repo(&repo)?;
    write_fake_acp(&fake)?;
    let _guard = arm_host_guard(&home, &repo)?;
    let _ = run_se_json(
        &home,
        &repo,
        &[
            "init",
            "--repo",
            repo.to_str().ok_or("utf8")?,
            "--preset",
            "default",
        ],
    )?;
    setup_agent(
        &home,
        &repo,
        &fake,
        "worker",
        "bg-tools",
        &root.path().join("s.json"),
    )?;

    let _ = run_se_json(
        &home,
        &repo,
        &["launch", "worker", "--detach", "--task", "boot"],
    )?;
    // Autonomous output + idle tool_call must be captured while idle (without another prompt).
    wait_until(Duration::from_secs(15), "idle autonomous captured", || {
        history_contains(
            &home,
            &repo,
            "worker",
            "Agent went on by itself: Started idle watch",
        )
        .then_some(())
    })?;
    let idle_hist = history_json(&home, &repo, "worker")
        .ok_or("missing")?
        .to_string();
    assert!(
        !idle_hist.contains("autonomous_flush") && !idle_hist.contains("\"cancelled\""),
        "idle flush must not fabricate cancelled status: {idle_hist}"
    );

    // Mail #1 opens bg-err-2 and errors with 429.
    let _ = run_se_json(&home, &repo, &["msg", "send", "worker", "trigger-err-tool"])?;
    wait_until(
        Duration::from_secs(15),
        "errored tool turn captured",
        || history_contains(&home, &repo, "worker", "acp-prompt-error").then_some(()),
    )?;

    // Mail #2 receives late tool_call_update completed for BOTH bg-idle-1 and bg-err-2.
    let _ = run_se_json(
        &home,
        &repo,
        &["msg", "send", "worker", "complete-bg-tools"],
    )?;
    wait_until(Duration::from_secs(15), "both bg tools completed", || {
        history_contains(
            &home,
            &repo,
            "worker",
            "Both background tools completed cleanly",
        )
        .then_some(())
    })?;

    let final_hist = history_json(&home, &repo, "worker")
        .ok_or("missing")?
        .to_string();
    assert!(
        !final_hist.contains("\"cancelled\""),
        "no fabricated cancelled status should appear: {final_hist}"
    );
    let _ = run_se_json(&home, &repo, &["stop", "worker"])?;
    Ok(())
}

#[test]
fn one_mib_autonomous_message_with_newlines_captures_and_stop_settles() -> Check {
    let root = TempRoot::new("auto-1mib")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let fake = root.path().join("fake-acp.py");
    init_git_repo(&repo)?;
    write_fake_acp(&fake)?;
    let _guard = arm_host_guard(&home, &repo)?;
    let _ = run_se_json(
        &home,
        &repo,
        &[
            "init",
            "--repo",
            repo.to_str().ok_or("utf8")?,
            "--preset",
            "default",
        ],
    )?;
    setup_agent(
        &home,
        &repo,
        &fake,
        "worker",
        "auto-1mib",
        &root.path().join("s.json"),
    )?;

    let _ = run_se_json(
        &home,
        &repo,
        &["launch", "worker", "--detach", "--task", "boot"],
    )?;
    let expected_payload = "\n\"".repeat(524_288);
    let (chunk_count, reassembled) = wait_until(
        Duration::from_secs(20),
        "full 1 MiB autonomous payload captured while idle",
        || {
            let mut cursor: Option<String> = None;
            let mut parts: Vec<(u64, String)> = Vec::new();
            for _ in 0..64 {
                let mut args = vec!["history", "--agent", "worker", "--all", "--limit", "50"];
                if let Some(c) = cursor.as_deref() {
                    args.push("--cursor");
                    args.push(c);
                }
                let page = run_se_json(&home, &repo, &args).ok()?;
                for item in page["items"].as_array()? {
                    let meta = &item["payload"]["metadata"];
                    if meta["kind"].as_str() == Some("acp-autonomous-update")
                        && let Some(msg) = meta["message"].as_str()
                    {
                        let seq = meta["position"]["offset"].as_u64().unwrap_or(0);
                        parts.push((seq, msg.to_owned()));
                    }
                }
                cursor = page["next"].as_str().map(str::to_owned);
                if cursor.is_none() {
                    break;
                }
            }
            parts.sort_by_key(|(seq, _)| *seq);
            let mut joined = String::with_capacity(expected_payload.len());
            for (idx, (_, msg)) in parts.iter().enumerate() {
                let stripped = if idx == 0 {
                    msg.strip_prefix("Agent went on by itself: ")?
                } else {
                    msg.strip_prefix("Agent went on by itself (continued): ")?
                };
                joined.push_str(stripped);
            }
            (joined.len() >= expected_payload.len()).then_some((parts.len(), joined))
        },
    )?;
    assert!(
        chunk_count >= 2,
        "1 MiB payload must split into multiple bounded chunks, got {chunk_count}"
    );
    assert_eq!(
        reassembled.len(),
        expected_payload.len(),
        "reassembled autonomous payload byte length mismatch"
    );
    assert_eq!(
        reassembled, expected_payload,
        "reassembled autonomous chunks must reproduce the exact 1 MiB payload"
    );

    // `se stop` must settle cleanly with zero Body::MAX_BYTES capture overflow.
    let _ = run_se_json(&home, &repo, &["stop", "worker"])?;
    Ok(())
}

#[test]
fn resume_after_trailing_autonomous_text_accepts_replayed_or_omitted_and_refuses_forged() -> Check {
    let root = TempRoot::new("resume-auto")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let fake = root.path().join("fake-acp.py");
    init_git_repo(&repo)?;
    write_fake_acp(&fake)?;
    let _guard = arm_host_guard(&home, &repo)?;
    let _ = run_se_json(
        &home,
        &repo,
        &[
            "init",
            "--repo",
            repo.to_str().ok_or("utf8")?,
            "--preset",
            "default",
        ],
    )?;

    for (agent, scenario) in [
        ("replayed", "resume-auto-replayed"),
        ("omitted", "resume-auto-omitted"),
        ("forged", "resume-auto-forged"),
    ] {
        setup_agent(
            &home,
            &repo,
            &fake,
            agent,
            scenario,
            &root.path().join(format!("{agent}.json")),
        )?;
        let _ = run_se_json(
            &home,
            &repo,
            &["launch", agent, "--detach", "--task", "boot"],
        )?;
        wait_until(
            Duration::from_secs(15),
            "trailing autonomous captured",
            || {
                history_contains(
                    &home,
                    &repo,
                    agent,
                    "Agent went on by itself: Trailing autonomous note",
                )
                .then_some(())
            },
        )?;
        let _ = run_se_json(&home, &repo, &["stop", agent])?;
    }

    // Both replayed and omitted trailing autonomous text resume cleanly.
    for agent in ["replayed", "omitted"] {
        let _ = run_se_json(
            &home,
            &repo,
            &[
                "launch",
                agent,
                "--resume",
                "--detach",
                "--task",
                "after-resume",
            ],
        )?;
        wait_until(Duration::from_secs(15), "resumed reply captured", || {
            history_contains(&home, &repo, agent, "Resumed after autonomous ok").then_some(())
        })?;
        let _ = run_se_json(&home, &repo, &["stop", agent])?;
    }

    // Forged trailing assistant text is still refused on resume.
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &[
            "launch",
            "forged",
            "--resume",
            "--detach",
            "--task",
            "after-resume",
        ],
    )?;
    assert!(
        !ok,
        "forged replay must be refused:\nstdout={out}\nstderr={err}"
    );
    let combined = format!("{out}\n{err}");
    assert!(
        combined.contains("Loaded history differs from committed text"),
        "expected replay mismatch refusal, got:\n{combined}"
    );
    Ok(())
}

#[test]
fn resume_after_prompt_error_accepts_rollback_and_echo_and_refuses_dropped_turn() -> Check {
    let root = TempRoot::new("resume-err")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let fake = root.path().join("fake-acp.py");
    init_git_repo(&repo)?;
    write_fake_acp(&fake)?;
    let _guard = arm_host_guard(&home, &repo)?;
    let _ = run_se_json(
        &home,
        &repo,
        &[
            "init",
            "--repo",
            repo.to_str().ok_or("utf8")?,
            "--preset",
            "default",
        ],
    )?;

    for (agent, scenario) in [
        ("rollback", "resume-err-rollback"),
        ("dropped", "resume-err-dropped"),
        ("echoed", "resume-err-echo"),
    ] {
        setup_agent(
            &home,
            &repo,
            &fake,
            agent,
            scenario,
            &root.path().join(format!("{agent}.json")),
        )?;
        let _ = run_se_json(&home, &repo, &["launch", agent, "--detach", "--task", "u1"])?;
        wait_until(Duration::from_secs(15), "prompt 1 reply captured", || {
            history_contains(&home, &repo, agent, "reply-1").then_some(())
        })?;
        let _ = run_se_json(&home, &repo, &["msg", "send", agent, "u2-gets-429"])?;
        wait_until(Duration::from_secs(15), "prompt 2 429 captured", || {
            history_contains(&home, &repo, agent, "acp-prompt-error").then_some(())
        })?;
        let _ = run_se_json(&home, &repo, &["msg", "send", agent, "u3-succeeds"])?;
        wait_until(Duration::from_secs(15), "prompt 3 reply captured", || {
            let text = history_json(&home, &repo, agent)?.to_string();
            let echo_ok = agent != "echoed" || text.contains("acp-echo-divergence");
            (text.contains("reply-3") && echo_ok).then_some(())
        })?;
        let _ = run_se_json(&home, &repo, &["stop", agent])?;
    }

    // Rolled-back failed u2 (plain and divergent echo on u3) both resume cleanly.
    for agent in ["rollback", "echoed"] {
        let _ = run_se_json(
            &home,
            &repo,
            &["launch", agent, "--resume", "--detach", "--task", "post"],
        )?;
        wait_until(Duration::from_secs(15), "resumed reply captured", || {
            history_contains(&home, &repo, agent, "Resumed after error ok").then_some(())
        })?;
        let _ = run_se_json(&home, &repo, &["stop", agent])?;
    }

    // Provider dropping successful u3/a3 and replaying only u1/a1 must be refused.
    let (ok, out, err) = run_se(
        &home,
        &repo,
        &[
            "launch", "dropped", "--resume", "--detach", "--task", "post",
        ],
    )?;
    assert!(
        !ok,
        "dropped successful turn after error must be refused:\nstdout={out}\nstderr={err}"
    );
    let combined = format!("{out}\n{err}");
    assert!(
        combined.contains("Loaded history differs from committed text"),
        "expected replay mismatch refusal, got:\n{combined}"
    );
    Ok(())
}

/// Bug: a launch's first message was saved without the earlier conversation it
/// quotes, but an interrupted prompt kept the quote, and resume compared the
/// agent's whole message with the saved one and refused it.
#[test]
fn a_quoted_earlier_conversation_is_not_saved_and_does_not_block_resume() -> Check {
    const QUOTE: &str = "Your earlier conversation stopped at ";
    let root = TempRoot::new("quoted")?;
    let (home, repo) = (root.path().join("home"), root.path().join("repo"));
    let (fake, state) = (root.path().join("fake-acp.py"), root.path().join("w.json"));
    init_git_repo(&repo)?;
    write_fake_acp(&fake)?;
    let _guard = arm_host_guard(&home, &repo)?;
    let path = repo.to_str().ok_or("utf8")?;
    let _ = run_se_json(
        &home,
        &repo,
        &["init", "--repo", path, "--preset", "default"],
    )?;
    setup_agent(&home, &repo, &fake, "worker", "quoted", &state)?;
    let wait = |needle: &str| {
        wait_until(Duration::from_secs(15), needle, || {
            history_contains(&home, &repo, "worker", needle).then_some(())
        })
    };
    let launch = ["launch", "worker", "--detach", "--task"];
    for (task, resume) in [("first", false), ("second", false), ("third", true)] {
        let mut args = launch.to_vec();
        args.push(task);
        args.extend(resume.then_some("--resume"));
        let _ = run_se_json(&home, &repo, &args)?;
        wait(&format!("reply to {task}"))?;
        // The agent was told, and holds the whole message.
        assert_eq!(fs::read_to_string(&state)?.contains(QUOTE), task != "first");
        let _ = run_se_json(&home, &repo, &["stop", "worker"])?;
    }
    // This agent dies in its first prompt, which the launch may report.
    let _ = run_se(
        &home,
        &repo,
        &["launch", "worker", "--detach", "--task", "cut"],
    )?;
    wait("acp-interrupted-prefix")?;
    assert!(fs::read_to_string(root.path().join("w.json.cut"))?.contains(QUOTE));
    let saved = history_json(&home, &repo, "worker").ok_or("no history")?;
    let saved = saved.to_string();
    assert!(saved.contains("offered_input") && saved.contains("input_echo"));
    assert!(!saved.contains(QUOTE), "{saved}");
    Ok(())
}
