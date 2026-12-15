//! End-to-end verification for:
//! - ACP host crash recovery (idle exited, busy exited, and surviving child)
//!   retires cleanly with incomplete capture instead of stranding agents.
//! - `se msg list --box sent` filters to the caller's sent messages on CLI.
#![cfg(target_os = "linux")]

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

fn run_se(
    home: &Path,
    repo: &Path,
    args: &[&str],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let out = Command::new(env!("CARGO_BIN_EXE_se"))
        .current_dir(repo)
        .env_remove("SE_SESSION")
        .env_remove("STATEENGINE_HOME")
        .env("SE_HOME", home)
        .args(args)
        .output()?;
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
        &["config", "user.email", "crash@example.com"],
        &["config", "user.name", "Crash Test"],
    ] {
        assert!(
            Command::new("git")
                .current_dir(repo)
                .args(args)
                .status()?
                .success()
        );
    }
    fs::write(repo.join("README.md"), "crash test\n")?;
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

fn write_fake_acp(path: &Path) -> Check {
    let script = r#"#!/usr/bin/env python3
import json, os, sys, time

mode = sys.argv[1]  # idle | busy | survive
marker = sys.argv[2]

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1, "agentCapabilities": {"loadSession": True}}})
    elif method == "session/new":
        send({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": f"conv-{mode}-{os.getpid()}"}})
    elif method == "session/prompt":
        if mode == "idle":
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": f"conv-{mode}-{os.getpid()}",
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Idle turn done."}},
                },
            })
            send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            with open(marker, "w", encoding="utf-8") as fh:
                fh.write("ready\n")
        else:
            with open(marker, "w", encoding="utf-8") as fh:
                fh.write("busy\n")
    elif req_id is not None:
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})

if mode == "survive":
    time.sleep(60)
"#;
    fs::write(path, script)?;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)?;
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

fn pid_alive(pid: u32) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let state = stat
        .rsplit_once(") ")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap_or("");
    !matches!(state, "Z" | "X" | "x")
}

fn kill_verified_host(home: &Path, pid: u32) -> Check {
    let cmdline = fs::read(format!("/proc/{pid}/cmdline"))?;
    let cmd_text = String::from_utf8_lossy(&cmdline);
    let environ = fs::read(format!("/proc/{pid}/environ"))?;
    let env_text = String::from_utf8_lossy(&environ);
    assert!(
        cmd_text.contains(env!("CARGO_BIN_EXE_se"))
            && cmd_text.contains("--stateengine-private-runtime-bootstrap")
            && env_text.contains(&home.display().to_string()),
        "refusing to kill PID {pid}: cmdline {cmd_text:?} / env does not match home {}",
        home.display()
    );
    assert!(
        Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()?
            .success()
    );
    wait_until(Duration::from_secs(10), "host exit", || {
        (!pid_alive(pid)).then_some(())
    })?;
    Ok(())
}

fn agent_row(status: &Value, name: &str) -> Option<Value> {
    status["agents"]["items"]
        .as_array()?
        .iter()
        .find(|row| row["name"].as_str() == Some(name))
        .cloned()
}

fn register_crash_agents(
    home: &Path,
    repo: &Path,
    fake: &Path,
    markers: &[(&str, &str, &str, &Path)],
) -> Check {
    let _ = run_se_json(
        home,
        repo,
        &[
            "init",
            "--repo",
            repo.to_str().ok_or("utf8")?,
            "--preset",
            "default",
        ],
    )?;
    for &(agent, harness, mode, marker) in markers {
        let _ = run_se_json(
            home,
            repo,
            &[
                "harness",
                "add",
                harness,
                "--command",
                fake.to_str().ok_or("utf8")?,
                "--arg",
                mode,
                "--arg",
                marker.to_str().ok_or("utf8")?,
            ],
        )?;
        let _ = run_se_json(
            home,
            repo,
            &[
                "agent",
                "add",
                agent,
                "--harness",
                harness,
                "--profile",
                "default",
            ],
        )?;
    }
    Ok(())
}

fn assert_post_crash_recovery(
    home: &Path,
    repo: &Path,
    m_idle: &Path,
    m_busy: &Path,
    m_surv: &Path,
) -> Check {
    // Restart the runtime: exited ACP agents must settle cleanly (not stay recovery-pending).
    let _ = run_se_json(home, repo, &["up"])?;
    wait_until(Duration::from_secs(10), "idle-a and busy-a ended", || {
        let st = run_se_json(home, repo, &["status"]).ok()?;
        let idle_row = agent_row(&st, "idle-a")?;
        let busy_row = agent_row(&st, "busy-a")?;
        let both_ended = idle_row["session"]["recorded_state"].as_str() == Some("ended")
            && busy_row["session"]["recorded_state"].as_str() == Some("ended")
            && idle_row["session"]["state"].as_str() != Some("recovery-pending")
            && busy_row["session"]["state"].as_str() != Some("recovery-pending");
        both_ended.then_some(())
    })?;

    // `se stop` on an already-retired crashed ACP agent reports witnessed exit + honest
    // capture-incomplete without telling the user to retry `se stop`.
    let (_ok, stop_out, _err) = run_se(home, repo, &["stop", "idle-a", "--json"])?;
    let stop_json: Value = serde_json::from_str(&stop_out)?;
    assert_eq!(
        stop_json["witness"]["state"].as_str(),
        Some("witnessed"),
        "{stop_json}"
    );
    assert_eq!(
        stop_json["result"].as_str(),
        Some("capture-incomplete"),
        "{stop_json}"
    );
    let reason = stop_json["resume"]["reason"].as_str().unwrap_or("");
    assert!(
        reason.contains("se launch"),
        "expected fresh launch advice in {reason}"
    );
    assert!(
        !reason.contains("retry: se"),
        "must not loop user into retrying stop: {reason}"
    );

    // `--resume` refuses honestly because capture was incomplete.
    let (res_ok, _, _) = run_se(home, repo, &["launch", "idle-a", "--detach", "--resume"])?;
    assert!(
        !res_ok,
        "--resume must refuse after incomplete crash capture"
    );

    // Fresh launches succeed on all three: idle-a, busy-a (--force), and surviving surv-a (--force).
    for (agent, marker, extra) in [
        (
            "idle-a",
            m_idle,
            vec!["launch", "idle-a", "--detach", "--task", "fresh idle"],
        ),
        (
            "busy-a",
            m_busy,
            vec![
                "launch",
                "busy-a",
                "--detach",
                "--force",
                "--task",
                "fresh busy",
            ],
        ),
        (
            "surv-a",
            m_surv,
            vec![
                "launch",
                "surv-a",
                "--detach",
                "--force",
                "--task",
                "fresh surv",
            ],
        ),
    ] {
        let _ = fs::remove_file(marker);
        let _ = run_se_json(home, repo, &extra)?;
        wait_until(Duration::from_secs(10), agent, || {
            marker.exists().then_some(())
        })?;
    }
    let (down_ok, down_out, down_err) = run_se(home, repo, &["down"])?;
    assert!(
        down_ok,
        "se down failed:\nstdout: {down_out}\nstderr: {down_err}"
    );
    Ok(())
}

#[test]
fn runtime_crash_recovers_idle_busy_and_surviving_acp_agents_cleanly() -> Check {
    let root = TempRoot::new("acp-crash")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    init_git_repo(&repo)?;

    let fake = root.path().join("fake_acp.py");
    write_fake_acp(&fake)?;

    let m_idle = root.path().join("idle.marker");
    let m_busy = root.path().join("busy.marker");
    let m_surv = root.path().join("survive.marker");
    register_crash_agents(
        &home,
        &repo,
        &fake,
        &[
            ("idle-a", "acp-idle", "idle", &m_idle),
            ("busy-a", "acp-busy", "busy", &m_busy),
            ("surv-a", "acp-surv", "survive", &m_surv),
        ],
    )?;

    let _ = run_se_json(&home, &repo, &["up"])?;
    let l_idle = run_se_json(
        &home,
        &repo,
        &["launch", "idle-a", "--detach", "--task", "turn 1"],
    )?;
    let l_busy = run_se_json(
        &home,
        &repo,
        &["launch", "busy-a", "--detach", "--task", "hang 1"],
    )?;
    let _l_surv = run_se_json(
        &home,
        &repo,
        &["launch", "surv-a", "--detach", "--task", "survive 1"],
    )?;

    for (label, m) in [("idle", &m_idle), ("busy", &m_busy), ("survive", &m_surv)] {
        wait_until(Duration::from_secs(10), label, || m.exists().then_some(()))?;
    }
    wait_until(Duration::from_secs(10), "idle captured", || {
        let h = run_se_json(&home, &repo, &["history", "--agent", "idle-a"]).ok()?;
        h.to_string().contains("Idle turn done.").then_some(())
    })?;

    let before = run_se_json(&home, &repo, &["status"])?;
    let host_pid = before["runtime"]["process"]["pid"]
        .as_u64()
        .ok_or("host pid")? as u32;
    let idle_pid = l_idle["process"]["pid"].as_u64().ok_or("idle pid")? as u32;
    let busy_pid = l_busy["process"]["pid"].as_u64().ok_or("busy pid")? as u32;

    kill_verified_host(&home, host_pid)?;
    wait_until(Duration::from_secs(10), "idle/busy child exit", || {
        (!pid_alive(idle_pid) && !pid_alive(busy_pid)).then_some(())
    })?;

    assert_post_crash_recovery(&home, &repo, &m_idle, &m_busy, &m_surv)
}

fn seed_sent_mail(home: &Path, repo: &Path) -> Check {
    let repo_str = repo.to_str().ok_or("utf8")?;
    for args in [
        &["init", "--repo", repo_str, "--preset", "default"][..],
        &[
            "agent",
            "add",
            "coder",
            "--provider",
            "claude",
            "--external",
        ],
        &["agent", "add", "reviewer", "--provider", "claude"],
        &["msg", "send", "coder", "owner-to-coder-body", "--no-wake"],
        &[
            "msg",
            "send",
            "reviewer",
            "owner-to-reviewer-body",
            "--no-wake",
        ],
        &[
            "--as",
            "coder",
            "msg",
            "send",
            "owner",
            "coder-to-owner-body",
            "--no-wake",
        ],
    ] {
        let _ = run_se_json(home, repo, args)?;
    }
    Ok(())
}

#[test]
fn cli_msg_list_box_sent_filters_to_caller_sent_mail() -> Check {
    let root = TempRoot::new("msg-sent")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    init_git_repo(&repo)?;
    seed_sent_mail(&home, &repo)?;

    let sent = run_se_json(&home, &repo, &["msg", "list", "--box", "sent"])?;
    assert_eq!(sent["view"]["box"].as_str(), Some("sent"), "{sent}");
    assert_eq!(sent["items"].as_array().map(Vec::len), Some(2), "{sent}");
    let text = sent["items"].to_string();
    assert!(text.contains("owner-to-coder-body") && text.contains("owner-to-reviewer-body"));
    assert!(!text.contains("coder-to-owner-body"));

    let to_coder = run_se_json(
        &home,
        &repo,
        &["msg", "list", "--box", "sent", "--to", "coder"],
    )?;
    assert_eq!(to_coder["items"].as_array().map(Vec::len), Some(1));
    assert!(
        to_coder["items"][0]
            .to_string()
            .contains("owner-to-coder-body")
    );

    let (bad_ok, _, _) = run_se(
        &home,
        &repo,
        &["msg", "list", "--box", "sent", "--from", "coder"],
    )?;
    assert!(!bad_ok, "expected --box sent --from coder to refuse");

    let agent_sent = run_se_json(
        &home,
        &repo,
        &["--as", "coder", "msg", "list", "--box", "sent"],
    )?;
    assert_eq!(
        agent_sent["view"]["box"].as_str(),
        Some("sent"),
        "{agent_sent}"
    );
    assert_eq!(agent_sent["items"].as_array().map(Vec::len), Some(1));
    assert!(
        agent_sent["items"][0]
            .to_string()
            .contains("coder-to-owner-body")
    );

    let all_unread = run_se_json(&home, &repo, &["msg", "list"])?;
    assert_eq!(
        all_unread["view"]["box"].as_str(),
        Some("any"),
        "{all_unread}"
    );
    assert_eq!(all_unread["items"].as_array().map(Vec::len), Some(3));

    let _ = run_se(&home, &repo, &["down"])?;
    Ok(())
}
