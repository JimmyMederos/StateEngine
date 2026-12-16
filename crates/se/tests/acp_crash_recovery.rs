//! End-to-end verification for:
//! - ACP host crash recovery (idle exited, busy exited, and surviving children)
//!   retires cleanly with incomplete capture instead of stranding agents.
//! - `se msg list --box sent` filters to the caller's sent messages on CLI.

#[cfg(unix)]
#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[cfg(unix)]
#[path = "../../test-support/host_guard.rs"]
mod host_guard;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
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

#[cfg(unix)]
fn arm_host_guard(home: &Path, repo: &Path) -> Result<host_guard::HostGuard, std::io::Error> {
    let mut down = isolated_se_cmd(home, repo);
    down.arg("down");
    host_guard::HostGuard::arm(down, home, false)
}

#[cfg(not(unix))]
struct DownOnDrop {
    home: PathBuf,
    repo: PathBuf,
}
#[cfg(not(unix))]
impl Drop for DownOnDrop {
    fn drop(&mut self) {
        let _ = isolated_se_cmd(&self.home, &self.repo).arg("down").output();
    }
}
#[cfg(not(unix))]
fn arm_host_guard(home: &Path, repo: &Path) -> Result<DownOnDrop, std::io::Error> {
    Ok(DownOnDrop {
        home: home.to_path_buf(),
        repo: repo.to_path_buf(),
    })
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

fn seed_sent_mail(home: &Path, repo: &Path) -> Check {
    let repo_str = repo.to_str().ok_or("utf8")?;
    let long_body = format!("owner-long-prefix-{}", "x".repeat(260));
    for args in [
        vec!["init", "--repo", repo_str, "--preset", "default"],
        vec![
            "agent",
            "add",
            "coder",
            "--provider",
            "claude",
            "--external",
        ],
        vec![
            "agent",
            "add",
            "reviewer",
            "--provider",
            "claude",
            "--external",
        ],
        vec!["msg", "send", "coder", &long_body, "--no-wake"],
        vec![
            "msg",
            "send",
            "reviewer",
            "owner-to-reviewer-body",
            "--no-wake",
        ],
        vec![
            "--as",
            "coder",
            "msg",
            "send",
            "owner",
            "coder-to-owner-body",
            "--no-wake",
        ],
        vec![
            "--as",
            "coder",
            "msg",
            "send",
            "reviewer",
            "coder-to-reviewer-body",
            "--no-wake",
        ],
    ] {
        let _ = run_se_json(home, repo, &args)?;
    }
    Ok(())
}

#[test]
fn cli_msg_list_box_sent_filters_to_caller_sent_mail() -> Check {
    let root = TempRoot::new("msg-sent")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    init_git_repo(&repo)?;
    let _guard = arm_host_guard(&home, &repo)?;
    seed_sent_mail(&home, &repo)?;

    // Owner `--box sent` lists only owner's 2 sent messages and clips long body with `--box sent` hint.
    let sent = run_se_json(
        &home,
        &repo,
        &["msg", "list", "--box", "sent", "--preview-chars", "40"],
    )?;
    assert_eq!(sent["view"]["box"].as_str(), Some("sent"), "{sent}");
    assert_eq!(
        sent["unread_total"].as_u64(),
        Some(1),
        "owner unread inbox count must stay 1: {sent}"
    );
    assert_eq!(sent["items"].as_array().map(Vec::len), Some(2), "{sent}");
    let text = sent["items"].to_string();
    assert!(text.contains("owner-long-prefix-") && text.contains("owner-to-reviewer-body"));
    assert!(!text.contains("coder-to-owner-body") && !text.contains("coder-to-reviewer-body"));
    let argv: Vec<&str> = sent["items"][0]["body"]["argv"]
        .as_array()
        .ok_or("clipped body argv")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        argv.windows(2).any(|w| w == ["--box", "sent"]),
        "missing --box sent in {argv:?}"
    );
    assert!(
        !argv.contains(&"--from"),
        "unexpected --from in sent full_command: {argv:?}"
    );

    // `--box sent --to coder` narrows to owner -> coder only; `--box sent --from owner` keeps unread_total = 1.
    let to_coder = run_se_json(
        &home,
        &repo,
        &["msg", "list", "--box", "sent", "--to", "coder"],
    )?;
    assert_eq!(to_coder["items"].as_array().map(Vec::len), Some(1));
    assert!(
        to_coder["items"][0]
            .to_string()
            .contains("owner-long-prefix-")
    );
    let self_from = run_se_json(
        &home,
        &repo,
        &["msg", "list", "--box", "sent", "--from", "owner"],
    )?;
    assert_eq!(self_from["unread_total"].as_u64(), Some(1), "{self_from}");

    // Conflicting `--box sent --from coder` refuses with clear owner wording.
    let (bad_ok, bad_out, bad_err) = run_se(
        &home,
        &repo,
        &["msg", "list", "--box", "sent", "--from", "coder"],
    )?;
    assert!(!bad_ok, "expected --box sent --from coder to refuse");
    let combined = format!("{bad_out}\n{bad_err}");
    assert!(
        combined.contains("your own sent mail only"),
        "expected clear owner refusal wording, got:\n{combined}"
    );

    assert_agent_sent_and_bare_list(&home, &repo)
}

fn assert_agent_sent_and_bare_list(home: &Path, repo: &Path) -> Check {
    let agent_sent = run_se_json(
        home,
        repo,
        &["--as", "coder", "msg", "list", "--box", "sent"],
    )?;
    assert_eq!(
        agent_sent["view"]["box"].as_str(),
        Some("sent"),
        "{agent_sent}"
    );
    assert_eq!(
        agent_sent["items"].as_array().map(Vec::len),
        Some(2),
        "{agent_sent}"
    );
    let (agent_to_ok, _, _) = run_se(
        home,
        repo,
        &[
            "--as", "coder", "msg", "list", "--box", "sent", "--to", "reviewer",
        ],
    )?;
    assert!(!agent_to_ok, "expected --as with --to to be refused");
    let (agent_bad, ab_out, ab_err) = run_se(
        home,
        repo,
        &[
            "--as", "coder", "msg", "list", "--box", "sent", "--from", "owner", "--json",
        ],
    )?;
    assert!(
        !agent_bad,
        "expected agent --box sent --from owner to refuse"
    );
    assert!(
        format!("{ab_out}\n{ab_err}").contains("message-scope-denied"),
        "expected message-scope-denied for agent --box sent --from owner, got: {ab_out} / {ab_err}"
    );

    let all_unread = run_se_json(home, repo, &["msg", "list"])?;
    assert_eq!(
        all_unread["view"]["box"].as_str(),
        Some("any"),
        "{all_unread}"
    );
    assert_eq!(all_unread["items"].as_array().map(Vec::len), Some(4));
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux_crash {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        thread,
        time::{Duration, Instant},
    };

    fn write_fake_acp(path: &Path) -> Check {
        let script = r#"#!/usr/bin/env python3
import json, os, sys, time

mode = sys.argv[1]  # idle | busy | survive | no-load
marker = sys.argv[2]
hist_path = marker + ".history.json"
diverge_flag = marker + ".diverge"
session_id = f"conv-{mode}-{os.getpid()}"
loaded = False

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def load_turns():
    if not os.path.exists(hist_path):
        return []
    with open(hist_path, "r", encoding="utf-8") as fh:
        return json.load(fh)

def save_turns(turns):
    with open(hist_path, "w", encoding="utf-8") as fh:
        json.dump(turns, fh)

def prompt_text(params):
    parts = []
    for item in params.get("prompt", []):
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(item.get("text", ""))
    return "".join(parts)

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        load_cap = mode != "no-load"
        send({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1, "agentCapabilities": {"loadSession": load_cap}}})
    elif method == "session/new":
        session_id = f"conv-{mode}-{os.getpid()}"
        loaded = False
        save_turns([])
        send({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": session_id}})
    elif method == "session/load":
        session_id = msg.get("params", {}).get("sessionId", session_id)
        loaded = True
        turns = load_turns()
        if os.path.exists(diverge_flag):
            turns = turns + [["user", "uncaptured prompt"], ["assistant", "uncaptured reply"]]
        for role, text in turns:
            kind = "user_message_chunk" if role == "user" else "agent_message_chunk"
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": session_id,
                    "update": {"sessionUpdate": kind, "content": {"type": "text", "text": text}},
                },
            })
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
    elif method == "session/prompt":
        if mode in ("idle", "no-load"):
            user_text = prompt_text(msg.get("params", {}))
            reply = "Resumed turn done." if loaded else "Idle turn done."
            turns = load_turns()
            turns.append(["user", user_text])
            turns.append(["assistant", reply])
            save_turns(turns)
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": session_id,
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply}},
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
        let expected_env = format!("HOME={}-user", home.display());
        let has_exact_home = environ
            .split(|&b| b == 0)
            .any(|entry| entry == expected_env.as_bytes());
        assert!(
            cmd_text.contains(env!("CARGO_BIN_EXE_se"))
                && cmd_text.contains("--stateengine-private-runtime-bootstrap")
                && has_exact_home,
            "refusing to kill PID {pid}: cmdline {cmd_text:?} / environ missing exact {expected_env}"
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

    fn assert_exited_agents_recovered(home: &Path, repo: &Path) -> Check {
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
        let hist = run_se_json(home, repo, &["history", "--agent", "idle-a"])?;
        assert!(
            hist.to_string().contains("Idle turn done."),
            "saved idle turn vanished from history after crash recovery: {hist}"
        );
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
            reason.contains("--resume") && reason.contains("se launch"),
            "settled idle crash should advise --resume and fresh launch in {reason}"
        );
        assert!(
            !reason.contains("retry: se"),
            "must not loop user into retrying stop: {reason}"
        );
        let (_ok, busy_stop_out, _err) = run_se(home, repo, &["stop", "busy-a", "--json"])?;
        let busy_stop: Value = serde_json::from_str(&busy_stop_out)?;
        let busy_reason = busy_stop["resume"]["reason"].as_str().unwrap_or("");
        assert!(
            busy_reason.contains("se launch") && !busy_reason.contains("--resume"),
            "unsettled busy crash must not advise --resume: {busy_reason}"
        );

        let (_plain_ok, plain_stop, _plain_err) = run_se(home, repo, &["stop", "idle-a"])?;
        assert!(
            plain_stop.contains("Stopped; saved conversation capture is incomplete.")
                && plain_stop.contains("All checked processes have exited")
                && !plain_stop.contains("possible remaining processes"),
            "human stop on exited capture-incomplete ACP agent should reassure processes exited:\n{plain_stop}"
        );

        let st = run_se_json(home, repo, &["status"])?;
        let idle_row = agent_row(&st, "idle-a").ok_or("missing idle-a row")?;
        assert_eq!(
            idle_row["resume"]["ready"].as_bool(),
            Some(true),
            "idle ACP agent with committed turns should be resumable after crash: {idle_row}"
        );
        let busy_row = agent_row(&st, "busy-a").ok_or("missing busy-a row")?;
        assert_eq!(
            busy_row["resume"]["ready"].as_bool(),
            Some(false),
            "busy ACP agent with zero committed turns must not report resume.ready: {busy_row}"
        );

        let (res_ok, res_out, res_err) =
            run_se(home, repo, &["launch", "busy-a", "--detach", "--resume"])?;
        assert!(
            !res_ok,
            "--resume must refuse when zero completed turns were captured before crash"
        );
        let res_text = format!("{res_out}\n{res_err}");
        assert!(
            res_text.contains("incomplete") && res_text.contains("capture"),
            "expected incomplete-capture refusal on busy-a --resume, got:\n{res_text}"
        );
        Ok(())
    }

    fn assert_surviving_and_fresh_launches(
        home: &Path,
        repo: &Path,
        surv_force_pid: u32,
        surv_stop_pid: u32,
        markers: &[(&str, &Path, &[&str])],
    ) -> Check {
        let st = run_se_json(home, repo, &["status"])?;
        for name in ["surv-force", "surv-stop"] {
            let row = agent_row(&st, name).ok_or("missing surviving row")?;
            assert_ne!(
                row["session"]["recorded_state"].as_str(),
                Some("ended"),
                "surviving child {name} must not falsely appear ended before stop: {row}"
            );
        }
        // A surviving agent must still refuse a launch without `--force`.
        let (no_force_ok, no_force_out, no_force_err) =
            run_se(home, repo, &["launch", "surv-force", "--detach"])?;
        assert!(
            !no_force_ok,
            "surviving agent must refuse launch without --force:\n{no_force_out}\n{no_force_err}"
        );
        let no_force_text = format!("{no_force_out}\n{no_force_err}");
        assert!(
            no_force_text.contains("--force"),
            "surviving agent refusal should guide toward --force:\n{no_force_text}"
        );

        // `se stop` stops and retires a surviving ACP child cleanly.
        let (_ok, stop_surv_out, _) = run_se(home, repo, &["stop", "surv-stop", "--json"])?;
        let stop_surv: Value = serde_json::from_str(&stop_surv_out)?;
        assert_eq!(
            stop_surv["witness"]["state"].as_str(),
            Some("witnessed"),
            "{stop_surv}"
        );
        wait_until(Duration::from_secs(10), "surv-stop pid exit", || {
            (!pid_alive(surv_stop_pid)).then_some(())
        })?;

        for &(agent, marker, args) in markers {
            let _ = fs::remove_file(marker);
            let _ = run_se_json(home, repo, args)?;
            wait_until(Duration::from_secs(10), agent, || {
                marker.exists().then_some(())
            })?;
        }
        wait_until(Duration::from_secs(10), "surv-force pid exit", || {
            (!pid_alive(surv_force_pid)).then_some(())
        })?;

        let (down_ok, down_out, down_err) = run_se(home, repo, &["down"])?;
        assert!(
            down_ok,
            "se down failed:\nstdout: {down_out}\nstderr: {down_err}"
        );
        Ok(())
    }

    fn launch_all_and_crash_host(
        home: &Path,
        repo: &Path,
        markers: [&Path; 4],
    ) -> Result<(u32, u32), Box<dyn std::error::Error>> {
        let _ = run_se_json(home, repo, &["up"])?;
        let pid_of = |agent: &str, task: &str| -> Result<u32, Box<dyn std::error::Error>> {
            let out = run_se_json(home, repo, &["launch", agent, "--detach", "--task", task])?;
            Ok(out["process"]["pid"].as_u64().ok_or("agent pid")? as u32)
        };
        let idle_pid = pid_of("idle-a", "t1")?;
        let busy_pid = pid_of("busy-a", "t2")?;
        let sf_pid = pid_of("surv-force", "t3")?;
        let ss_pid = pid_of("surv-stop", "t4")?;
        for (idx, m) in markers.iter().enumerate() {
            wait_until(Duration::from_secs(10), &format!("marker {idx}"), || {
                m.exists().then_some(())
            })?;
        }
        wait_until(Duration::from_secs(10), "idle captured", || {
            let h = run_se_json(home, repo, &["history", "--agent", "idle-a"]).ok()?;
            h.to_string().contains("Idle turn done.").then_some(())
        })?;
        let before = run_se_json(home, repo, &["status"])?;
        let host_pid = before["runtime"]["process"]["pid"]
            .as_u64()
            .ok_or("host pid")? as u32;
        kill_verified_host(home, host_pid)?;
        wait_until(Duration::from_secs(10), "idle/busy exit", || {
            (!pid_alive(idle_pid) && !pid_alive(busy_pid)).then_some(())
        })?;
        Ok((sf_pid, ss_pid))
    }

    #[test]
    fn runtime_crash_recovers_idle_busy_and_surviving_acp_agents_cleanly() -> Check {
        let root = TempRoot::new("acp-crash")?;
        let home = root.path().join("home");
        let repo = root.path().join("repo");
        init_git_repo(&repo)?;
        let _guard = arm_host_guard(&home, &repo)?;

        let fake = root.path().join("fake_acp.py");
        write_fake_acp(&fake)?;

        let (m_idle, m_busy, m_sf, m_ss) = (
            root.path().join("idle.marker"),
            root.path().join("busy.marker"),
            root.path().join("surv-force.marker"),
            root.path().join("surv-stop.marker"),
        );
        register_crash_agents(
            &home,
            &repo,
            &fake,
            &[
                ("idle-a", "acp-idle", "idle", &m_idle),
                ("busy-a", "acp-busy", "busy", &m_busy),
                ("surv-force", "acp-sf", "survive", &m_sf),
                ("surv-stop", "acp-ss", "survive", &m_ss),
            ],
        )?;

        let (sf_pid, ss_pid) =
            launch_all_and_crash_host(&home, &repo, [&m_idle, &m_busy, &m_sf, &m_ss])?;

        let _ = run_se_json(&home, &repo, &["up"])?;
        assert_exited_agents_recovered(&home, &repo)?;
        assert_surviving_and_fresh_launches(
            &home,
            &repo,
            sf_pid,
            ss_pid,
            &[
                (
                    "idle-a",
                    &m_idle,
                    &[
                        "launch",
                        "idle-a",
                        "--detach",
                        "--resume",
                        "--task",
                        "resumed after crash",
                    ],
                ),
                (
                    "busy-a",
                    &m_busy,
                    &["launch", "busy-a", "--detach", "--task", "fresh busy"],
                ),
                (
                    "surv-force",
                    &m_sf,
                    &[
                        "launch",
                        "surv-force",
                        "--detach",
                        "--force",
                        "--task",
                        "fresh sf",
                    ],
                ),
                (
                    "surv-stop",
                    &m_ss,
                    &["launch", "surv-stop", "--detach", "--task", "fresh ss"],
                ),
            ],
        )
    }

    fn assert_worktree_and_subdir_launch_disclosure(
        home: &Path,
        repo: &Path,
        root: &Path,
    ) -> Check {
        let wt_dir = root.join("linked-wt");
        let status = Command::new("git")
            .args([
                "-C",
                &repo.display().to_string(),
                "worktree",
                "add",
                "-b",
                "wt-branch",
                &wt_dir.display().to_string(),
            ])
            .status()?;
        assert!(status.success(), "git worktree add failed");

        let (stop1_ok, stop1_out, stop1_err) = run_se(home, repo, &["stop", "idle-a"])?;
        assert!(
            stop1_ok || stop1_out.contains("All checked processes have exited"),
            "stop before worktree launch failed:\n{stop1_out}\n{stop1_err}"
        );
        let (ok_wt, wt_out, wt_err) = run_se(
            home,
            &wt_dir,
            &["launch", "idle-a", "--detach", "--task", "from wt"],
        )?;
        assert!(ok_wt, "launch from linked worktree failed: {wt_err}");
        let repo_canon = fs::canonicalize(repo)?.display().to_string();
        assert!(
            wt_out.contains("Workspace:")
                && wt_out.contains(&repo_canon)
                && wt_out.contains("Note: launched in registered project root")
                && wt_out.contains("init"),
            "launch from linked worktree must disclose registered root and init hint:\n{wt_out}"
        );

        let sub = repo.join("nested");
        fs::create_dir_all(&sub)?;
        let (stop2_ok, stop2_out, stop2_err) = run_se(home, repo, &["stop", "idle-a"])?;
        assert!(
            stop2_ok || stop2_out.contains("All checked processes have exited"),
            "stop before subdir launch failed:\n{stop2_out}\n{stop2_err}"
        );
        let (ok_sub, sub_out, sub_err) = run_se(
            home,
            &sub,
            &["launch", "idle-a", "--detach", "--task", "from sub"],
        )?;
        assert!(ok_sub, "launch from repo subdir failed: {sub_err}");
        assert!(
            sub_out.contains("Workspace:")
                && !sub_out.contains("Note: launched in registered project root"),
            "launch from subdir inside repo must not print mismatch note:\n{sub_out}"
        );
        Ok(())
    }

    #[test]
    fn immediate_post_crash_launch_settles_without_force_and_worktree_discloses_root() -> Check {
        let root = TempRoot::new("immediate-crash-launch")?;
        let home = root.path().join("home");
        let repo = root.path().join("repo");
        init_git_repo(&repo)?;
        let _guard = arm_host_guard(&home, &repo)?;

        let fake = root.path().join("fake_acp.py");
        write_fake_acp(&fake)?;
        let marker = root.path().join("idle.marker");
        register_crash_agents(
            &home,
            &repo,
            &fake,
            &[("idle-a", "acp-idle", "idle", &marker)],
        )?;

        let launched = run_se_json(
            &home,
            &repo,
            &["launch", "idle-a", "--detach", "--task", "t1"],
        )?;
        assert!(
            launched["workspace"].as_str().is_some(),
            "launch JSON should expose workspace root: {launched}"
        );
        let idle_pid = launched["process"]["pid"].as_u64().ok_or("agent pid")? as u32;
        wait_until(Duration::from_secs(10), "marker", || {
            marker.exists().then_some(())
        })?;
        let before = run_se_json(&home, &repo, &["status"])?;
        let host_pid = before["runtime"]["process"]["pid"]
            .as_u64()
            .ok_or("host pid")? as u32;
        kill_verified_host(&home, host_pid)?;
        wait_until(Duration::from_secs(10), "idle exit", || {
            (!pid_alive(idle_pid)).then_some(())
        })?;
        let _ = fs::remove_file(&marker);

        // Immediately launch without `se up`, without polling `status`, and without `--force`.
        let (ok, out, err) = run_se(
            &home,
            &repo,
            &["launch", "idle-a", "--detach", "--task", "immediate"],
        )?;
        assert!(
            ok,
            "immediate post-crash launch must settle exited lifecycle without requiring --force:\nstdout: {out}\nstderr: {err}"
        );
        assert!(out.contains("Workspace:"), "missing Workspace line:\n{out}");
        wait_until(Duration::from_secs(10), "relaunch marker", || {
            marker.exists().then_some(())
        })?;

        assert_worktree_and_subdir_launch_disclosure(&home, &repo, root.path())?;
        let (down_ok, down_out, down_err) = run_se(&home, &repo, &["down"])?;
        assert!(down_ok, "se down failed:\n{down_out}\n{down_err}");
        Ok(())
    }

    fn assert_post_crash_acp_resume_outcomes(home: &Path, repo: &Path, orig_conv: &str) -> Check {
        // 1. Matching replay resumes immediately after crash and preserves conversation_id.
        let resumed = run_se_json(
            home,
            repo,
            &[
                "launch", "res-ok", "--detach", "--resume", "--task", "after",
            ],
        )?;
        assert_eq!(resumed["resumed"].as_bool(), Some(true), "{resumed}");
        assert_eq!(
            resumed["conversation_id"].as_str(),
            Some(orig_conv),
            "resumed ACP session must keep its original conversation_id: {resumed}"
        );
        wait_until(Duration::from_secs(10), "resumed history", || {
            let h = run_se_json(home, repo, &["history", "--agent", "res-ok"]).ok()?;
            h.to_string().contains("Resumed turn done.").then_some(())
        })?;

        // 2. Divergent replay fails closed without offering new input.
        let (div_ok, div_out, div_err) =
            run_se(home, repo, &["launch", "res-div", "--detach", "--resume"])?;
        assert!(
            !div_ok,
            "divergent ACP replay must fail closed:\n{div_out}\n{div_err}"
        );
        let div_text = format!("{div_out}\n{div_err}");
        assert!(
            div_text.contains("differs from committed text"),
            "expected replay mismatch refusal, got:\n{div_text}"
        );

        // 3. Harness without loadSession refuses cleanly.
        let (nl_ok, nl_out, nl_err) = run_se(
            home,
            repo,
            &["launch", "res-noload", "--detach", "--resume"],
        )?;
        assert!(
            !nl_ok,
            "loadSession=false must refuse --resume:\n{nl_out}\n{nl_err}"
        );
        let nl_text = format!("{nl_out}\n{nl_err}");
        assert!(
            nl_text.contains("loadSession"),
            "expected loadSession refusal, got:\n{nl_text}"
        );
        Ok(())
    }

    #[test]
    fn post_crash_acp_resume_verifies_replay_and_refuses_divergence_or_missing_load_session()
    -> Check {
        let root = TempRoot::new("acp-crash-resume")?;
        let home = root.path().join("home");
        let repo = root.path().join("repo");
        init_git_repo(&repo)?;
        let _guard = arm_host_guard(&home, &repo)?;

        let fake = root.path().join("fake_acp.py");
        write_fake_acp(&fake)?;
        let m_ok = root.path().join("ok.marker");
        let m_div = root.path().join("div.marker");
        let m_noload = root.path().join("noload.marker");
        register_crash_agents(
            &home,
            &repo,
            &fake,
            &[
                ("res-ok", "acp-ok", "idle", &m_ok),
                ("res-div", "acp-div", "idle", &m_div),
                ("res-noload", "acp-noload", "no-load", &m_noload),
            ],
        )?;

        let l_ok = run_se_json(
            &home,
            &repo,
            &["launch", "res-ok", "--detach", "--task", "t1"],
        )?;
        let orig_conv = l_ok["conversation_id"]
            .as_str()
            .ok_or("orig conv")?
            .to_owned();
        let pid_ok = l_ok["process"]["pid"].as_u64().ok_or("pid ok")? as u32;
        let l_div = run_se_json(
            &home,
            &repo,
            &["launch", "res-div", "--detach", "--task", "t2"],
        )?;
        let pid_div = l_div["process"]["pid"].as_u64().ok_or("pid div")? as u32;
        let l_nl = run_se_json(
            &home,
            &repo,
            &["launch", "res-noload", "--detach", "--task", "t3"],
        )?;
        let pid_nl = l_nl["process"]["pid"].as_u64().ok_or("pid nl")? as u32;

        for (name, m) in [
            ("res-ok", &m_ok),
            ("res-div", &m_div),
            ("res-noload", &m_noload),
        ] {
            wait_until(Duration::from_secs(10), name, || m.exists().then_some(()))?;
            wait_until(Duration::from_secs(10), &format!("{name} history"), || {
                let h = run_se_json(&home, &repo, &["history", "--agent", name]).ok()?;
                h.to_string().contains("Idle turn done.").then_some(())
            })?;
        }

        let before = run_se_json(&home, &repo, &["status"])?;
        let host_pid = before["runtime"]["process"]["pid"]
            .as_u64()
            .ok_or("host pid")? as u32;
        kill_verified_host(&home, host_pid)?;
        wait_until(Duration::from_secs(10), "acp children exit", || {
            (!pid_alive(pid_ok) && !pid_alive(pid_div) && !pid_alive(pid_nl)).then_some(())
        })?;
        let _ = fs::remove_file(&m_ok);
        fs::write(format!("{}.diverge", m_div.display()), "1\n")?;

        assert_post_crash_acp_resume_outcomes(&home, &repo, &orig_conv)?;
        let (down_ok, down_out, down_err) = run_se(&home, &repo, &["down"])?;
        assert!(down_ok, "se down failed:\n{down_out}\n{down_err}");
        Ok(())
    }
}
