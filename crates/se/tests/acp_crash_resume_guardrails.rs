//! Regression guardrails for post-crash ACP resume boundaries:
//! - Mid-tool-call crashes (0 completed turns or after a prior completed turn)
//!   must fail closed even though active tool updates already flushed messages.
//! - A live `se stop` that interrupted an active prompt must stay non-resumable
//!   across host restart and a subsequent cold `se stop`.
//! - Resuming into Session 2 and crashing before any Session 2 turn completes
//!   must make `se status` and `se launch --resume` agree on refusal.
//! - `se stop` advises `--resume` only when the crashed session settled on a
//!   completed turn, never for an unsettled busy crash.

#[cfg(target_os = "linux")]
#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[cfg(target_os = "linux")]
#[path = "../../test-support/host_guard.rs"]
mod host_guard;
#[cfg(target_os = "linux")]
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

#[cfg(target_os = "linux")]
mod linux_guardrails {
    use super::{host_guard, provider_home};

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
            &["init"][..],
            &["config", "user.email", "test@example.com"],
            &["config", "user.name", "Test User"],
        ] {
            let status = Command::new("git").current_dir(repo).args(args).status()?;
            assert!(status.success(), "git {args:?} failed");
        }
        fs::write(repo.join("README.md"), "# test\n")?;
        for args in [&["add", "README.md"][..], &["commit", "-m", "init"]] {
            let status = Command::new("git").current_dir(repo).args(args).status()?;
            assert!(status.success(), "git {args:?} failed");
        }
        Ok(())
    }

    fn wait_until<T>(
        timeout: Duration,
        label: &str,
        mut check: impl FnMut() -> Option<T>,
    ) -> Result<T, Box<dyn std::error::Error>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(value) = check() {
                return Ok(value);
            }
            if Instant::now() >= deadline {
                return Err(format!("timed out waiting for {label}").into());
            }
            thread::sleep(Duration::from_millis(80));
        }
    }

    fn pid_alive(pid: u32) -> bool {
        let stat = PathBuf::from(format!("/proc/{pid}/stat"));
        let Ok(text) = fs::read_to_string(stat) else {
            return false;
        };
        let state = text
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next());
        !matches!(state, Some("Z" | "X" | "x"))
    }

    fn kill_verified_host(home: &Path, pid: u32) -> Check {
        let cmdline = fs::read(format!("/proc/{pid}/cmdline"))?;
        let text = String::from_utf8_lossy(&cmdline);
        assert!(
            text.contains("se") && text.contains("--stateengine-private-runtime-bootstrap"),
            "refusing to kill unexpected pid {pid}: {text:?}"
        );
        let environ = fs::read(format!("/proc/{pid}/environ"))?;
        let env_text = String::from_utf8_lossy(&environ);
        assert!(
            env_text.contains(&home.display().to_string()),
            "refusing to kill host outside throwaway home {home:?}"
        );
        let status = Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status()?;
        assert!(status.success(), "kill -KILL {pid} failed");
        wait_until(Duration::from_secs(5), "host exit", || {
            (!pid_alive(pid)).then_some(())
        })?;
        Ok(())
    }

    fn agent_row<'a>(status: &'a Value, name: &str) -> Option<&'a Value> {
        status["agents"]["items"]
            .as_array()?
            .iter()
            .find(|row| row["name"].as_str() == Some(name))
    }

    const FAKE_ACP_SCRIPT: &str = r#"#!/usr/bin/env python3
import json, os, sys, time

mode = sys.argv[1]  # tool-hang | idle-then-tool-hang | idle-then-busy | idle-then-hang-on-load | idle-then-survive
marker = sys.argv[2]
hist_path = marker + ".history.json"
session_id = f"conv-{mode}-{os.getpid()}"
loaded = False
prompt_count = 0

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

def emit_msg(text):
    send({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": session_id,
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}},
        },
    })

def emit_tool(tool_id, title):
    send({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": session_id,
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": tool_id,
                "status": "in_progress",
                "title": title,
            },
        },
    })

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
        session_id = f"conv-{mode}-{os.getpid()}"
        loaded = False
        save_turns([])
        send({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": session_id}})
    elif method == "session/load":
        session_id = msg.get("params", {}).get("sessionId", session_id)
        loaded = True
        for role, text in load_turns():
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
        prompt_count += 1
        user_text = prompt_text(msg.get("params", {}))
        if mode == "tool-hang":
            emit_msg("Tool turn in progress.")
            emit_tool("t1", "run command")
            with open(marker, "w", encoding="utf-8") as fh:
                fh.write("tool-hang\n")
        elif mode == "idle-then-tool-hang":
            if prompt_count == 1:
                turns = load_turns()
                turns.extend([["user", user_text], ["assistant", "First turn done."]])
                save_turns(turns)
                emit_msg("First turn done.")
                send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
                with open(marker, "w", encoding="utf-8") as fh:
                    fh.write("turn1\n")
            else:
                emit_msg("Second turn tool in progress.")
                emit_tool("t2", "edit file")
                with open(marker + ".turn2", "w", encoding="utf-8") as fh:
                    fh.write("turn2-tool\n")
        elif mode == "idle-then-busy":
            if prompt_count == 1:
                turns = load_turns()
                turns.extend([["user", user_text], ["assistant", "First turn done."]])
                save_turns(turns)
                emit_msg("First turn done.")
                send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
                with open(marker, "w", encoding="utf-8") as fh:
                    fh.write("turn1\n")
            else:
                emit_msg("Interrupted second turn.")
                emit_tool("t2", "long task")
                with open(marker + ".turn2", "w", encoding="utf-8") as fh:
                    fh.write("turn2-busy\n")
        elif mode == "idle-then-hang-on-load":
            if not loaded:
                turns = load_turns()
                turns.extend([["user", user_text], ["assistant", "Session one done."]])
                save_turns(turns)
                emit_msg("Session one done.")
                send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
                with open(marker, "w", encoding="utf-8") as fh:
                    fh.write("s1-done\n")
            else:
                with open(marker + ".s2", "w", encoding="utf-8") as fh:
                    fh.write("s2-hang\n")
        elif mode == "idle-then-survive":
            turns = load_turns()
            turns.extend([["user", user_text], ["assistant", "Settled before survive."]])
            save_turns(turns)
            emit_msg("Settled before survive.")
            send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            with open(marker, "w", encoding="utf-8") as fh:
                fh.write("settled-survive\n")
    elif req_id is not None:
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})

if mode == "idle-then-survive":
    time.sleep(60)
"#;

    fn write_fake_acp(path: &Path) -> Check {
        fs::write(path, FAKE_ACP_SCRIPT)?;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)?;
        Ok(())
    }

    fn register_agents(
        home: &Path,
        repo: &Path,
        fake: &Path,
        specs: &[(&str, &str, &str, &Path)],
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
        for &(agent, harness, mode, marker) in specs {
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

    fn wait_ended(home: &Path, repo: &Path, names: &[&str]) -> Check {
        wait_until(Duration::from_secs(10), "agents ended", || {
            let st = run_se_json(home, repo, &["status"]).ok()?;
            let done = names.iter().all(|name| {
                agent_row(&st, name).is_some_and(|row| {
                    row["session"]["recorded_state"].as_str() == Some("ended")
                        && row["session"]["state"].as_str() != Some("recovery-pending")
                })
            });
            done.then_some(())
        })
    }

    fn assert_refuses_resume_and_stop_omits_resume(home: &Path, repo: &Path, agent: &str) -> Check {
        let st = run_se_json(home, repo, &["status"])?;
        let row = agent_row(&st, agent).ok_or("missing agent row")?;
        assert_eq!(
            row["resume"]["ready"].as_bool(),
            Some(false),
            "{agent} must not report resume.ready: {row}"
        );
        let (_ok, stop_out, _err) = run_se(home, repo, &["stop", agent, "--json"])?;
        let stop_json: Value = serde_json::from_str(&stop_out)?;
        let reason = stop_json["resume"]["reason"].as_str().unwrap_or("");
        assert!(
            !reason.contains("--resume"),
            "{agent} stop advice must not recommend --resume: {reason}"
        );
        let (res_ok, res_out, res_err) =
            run_se(home, repo, &["launch", agent, "--detach", "--resume"])?;
        assert!(
            !res_ok,
            "{agent} --resume must refuse:\n{res_out}\n{res_err}"
        );
        Ok(())
    }

    #[test]
    fn mid_tool_call_crash_refuses_resume_on_first_and_second_turn() -> Check {
        let root = TempRoot::new("acp-tool-crash")?;
        let home = root.path().join("home");
        let repo = root.path().join("repo");
        init_git_repo(&repo)?;
        let _guard = arm_host_guard(&home, &repo)?;

        let fake = root.path().join("fake_acp.py");
        write_fake_acp(&fake)?;
        let m1 = root.path().join("tool-first.marker");
        let m2 = root.path().join("tool-second.marker");
        register_agents(
            &home,
            &repo,
            &fake,
            &[
                ("tool-first", "acp-tf", "tool-hang", &m1),
                ("tool-second", "acp-ts", "idle-then-tool-hang", &m2),
            ],
        )?;

        let l1 = run_se_json(
            &home,
            &repo,
            &["launch", "tool-first", "--detach", "--task", "t1"],
        )?;
        let p1 = l1["process"]["pid"].as_u64().ok_or("p1")? as u32;
        let l2 = run_se_json(
            &home,
            &repo,
            &["launch", "tool-second", "--detach", "--task", "t2"],
        )?;
        let p2 = l2["process"]["pid"].as_u64().ok_or("p2")? as u32;

        wait_until(Duration::from_secs(10), "tool-first flushed", || {
            let h = run_se_json(&home, &repo, &["history", "--agent", "tool-first"]).ok()?;
            h.to_string()
                .contains("Tool turn in progress.")
                .then_some(())
        })?;
        wait_until(Duration::from_secs(10), "tool-second turn1", || {
            let h = run_se_json(&home, &repo, &["history", "--agent", "tool-second"]).ok()?;
            h.to_string().contains("First turn done.").then_some(())
        })?;
        let _ = run_se_json(&home, &repo, &["msg", "send", "tool-second", "second turn"])?;
        wait_until(Duration::from_secs(10), "tool-second turn2 flushed", || {
            let h = run_se_json(&home, &repo, &["history", "--agent", "tool-second"]).ok()?;
            h.to_string()
                .contains("Second turn tool in progress.")
                .then_some(())
        })?;

        let before = run_se_json(&home, &repo, &["status"])?;
        let host_pid = before["runtime"]["process"]["pid"]
            .as_u64()
            .ok_or("host pid")? as u32;
        kill_verified_host(&home, host_pid)?;
        wait_until(Duration::from_secs(10), "children exit", || {
            (!pid_alive(p1) && !pid_alive(p2)).then_some(())
        })?;

        let _ = run_se_json(&home, &repo, &["up"])?;
        wait_ended(&home, &repo, &["tool-first", "tool-second"])?;
        assert_refuses_resume_and_stop_omits_resume(&home, &repo, "tool-first")?;
        assert_refuses_resume_and_stop_omits_resume(&home, &repo, "tool-second")?;
        let (down_ok, down_out, down_err) = run_se(&home, &repo, &["down"])?;
        assert!(down_ok, "se down failed:\n{down_out}\n{down_err}");
        Ok(())
    }

    #[test]
    fn interrupted_live_stop_stays_non_resumable_after_host_restart_and_cold_stop() -> Check {
        let root = TempRoot::new("acp-int-stop")?;
        let home = root.path().join("home");
        let repo = root.path().join("repo");
        init_git_repo(&repo)?;
        let _guard = arm_host_guard(&home, &repo)?;

        let fake = root.path().join("fake_acp.py");
        write_fake_acp(&fake)?;
        let marker = root.path().join("int-stop.marker");
        register_agents(
            &home,
            &repo,
            &fake,
            &[("int-stop", "acp-int", "idle-then-busy", &marker)],
        )?;

        let _ = run_se_json(
            &home,
            &repo,
            &["launch", "int-stop", "--detach", "--task", "t1"],
        )?;
        wait_until(Duration::from_secs(10), "turn1 captured", || {
            let h = run_se_json(&home, &repo, &["history", "--agent", "int-stop"]).ok()?;
            h.to_string().contains("First turn done.").then_some(())
        })?;
        let _ = run_se_json(&home, &repo, &["msg", "send", "int-stop", "second turn"])?;
        let turn2_marker = PathBuf::from(format!("{}.turn2", marker.display()));
        wait_until(Duration::from_secs(10), "turn2 started", || {
            turn2_marker.exists().then_some(())
        })?;

        let _ = run_se(&home, &repo, &["stop", "int-stop"])?;
        assert_refuses_resume_and_stop_omits_resume(&home, &repo, "int-stop")?;

        let (down1_ok, down1_out, down1_err) = run_se(&home, &repo, &["down"])?;
        assert!(down1_ok, "first se down failed:\n{down1_out}\n{down1_err}");
        let _ = run_se_json(&home, &repo, &["up"])?;
        // Cold `se stop` after restart must NOT overwrite the interrupted capture failure.
        let _ = run_se(&home, &repo, &["stop", "int-stop"])?;
        assert_refuses_resume_and_stop_omits_resume(&home, &repo, "int-stop")?;

        let (down_ok, down_out, down_err) = run_se(&home, &repo, &["down"])?;
        assert!(down_ok, "se down failed:\n{down_out}\n{down_err}");
        Ok(())
    }

    #[test]
    fn multi_session_zero_turn_crash_refuses_in_both_status_and_resume() -> Check {
        let root = TempRoot::new("acp-multi-sess")?;
        let home = root.path().join("home");
        let repo = root.path().join("repo");
        init_git_repo(&repo)?;
        let _guard = arm_host_guard(&home, &repo)?;

        let fake = root.path().join("fake_acp.py");
        write_fake_acp(&fake)?;
        let marker = root.path().join("multi.marker");
        register_agents(
            &home,
            &repo,
            &fake,
            &[("multi-sess", "acp-ms", "idle-then-hang-on-load", &marker)],
        )?;

        let _ = run_se_json(
            &home,
            &repo,
            &["launch", "multi-sess", "--detach", "--task", "s1"],
        )?;
        wait_until(Duration::from_secs(10), "s1 captured", || {
            let h = run_se_json(&home, &repo, &["history", "--agent", "multi-sess"]).ok()?;
            h.to_string().contains("Session one done.").then_some(())
        })?;
        let (stop1_ok, stop1_out, stop1_err) = run_se(&home, &repo, &["stop", "multi-sess"])?;
        assert!(stop1_ok, "clean stop failed:\n{stop1_out}\n{stop1_err}");

        let l2 = run_se_json(
            &home,
            &repo,
            &[
                "launch",
                "multi-sess",
                "--detach",
                "--resume",
                "--task",
                "s2",
            ],
        )?;
        let p2 = l2["process"]["pid"].as_u64().ok_or("p2")? as u32;
        let s2_marker = PathBuf::from(format!("{}.s2", marker.display()));
        wait_until(Duration::from_secs(10), "s2 hanging", || {
            s2_marker.exists().then_some(())
        })?;

        let before = run_se_json(&home, &repo, &["status"])?;
        let host_pid = before["runtime"]["process"]["pid"]
            .as_u64()
            .ok_or("host pid")? as u32;
        kill_verified_host(&home, host_pid)?;
        wait_until(Duration::from_secs(10), "s2 child exit", || {
            (!pid_alive(p2)).then_some(())
        })?;

        let _ = run_se_json(&home, &repo, &["up"])?;
        wait_ended(&home, &repo, &["multi-sess"])?;
        assert_refuses_resume_and_stop_omits_resume(&home, &repo, "multi-sess")?;

        let (down_ok, down_out, down_err) = run_se(&home, &repo, &["down"])?;
        assert!(down_ok, "se down failed:\n{down_out}\n{down_err}");
        Ok(())
    }

    #[test]
    fn settled_surviving_child_reports_host_restart_not_release_and_stays_fail_closed() -> Check {
        let root = TempRoot::new("acp-settled-survive")?;
        let home = root.path().join("home");
        let repo = root.path().join("repo");
        init_git_repo(&repo)?;
        let _guard = arm_host_guard(&home, &repo)?;

        let fake = root.path().join("fake_acp.py");
        write_fake_acp(&fake)?;
        let marker = root.path().join("surv-settled.marker");
        register_agents(
            &home,
            &repo,
            &fake,
            &[("surv-settled", "acp-ss", "idle-then-survive", &marker)],
        )?;

        let launched = run_se_json(
            &home,
            &repo,
            &["launch", "surv-settled", "--detach", "--task", "t1"],
        )?;
        let child_pid = launched["process"]["pid"].as_u64().ok_or("child pid")? as u32;
        wait_until(Duration::from_secs(10), "settled survive turn", || {
            let h = run_se_json(&home, &repo, &["history", "--agent", "surv-settled"]).ok()?;
            h.to_string()
                .contains("Settled before survive.")
                .then_some(())
        })?;

        let before = run_se_json(&home, &repo, &["status"])?;
        let host_pid = before["runtime"]["process"]["pid"]
            .as_u64()
            .ok_or("host pid")? as u32;
        kill_verified_host(&home, host_pid)?;
        assert!(
            pid_alive(child_pid),
            "surviving child must remain alive across host crash"
        );

        let _ = run_se_json(&home, &repo, &["up"])?;
        let (_ok, stop_out, _err) = run_se(&home, &repo, &["stop", "surv-settled", "--json"])?;
        let stop_json: Value = serde_json::from_str(&stop_out)?;
        assert_eq!(
            stop_json["witness"]["state"].as_str(),
            Some("witnessed"),
            "{stop_json}"
        );
        let reason = stop_json["resume"]["reason"].as_str().unwrap_or("");
        assert!(
            reason.contains("host restarted while the provider was still running")
                && !reason.contains("ownership released")
                && !reason.contains("--resume"),
            "settled surviving child must report host-restart reason, never ownership-released: {reason}"
        );
        wait_until(Duration::from_secs(10), "surv-settled exit", || {
            (!pid_alive(child_pid)).then_some(())
        })?;
        assert_refuses_resume_and_stop_omits_resume(&home, &repo, "surv-settled")?;

        let (down_ok, down_out, down_err) = run_se(&home, &repo, &["down"])?;
        assert!(down_ok, "se down failed:\n{down_out}\n{down_err}");
        Ok(())
    }
}
