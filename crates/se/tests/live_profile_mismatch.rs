//! End-to-end verification that changing a running agent's saved permission
//! profile reports the live session's active profile across `se init`,
//! `se config set`, `se agent show`, `se status`, and `se agent list`.

#[cfg(unix)]
#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[cfg(unix)]
#[path = "../../test-support/host_guard.rs"]
mod host_guard;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

#[cfg(unix)]
mod unix_e2e {
    use super::{host_guard, provider_home};
    use serde_json::Value;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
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

    fn arm_host_guard(home: &Path, repo: &Path) -> Result<host_guard::HostGuard, std::io::Error> {
        let mut down = isolated_se_cmd(home, repo);
        down.arg("down");
        host_guard::HostGuard::arm(down, home, false)
    }

    fn run_se_ok(
        home: &Path,
        repo: &Path,
        args: &[&str],
    ) -> Result<String, Box<dyn std::error::Error>> {
        let out = isolated_se_cmd(home, repo).args(args).output()?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() {
            return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
        }
        Ok(stdout)
    }

    fn run_se_json(
        home: &Path,
        repo: &Path,
        args: &[&str],
    ) -> Result<Value, Box<dyn std::error::Error>> {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.extend_from_slice(args);
        full.push("--json");
        let stdout = run_se_ok(home, repo, &full)?;
        Ok(serde_json::from_str(&stdout)?)
    }

    fn write_fake_acp(dir: &Path) -> Result<PathBuf, std::io::Error> {
        let path = dir.join("fake-acp.py");
        let script = r#"#!/usr/bin/env python3
import json, sys

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": 1,
                "agentInfo": {"name": "fake-acp", "version": "0.1"},
                "agentCapabilities": {"loadSession": True},
            },
        }
    elif method == "session/new":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "sess-live-1"}}
    elif method == "session/prompt":
        sid = msg.get("params", {}).get("sessionId", "sess-live-1")
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "ok"},
                },
            },
        }) + "\n")
        sys.stdout.flush()
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}}
    else:
        resp = {"jsonrpc": "2.0", "id": mid, "result": {}}
    if mid is not None:
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
"#;
        fs::write(&path, script)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        Ok(path)
    }

    #[test]
    fn running_agent_profile_change_discloses_active_session_across_surfaces() -> Check {
        let root = TempRoot::new("live-profile-mismatch")?;
        let home = root.path().join("home");
        let repo = root.path().join("repo");
        let bin = root.path().join("bin");
        fs::create_dir_all(&repo)?;
        fs::create_dir_all(&bin)?;
        let _guard = arm_host_guard(&home, &repo)?;
        let stub = write_fake_acp(&bin)?;

        // Initial setup creates all three built-in profiles (locked, default, full).
        run_se_ok(&home, &repo, &["init", "--provider", "acp"])?;
        let cfg_path = home.join("config.toml");
        let mut cfg = fs::read_to_string(&cfg_path)?;
        for name in ["locked", "default", "full"] {
            assert!(cfg.contains(&format!("[profiles.{name}]")), "{cfg}");
        }
        cfg.push_str(&format!(
            "\n[harnesses.fake-acp]\ncommand = {:?}\ndriver = \"acp-stdio\"\npermissions = {{ locked = {{}}, default = {{}}, full = {{}} }}\n",
            stub.display().to_string()
        ));
        fs::write(&cfg_path, cfg)?;
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600))?;

        // Bind main to fake-acp by registering a second repo with --harness fake-acp.
        let repo2 = root.path().join("repo2");
        fs::create_dir_all(&repo2)?;
        run_se_ok(
            &home,
            &repo2,
            &["init", "--harness", "fake-acp", "--preset", "full"],
        )?;

        run_se_ok(&home, &repo2, &["up"])?;
        run_se_ok(&home, &repo2, &["launch", "main", "--detach"])?;

        // While matching, agent show reports full with no mismatch warning.
        let show_match = run_se_ok(&home, &repo2, &["agent", "show", "main"])?;
        assert!(
            show_match.contains("Permission profile: full"),
            "{show_match}"
        );
        assert!(
            !show_match.contains("applies at next launch"),
            "{show_match}"
        );
        let show_match_json = run_se_json(&home, &repo2, &["agent", "show", "main"])?;
        assert_eq!(
            show_match_json["agent"]["value"]["session"]["permission_profile"]["state"],
            "present"
        );
        assert_eq!(
            show_match_json["agent"]["value"]["session"]["permission_profile"]["value"],
            "full"
        );

        // `se init --preset locked` while main is running on full discloses next-launch only.
        let init_locked = run_se_ok(
            &home,
            &repo2,
            &["init", "--harness", "fake-acp", "--preset", "locked"],
        )?;
        assert!(
            init_locked.contains("updated main permission profile to locked (applies at next launch; the running session is still full)"),
            "init --preset locked must disclose active full session:\n{init_locked}"
        );

        // Repeat `se init --preset locked` still warns while main remains on full.
        let init_repeat = run_se_ok(
            &home,
            &repo2,
            &["init", "--harness", "fake-acp", "--preset", "locked"],
        )?;
        assert!(
            init_repeat.contains("note: main permission profile is locked (applies at next launch; the running session is still full)"),
            "repeat init must still disclose active full session:\n{init_repeat}"
        );

        assert_mismatch_surfaces(&home, &repo2)?;
        assert_relaunch_clears_mismatch(&home, &repo2)?;
        run_se_ok(&home, &repo2, &["down"])?;
        Ok(())
    }

    fn assert_mismatch_surfaces(home: &Path, repo: &Path) -> Check {
        let show_mismatch = run_se_ok(home, repo, &["agent", "show", "main"])?;
        assert!(
            show_mismatch.contains(
                "Permission profile: locked (applies at next launch; the running session is still full)"
            ),
            "agent show must disclose mismatch:\n{show_mismatch}"
        );
        let show_mismatch_json = run_se_json(home, repo, &["agent", "show", "main"])?;
        assert_eq!(show_mismatch_json["agent"]["value"]["profile"], "locked");
        assert_eq!(
            show_mismatch_json["agent"]["value"]["session"]["permission_profile"]["state"],
            "present"
        );
        assert_eq!(
            show_mismatch_json["agent"]["value"]["session"]["permission_profile"]["value"],
            "full"
        );

        let status_text = run_se_ok(home, repo, &["status"])?;
        assert!(
            status_text.contains(
                "Permission profile: locked (applies at next launch; the running session is still full)"
            ),
            "status must disclose mismatch:\n{status_text}"
        );

        let list_text = run_se_ok(home, repo, &["agent", "list"])?;
        assert!(
            list_text.contains(
                "saved profile locked (applies at next launch; the running session is still full)"
            ),
            "agent list must disclose mismatch:\n{list_text}"
        );

        let cfg_set_plain = run_se_ok(
            home,
            repo,
            &["config", "set", "agent.main.profile", "default"],
        )?;
        assert!(
            cfg_set_plain.contains("Applies at next launch; the running session is still full."),
            "config set must disclose running session:\n{cfg_set_plain}"
        );
        let cfg_set_json = run_se_json(
            home,
            repo,
            &[
                "config",
                "set",
                "agent.main.profile",
                "locked",
                "--key",
                "profile-replay-check",
            ],
        )?;
        assert_eq!(cfg_set_json["active_session_profile"]["state"], "present");
        assert_eq!(cfg_set_json["active_session_profile"]["value"], "full");
        assert_replay_omits_next_launch_note(home, repo)?;
        Ok(())
    }

    fn assert_replay_omits_next_launch_note(home: &Path, repo: &Path) -> Check {
        run_se_ok(home, repo, &["config", "set", "agent.main.profile", "full"])?;
        let args = [
            "config",
            "set",
            "agent.main.profile",
            "locked",
            "--key",
            "profile-replay-check",
        ];
        let replayed_plain = run_se_ok(home, repo, &args)?;
        assert!(
            !replayed_plain.contains("Applies at next launch"),
            "replayed config set must not print stale next-launch note:\n{replayed_plain}"
        );
        let replayed_json = run_se_json(home, repo, &args)?;
        assert!(
            replayed_json.get("active_session_profile").is_none(),
            "replayed config set JSON must omit active_session_profile: {replayed_json}"
        );
        run_se_ok(
            home,
            repo,
            &["config", "set", "agent.main.profile", "locked"],
        )?;
        Ok(())
    }

    fn assert_relaunch_clears_mismatch(home: &Path, repo: &Path) -> Check {
        run_se_ok(home, repo, &["stop", "main"])?;
        let cfg_stopped = run_se_ok(
            home,
            repo,
            &["config", "set", "agent.main.profile", "locked"],
        )?;
        assert!(
            !cfg_stopped.contains("Applies at next launch"),
            "stopped config set must not claim a running session:\n{cfg_stopped}"
        );
        let cfg_stopped_json = run_se_json(
            home,
            repo,
            &["config", "set", "agent.main.profile", "locked"],
        )?;
        assert!(
            cfg_stopped_json.get("active_session_profile").is_none(),
            "stopped config set JSON must omit active_session_profile: {cfg_stopped_json}"
        );

        run_se_ok(home, repo, &["launch", "main", "--detach"])?;
        let show_after = run_se_ok(home, repo, &["agent", "show", "main"])?;
        assert!(
            show_after.contains("Permission profile: locked"),
            "{show_after}"
        );
        assert!(
            !show_after.contains("applies at next launch"),
            "{show_after}"
        );
        let show_after_json = run_se_json(home, repo, &["agent", "show", "main"])?;
        assert_eq!(
            show_after_json["agent"]["value"]["session"]["permission_profile"]["state"],
            "present"
        );
        assert_eq!(
            show_after_json["agent"]["value"]["session"]["permission_profile"]["value"],
            "locked"
        );
        Ok(())
    }
}
