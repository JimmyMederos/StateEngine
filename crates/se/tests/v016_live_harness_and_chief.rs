//! End-to-end real-binary verification for v0.1.6 Track 2:
//! - Live harness reload (`se harness add`, `se init --harness`, `se agent add --harness`)
//!   while the host stays running (same PID, no `se down`).
//! - `se harness list` (human + `--json`).
//! - Chief of Staff visibility in `se status` / `se status --all` (excluded from repo projects)
//!   and `se history --agent chief` / `--agent <chief-id>` / `--project <coord-home-id>`.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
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

fn run_se_with_path(
    home: &Path,
    cwd: &Path,
    extra_bin: Option<&Path>,
    args: &[&str],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.current_dir(cwd)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .arg("--home")
        .arg(home)
        .args(args);
    if let Some(dir) = extra_bin {
        let current = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![dir.to_path_buf()];
        paths.extend(std::env::split_paths(&current));
        cmd.env("PATH", std::env::join_paths(paths)?);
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
    run_se_with_path(home, cwd, None, args)
}

fn run_se_json_with_path(
    home: &Path,
    cwd: &Path,
    extra_bin: Option<&Path>,
    args: &[&str],
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut full = args.to_vec();
    full.push("--json");
    let (ok, stdout, stderr) = run_se_with_path(home, cwd, extra_bin, &full)?;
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
    run_se_json_with_path(home, cwd, None, args)
}

fn verify_live_harness_reload(
    home: &Path,
    repo1: &Path,
    repo2: &Path,
    outside: &Path,
    fake_bin_dir: &Path,
    native_bin: &Path,
) -> Result<String, Box<dyn std::error::Error>> {
    let added = run_se_json(
        home,
        outside,
        &[
            "harness",
            "add",
            "live-acp",
            "--command",
            &native_bin.display().to_string(),
            "--arg=--version",
        ],
    )?;
    assert_eq!(added["name"], "live-acp");

    let listed = run_se_json(home, outside, &["harness", "list"])?;
    let entries = listed["harnesses"]
        .as_array()
        .ok_or("harnesses array missing")?;
    assert!(
        entries
            .iter()
            .any(|e| e["name"] == "claude" && e["kind"] == "builtin")
    );
    assert!(
        entries
            .iter()
            .any(|e| e["name"] == "codex" && e["kind"] == "builtin")
    );
    let live_entry = entries
        .iter()
        .find(|e| e["name"] == "live-acp")
        .ok_or("live-acp missing from harness list")?;
    assert_eq!(live_entry["kind"], "configured");
    assert_eq!(live_entry["configured"], true);
    assert_eq!(live_entry["status"], "available");
    let (ok_human, human_list, stderr_list) = run_se(home, outside, &["harness", "list"])?;
    assert!(ok_human, "human harness list failed: {stderr_list}");
    assert!(human_list.contains("live-acp"));

    let agent_added = run_se_json(
        home,
        repo1,
        &["agent", "add", "acp-worker", "--harness", "live-acp"],
    )?;
    assert_eq!(agent_added["agent"]["name"], "acp-worker");
    assert_eq!(agent_added["agent"]["harness"], "live-acp");

    let preset_agent = run_se_json_with_path(
        home,
        repo1,
        Some(fake_bin_dir),
        &["agent", "add", "goose-worker", "--harness", "goose"],
    )?;
    assert_eq!(preset_agent["agent"]["name"], "goose-worker");
    assert_eq!(preset_agent["agent"]["harness"], "goose");

    let init2 = run_se_json(
        home,
        repo2,
        &[
            "init",
            "--repo",
            &repo2.display().to_string(),
            "--harness",
            "live-acp",
        ],
    )?;
    assert_eq!(init2["agent"]["harness"], "live-acp");
    Ok(init2["project"]["id"]
        .as_str()
        .ok_or("repo2 project id missing")?
        .to_owned())
}

fn verify_chief_status_and_history(
    home: &Path,
    repo1: &Path,
    outside: &Path,
    repo1_id: &str,
    repo2_id: &str,
) -> Check {
    let chief_init = run_se_json(home, outside, &["chief", "init"])?;
    let coord_home_id = chief_init["home"]["project"]
        .as_str()
        .ok_or("coord home id missing")?
        .to_owned();
    let chief_agent_id = chief_init["home"]["chief"]["id"]
        .as_str()
        .ok_or("chief agent id missing")?
        .to_owned();

    let status_all = run_se_json(home, outside, &["status", "--all"])?;
    let project_ids: Vec<&str> = status_all["projects"]["items"]
        .as_array()
        .ok_or("projects items missing")?
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert!(project_ids.contains(&repo1_id));
    assert!(project_ids.contains(&repo2_id));
    assert!(!project_ids.contains(&coord_home_id.as_str()));
    assert_eq!(status_all["chief"]["home_id"], coord_home_id);
    assert_eq!(status_all["chief"]["agent_id"], chief_agent_id);
    assert_eq!(status_all["chief"]["name"], "chief");

    let (ok_status_human, status_human, stderr_status) = run_se(home, repo1, &["status"])?;
    assert!(ok_status_human, "human status failed: {stderr_status}");
    assert!(status_human.contains("Chief of Staff (coordination home"));

    for (cwd, args) in [
        (outside, vec!["history", "--agent", "chief"]),
        (repo1, vec!["history", "--agent", "chief"]),
        (outside, vec!["history", "--agent", chief_agent_id.as_str()]),
        (repo1, vec!["history", "--agent", chief_agent_id.as_str()]),
        (
            outside,
            vec!["history", "--project", coord_home_id.as_str()],
        ),
    ] {
        let hist = run_se_json(home, cwd, &args)?;
        assert!(hist["items"].is_array(), "history {args:?} missing items");
    }
    Ok(())
}

#[test]
fn live_harness_reload_harness_list_and_chief_visibility() -> Check {
    let root = TempRoot::new("v016-t2")?;
    let home = root.path().join("home");
    let repo1 = root.path().join("repo-one");
    let repo2 = root.path().join("repo-two");
    let outside = root.path().join("outside");
    let fake_bin_dir = root.path().join("bin");
    for dir in [&repo1, &repo2, &outside, &fake_bin_dir] {
        fs::create_dir_all(dir)?;
    }

    let native_bin = Path::new(env!("CARGO_BIN_EXE_se"));
    let fake_goose = fake_bin_dir.join("goose");
    fs::copy(native_bin, &fake_goose)?;
    fs::set_permissions(&fake_goose, fs::Permissions::from_mode(0o700))?;

    let init1 = run_se_json_with_path(
        &home,
        &repo1,
        Some(&fake_bin_dir),
        &["init", "--repo", &repo1.display().to_string()],
    )?;
    let repo1_id = init1["project"]["id"]
        .as_str()
        .ok_or("repo1 project id missing")?
        .to_owned();
    let _up = run_se_json_with_path(&home, &repo1, Some(&fake_bin_dir), &["up"])?;
    let pid_before = run_se_json(&home, &repo1, &["status"])?["runtime"]["process"]["pid"]
        .as_u64()
        .ok_or("host pid missing after se up")?;

    let repo2_id =
        verify_live_harness_reload(&home, &repo1, &repo2, &outside, &fake_bin_dir, native_bin)?;
    let pid_after = run_se_json(&home, &repo1, &["status"])?["runtime"]["process"]["pid"]
        .as_u64()
        .ok_or("host pid missing after live reload")?;
    assert_eq!(pid_before, pid_after, "host restarted unexpectedly");

    verify_chief_status_and_history(&home, &repo1, &outside, &repo1_id, &repo2_id)?;

    let (ok_down, _, stderr_down) = run_se(&home, &outside, &["down"])?;
    assert!(ok_down, "se down failed: {stderr_down}");
    Ok(())
}

#[cfg(feature = "remote")]
#[test]
fn remote_init_accepts_remote_home_and_data_dir_and_rejects_invalid_paths() -> Check {
    let root = TempRoot::new("v016-remote-home")?;
    let home = root.path().join("home");
    let (ok_help, help_out, help_err) = run_se(&home, root.path(), &["remote", "init", "--help"])?;
    assert!(ok_help, "se remote init --help failed: {help_err}");
    assert!(
        help_out.contains("--remote-home"),
        "remote init help missing --remote-home:\n{help_out}"
    );

    for flag in ["--remote-home", "--data-dir"] {
        let (ok_bad, stdout_bad, stderr_bad) = run_se(
            &home,
            root.path(),
            &["remote", "init", "box:/srv/repo", flag, "/tmp/has\"quote"],
        )?;
        assert!(
            !ok_bad,
            "expected {flag} with quote to fail, stdout={stdout_bad} stderr={stderr_bad}"
        );
        let combined = format!("{stdout_bad}{stderr_bad}");
        assert!(
            combined.contains("remote path") || combined.contains("remote home"),
            "unexpected error for bad {flag}: {combined}"
        );
    }
    Ok(())
}

const FAKE_ACP_SCRIPT: &str = r#"
import json, os, sys

session_file = sys.argv[1] if len(sys.argv) > 1 else None
if session_file and os.environ.get("SE_SESSION") and not os.path.exists(session_file):
    with open(session_file, "w", encoding="utf-8") as fh:
        fh.write(os.environ["SE_SESSION"])

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": 1,
                "agentCapabilities": {"loadSession": True},
            },
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "session/new":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"sessionId": "fake-acp-conv-1"},
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "session/prompt":
        update = {
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "fake-acp-conv-1",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "Fake ACP reply."},
                },
            },
        }
        sys.stdout.write(json.dumps(update) + "\n")
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"stopReason": "end_turn"},
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif req_id is not None:
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
"#;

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

fn launch_live_acp_parent(
    home: &Path,
    repo: &Path,
    fake_bin_dir: &Path,
    acp_script: &Path,
    session_file: &Path,
) -> Result<String, Box<dyn std::error::Error>> {
    let preset_agent = run_se_json_with_path(
        home,
        repo,
        Some(fake_bin_dir),
        &["agent", "add", "goose-worker", "--harness", "goose"],
    )?;
    assert_eq!(preset_agent["agent"]["harness"], "goose");

    let python_exe = if Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        "python3"
    };
    let _added = run_se_json(
        home,
        repo,
        &[
            "harness",
            "add",
            "live-acp",
            "--command",
            python_exe,
            "--arg",
            &acp_script.display().to_string(),
            "--arg",
            &session_file.display().to_string(),
        ],
    )?;
    let _acp_agent = run_se_json(
        home,
        repo,
        &["agent", "add", "acp-parent", "--harness", "live-acp"],
    )?;
    let _grant = run_se_json(
        home,
        repo,
        &["config", "set", "agent.acp-parent.can-create", "true"],
    )?;

    let (launch_ok, launch_out, launch_err) =
        run_se(home, repo, &["launch", "acp-parent", "--detach", "--json"])?;
    assert!(
        launch_ok,
        "live launch of agent with newly added protocol profile failed:\nstdout={launch_out}\nstderr={launch_err}"
    );
    for _ in 0..40 {
        if let Ok(text) = fs::read_to_string(session_file)
            && !text.trim().is_empty()
        {
            return Ok(text.trim().to_owned());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err("fake ACP parent did not record SE_SESSION".into())
}

fn verify_disk_config_reload_and_recovery(home: &Path, repo: &Path, parent_session: &str) -> Check {
    let (before_ok, before_out, before_err) = run_se_with_env(
        home,
        repo,
        &[("SE_SESSION", parent_session)],
        &[
            "delegate",
            "--harness",
            "live-acp",
            "--role",
            "helper",
            "--task",
            "ping",
        ],
    )?;
    assert!(
        !before_ok,
        "delegation should be refused while allowlist is empty"
    );
    let before_combined = format!("{before_out}{before_err}");
    assert!(
        before_combined.contains("delegation") && before_combined.contains("allow"),
        "unexpected refusal before edit: {before_combined}"
    );

    let config_path = home.join("config.toml");
    let valid_before_edit = fs::read_to_string(&config_path)?;
    let updated_config =
        format!("{valid_before_edit}\n[delegation]\nallow = [\"claude\", \"live-acp\"]\n");
    fs::write(&config_path, &updated_config)?;

    let (after_ok, after_out, after_err) = run_se_with_env(
        home,
        repo,
        &[("SE_SESSION", parent_session)],
        &[
            "delegate",
            "--harness",
            "live-acp",
            "--role",
            "helper",
            "--task",
            "ping",
            "--json",
        ],
    )?;
    assert!(
        after_ok,
        "delegation after live config.toml edit failed without restart:\nstdout={after_out}\nstderr={after_err}"
    );

    let broken_config = format!("{valid_before_edit}\n[delegation]\nallow = [123]\n");
    fs::write(&config_path, &broken_config)?;
    let (bad_ok, bad_out, bad_err) = run_se(home, repo, &["config", "list"])?;
    assert!(!bad_ok, "expected invalid config.toml to fail config list");
    let bad_combined = format!("{bad_out}{bad_err}");
    assert!(
        bad_combined.contains("delegation.allow") && bad_combined.contains("config.toml"),
        "expected diagnostic naming config.toml and delegation.allow, got: {bad_combined}"
    );

    fs::write(&config_path, &updated_config)?;
    let _recovered = run_se_json(home, repo, &["config", "list"])?;
    Ok(())
}

#[test]
fn live_preset_launch_and_disk_config_reload_without_restart() -> Check {
    let root = TempRoot::new("v016-live-reload")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let fake_bin_dir = root.path().join("bin");
    for dir in [&repo, &fake_bin_dir] {
        fs::create_dir_all(dir)?;
    }

    let native_bin = Path::new(env!("CARGO_BIN_EXE_se"));
    let fake_goose = fake_bin_dir.join("goose");
    fs::copy(native_bin, &fake_goose)?;
    fs::set_permissions(&fake_goose, fs::Permissions::from_mode(0o700))?;

    let acp_script = root.path().join("fake_acp.py");
    fs::write(&acp_script, FAKE_ACP_SCRIPT)?;
    let session_file = root.path().join("parent_session.txt");

    let _init = run_se_json_with_path(
        &home,
        &repo,
        Some(&fake_bin_dir),
        &["init", "--repo", &repo.display().to_string()],
    )?;
    let _up = run_se_json_with_path(&home, &repo, Some(&fake_bin_dir), &["up"])?;
    let pid_before = run_se_json(&home, &repo, &["status"])?["runtime"]["process"]["pid"]
        .as_u64()
        .ok_or("host pid missing after se up")?;

    let parent_session =
        launch_live_acp_parent(&home, &repo, &fake_bin_dir, &acp_script, &session_file)?;
    verify_disk_config_reload_and_recovery(&home, &repo, &parent_session)?;

    let pid_after = run_se_json(&home, &repo, &["status"])?["runtime"]["process"]["pid"]
        .as_u64()
        .ok_or("host pid missing after live disk config reload")?;
    assert_eq!(pid_before, pid_after, "host restarted unexpectedly");

    let (ok_down, _, stderr_down) = run_se(&home, &repo, &["down"])?;
    assert!(ok_down, "se down failed: {stderr_down}");
    Ok(())
}

#[test]
fn symlinked_config_toml_reloads_cleanly_while_host_runs() -> Check {
    let root = TempRoot::new("v016-symlink-config")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let dotfiles = root.path().join("dotfiles");
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(&dotfiles)?;

    let _init = run_se_json(
        &home,
        &repo,
        &["init", "--repo", &repo.display().to_string()],
    )?;

    let config_path = home.join("config.toml");
    let target_path = dotfiles.join("config.toml");
    fs::rename(&config_path, &target_path)?;
    std::os::unix::fs::symlink(&target_path, &config_path)?;

    let _up = run_se_json(&home, &repo, &["up"])?;
    let pid_before = run_se_json(&home, &repo, &["status"])?["runtime"]["process"]["pid"]
        .as_u64()
        .ok_or("host pid missing after se up with symlinked config")?;

    let mut cfg = fs::read_to_string(&target_path)?;
    cfg.push_str("\n[delegation]\nmax_depth = 3\nallow = [\"claude\"]\n");
    fs::write(&target_path, cfg)?;

    let _cfg_list = run_se_json(&home, &repo, &["config", "list"])?;
    let pid_after = run_se_json(&home, &repo, &["status"])?["runtime"]["process"]["pid"]
        .as_u64()
        .ok_or("host pid missing after symlinked config reload")?;
    assert_eq!(pid_before, pid_after, "host restarted unexpectedly");

    let (ok_down, _, stderr_down) = run_se(&home, &repo, &["down"])?;
    assert!(ok_down, "se down failed: {stderr_down}");
    Ok(())
}
