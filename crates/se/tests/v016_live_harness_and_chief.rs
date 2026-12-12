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
