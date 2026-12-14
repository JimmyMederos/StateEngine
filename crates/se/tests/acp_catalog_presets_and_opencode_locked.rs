//! Verification that all 13 built-in ACP catalog harnesses map `default`,
//! `locked`, and `full`, that `opencode` injects `OPENCODE_CONFIG_CONTENT` on
//! `locked` (including via custom profiles whose preset is `locked`), and that
//! `se init --harness <catalog> --preset locked|full` launches cleanly without
//! hand-editing `config.toml`.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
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

fn run_se_json_with_path(
    home: &Path,
    cwd: &Path,
    extra_bin: &Path,
    args: &[&str],
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.current_dir(cwd)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env_remove("OPENCODE_CONFIG_CONTENT")
        .arg("--home")
        .arg(home)
        .args(args)
        .arg("--json");
    let current = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![extra_bin.to_path_buf()];
    paths.extend(std::env::split_paths(&current));
    cmd.env("PATH", std::env::join_paths(paths)?);
    let out = cmd.output()?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
    }
    Ok(serde_json::from_str(&stdout)?)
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

#[test]
fn all_catalog_harnesses_map_locked_default_and_full_and_opencode_locks_env() -> Check {
    let presets = se_core::harness_selection::catalog::presets()?;
    assert_eq!(presets.len(), 13, "expected 13 built-in ACP harnesses");
    for (name, preset) in presets {
        for profile in ["default", "locked", "full"] {
            assert!(
                preset.descriptor.permissions.contains_key(profile),
                "catalog harness {name:?} missing permission mapping for {profile:?}"
            );
        }
    }
    let opencode = presets
        .get("opencode")
        .ok_or("opencode missing from catalog")?;
    let locked_env = opencode
        .descriptor
        .permissions
        .get("locked")
        .and_then(|c| c.environment.get("OPENCODE_CONFIG_CONTENT"))
        .ok_or("opencode locked missing OPENCODE_CONFIG_CONTENT")?;
    let parsed: Value = serde_json::from_str(locked_env)?;
    assert_eq!(parsed["permission"]["*"], "ask");
    assert!(parsed["permissions"].is_array());

    // Custom profile with preset = "locked" inherits opencode's locked env;
    // legacy descriptor lacking `locked` still fails closed naming the exact table.
    let mut cfg = se_config::config_policy::ConfigFile::default();
    cfg.harnesses
        .insert("opencode".into(), opencode.descriptor.clone());
    cfg.profiles.insert(
        "review".into(),
        se_config::config_policy::Profile {
            sandbox: se_config::config_policy::Sandbox::ReadOnly,
            preset: Some(se_config::config_policy::Preset::Locked),
            ..Default::default()
        },
    );
    let settings = cfg.acp_settings(Some("opencode"), "review")?;
    assert_eq!(
        settings
            .values
            .get("OPENCODE_CONFIG_CONTENT")
            .map(String::as_str),
        Some(locked_env.as_str())
    );

    let mut legacy = opencode.descriptor.clone();
    legacy.permissions.remove("locked");
    cfg.harnesses.insert("opencode".into(), legacy);
    let err = cfg
        .acp_settings(Some("opencode"), "locked")
        .err()
        .ok_or("legacy descriptor without locked mapping must refuse locked")?;
    assert!(
        err.body
            .message()
            .contains("[harnesses.opencode.permissions.locked]"),
        "missing mapping error must name exact TOML table: {}",
        err.body.message()
    );
    Ok(())
}

const FAKE_OPENCODE_ACP: &str = r#"#!/usr/bin/env python3
import json, os, sys

dump = os.environ.get("TEST_OPENCODE_ENV_DUMP")
if dump:
    with open(dump, "w", encoding="utf-8") as fh:
        fh.write(os.environ.get("OPENCODE_CONFIG_CONTENT", "<UNSET>"))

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
            "result": {"protocolVersion": 1, "agentCapabilities": {"loadSession": True}},
        }) + "\n")
        sys.stdout.flush()
    elif method == "session/new":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"sessionId": "fake-oc-session"},
        }) + "\n")
        sys.stdout.flush()
    elif req_id is not None:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}) + "\n")
        sys.stdout.flush()
"#;

fn run_catalog_preset_launch(preset_name: &str) -> Check {
    let root = TempRoot::new(&format!("catalog-{preset_name}"))?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin_dir = root.path().join("bin");
    let pkg_dir = bin_dir.join("node_modules/opencode-ai");
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(pkg_dir.join("bin"))?;

    fs::write(
        pkg_dir.join("package.json"),
        r#"{"name":"opencode-ai","version":"2.5.1","bin":{"opencode":"./bin/opencode"}}"#,
    )?;
    for path in [pkg_dir.join("bin/opencode"), bin_dir.join("opencode")] {
        fs::write(&path, FAKE_OPENCODE_ACP)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }

    let dump = root.path().join("env_dump.txt");
    let _init = run_se_json_with_path(
        &home,
        &repo,
        &bin_dir,
        &[
            "init",
            "--repo",
            &repo.display().to_string(),
            "--harness",
            "opencode",
            "--preset",
            preset_name,
        ],
    )?;

    let cfg_path = home.join("config.toml");
    let cfg = fs::read_to_string(&cfg_path)?.replace(
        "\"OPENCODE_CONFIG_DIR\"",
        "\"OPENCODE_CONFIG_DIR\", \"TEST_OPENCODE_ENV_DUMP\"",
    );
    fs::write(&cfg_path, cfg)?;

    let mut up = Command::new(env!("CARGO_BIN_EXE_se"));
    up.current_dir(&repo)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env("TEST_OPENCODE_ENV_DUMP", &dump)
        .arg("--home")
        .arg(&home)
        .args(["up", "--json"]);
    let current = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![bin_dir.clone()];
    paths.extend(std::env::split_paths(&current));
    up.env("PATH", std::env::join_paths(paths)?);
    let up_out = up.output()?;
    assert!(
        up_out.status.success(),
        "se up failed for {preset_name}: {}",
        String::from_utf8_lossy(&up_out.stderr)
    );

    let _launch = run_se_json_with_path(&home, &repo, &bin_dir, &["launch", "main", "--detach"])?;
    let observed_env = wait_file(&dump, Duration::from_secs(15))?;
    if preset_name == "locked" {
        let parsed: Value = serde_json::from_str(&observed_env)?;
        assert_eq!(
            parsed["permission"]["*"], "ask",
            "opencode locked must receive OPENCODE_CONFIG_CONTENT ask rules: {observed_env}"
        );
    } else {
        assert_eq!(
            observed_env, "<UNSET>",
            "opencode full must not inject locked OPENCODE_CONFIG_CONTENT"
        );
    }

    let _down = run_se_json_with_path(&home, &repo, &bin_dir, &["down"])?;
    Ok(())
}

#[test]
fn init_with_catalog_harness_and_preset_locked_or_full_launches_cleanly() -> Check {
    for preset_name in ["locked", "full"] {
        run_catalog_preset_launch(preset_name)?;
    }
    Ok(())
}
