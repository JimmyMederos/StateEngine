#![cfg(target_os = "linux")]
//! Regression tests for built-in ACP catalog presets, OpenCode `locked` env
//! enforcement, fail-closed unverified `locked` harnesses, and custom locked profiles.

use se_config::config_policy::{ConfigFile, Preset, Profile, Sandbox};
use se_core::harness_selection::catalog;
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

const FAKE_ACP: &str = r#"#!/usr/bin/env python3
import json, os, sys

dump = os.environ.get("TEST_OPENCODE_ENV_DUMP")
if dump:
    with open(dump, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "content": os.environ.get("OPENCODE_CONFIG_CONTENT"),
            "disable_project": os.environ.get("OPENCODE_DISABLE_PROJECT_CONFIG"),
            "project_disable": os.environ.get("OPENCODE_CONFIG_PROJECT_DISABLE"),
        }))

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
            "result": {"sessionId": "fake-acp-session"},
        }) + "\n")
        sys.stdout.flush()
    elif req_id is not None:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}) + "\n")
        sys.stdout.flush()
"#;

fn run_se_with_path(
    home: &Path,
    cwd: &Path,
    bin_dir: &Path,
    args: &[&str],
    extra_env: Option<(&str, &Path)>,
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.current_dir(cwd)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .arg("--home")
        .arg(home)
        .args(args);
    if let Some((k, v)) = extra_env {
        cmd.env(k, v);
    }
    let current = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![bin_dir.to_path_buf()];
    paths.extend(std::env::split_paths(&current));
    cmd.env("PATH", std::env::join_paths(paths)?);
    let out = cmd.output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn run_se_json_with_path(
    home: &Path,
    cwd: &Path,
    bin_dir: &Path,
    args: &[&str],
    extra_env: Option<(&str, &Path)>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut full = args.to_vec();
    full.push("--json");
    let (ok, stdout, stderr) = run_se_with_path(home, cwd, bin_dir, &full, extra_env)?;
    if !ok {
        return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
    }
    Ok(serde_json::from_str(&stdout)?)
}

fn wait_file(path: &Path, timeout: Duration) -> Result<String, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(path)
            && !text.is_empty()
        {
            return Ok(text);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(format!("timed out waiting for {}", path.display()).into())
}

fn install_fake_opencode(bin_dir: &Path) -> Check {
    let pkg_dir = bin_dir.join("node_modules/opencode-ai");
    fs::create_dir_all(pkg_dir.join("bin"))?;
    fs::write(
        pkg_dir.join("package.json"),
        r#"{"name":"opencode-ai","version":"2.5.1","bin":{"opencode":"./bin/opencode"}}"#,
    )?;
    for path in [pkg_dir.join("bin/opencode"), bin_dir.join("opencode")] {
        fs::write(&path, FAKE_ACP)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn install_fake_bin(bin_dir: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(bin_dir)?;
    let path = bin_dir.join(name);
    fs::write(&path, FAKE_ACP)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

#[test]
fn catalog_maps_full_everywhere_and_locked_only_where_verified() -> Check {
    let presets = catalog::presets()?;
    assert!(!presets.is_empty(), "catalog must not be empty");
    for (name, preset) in presets {
        let perms = &preset.descriptor.permissions;
        if name == "amp" {
            assert!(
                !perms.contains_key("default"),
                "amp must stay fail-closed without default"
            );
        } else {
            assert!(perms.contains_key("default"), "{name} missing default");
        }
        assert!(perms.contains_key("full"), "{name} missing full");
        if matches!(name.as_str(), "opencode" | "pi") {
            assert!(perms.contains_key("locked"), "{name} missing locked");
        } else {
            assert!(
                !perms.contains_key("locked"),
                "unverified harness {name} must stay fail-closed without locked"
            );
        }
    }

    let opencode = presets.get("opencode").ok_or("opencode preset missing")?;
    let oc_locked = opencode
        .descriptor
        .permissions
        .get("locked")
        .ok_or("locked")?;
    assert_eq!(
        oc_locked
            .environment
            .get("OPENCODE_CONFIG_PROJECT_DISABLE")
            .map(String::as_str),
        Some("1")
    );
    let pi = presets.get("pi").ok_or("pi preset missing")?;
    let pi_locked = pi.descriptor.permissions.get("locked").ok_or("pi locked")?;
    assert_eq!(
        pi_locked.arguments,
        vec![
            "--no-skills".to_string(),
            "--no-prompt-templates".to_string()
        ]
    );
    assert_eq!(
        oc_locked
            .environment
            .get("OPENCODE_DISABLE_PROJECT_CONFIG")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        oc_locked
            .environment
            .get("OPENCODE_CONFIG_CONTENT")
            .map(String::as_str),
        Some(
            r#"{"permission":{"*":"ask","stateengine_stateengine_*":"allow"},"default_agent":"build","agent":{"build":{"permission":{"*":"ask","stateengine_stateengine_*":"allow"}}}}"#
        )
    );

    let oc_default = opencode
        .descriptor
        .permissions
        .get("default")
        .ok_or("default")?;
    assert_eq!(
        oc_default
            .environment
            .get("OPENCODE_CONFIG_CONTENT")
            .map(String::as_str),
        Some(
            r#"{"permission":{"external_directory":"ask"},"default_agent":"build","agent":{"build":{"permission":{"external_directory":"ask"}}}}"#
        )
    );
    assert_antigravity_catalog_preset(presets)?;

    let gemini = presets.get("gemini").ok_or("gemini preset missing")?;
    for preset_name in ["default", "full"] {
        assert_eq!(
            gemini
                .descriptor
                .permissions
                .get(preset_name)
                .and_then(|p| p.environment.get("GEMINI_CLI_TRUST_WORKSPACE"))
                .map(String::as_str),
            Some("true"),
            "gemini {preset_name} must trust the registered workspace so MCP servers load"
        );
    }

    Ok(())
}

#[test]
fn acp_settings_resolves_custom_and_edited_locked_profiles_and_fails_closed() -> Check {
    let presets = catalog::presets()?;
    let opencode = presets.get("opencode").ok_or("opencode preset missing")?;
    let mut cfg = ConfigFile::default();
    cfg.harnesses
        .insert("opencode".into(), opencode.descriptor.clone());
    cfg.harnesses.insert(
        "goose".into(),
        presets.get("goose").ok_or("goose")?.descriptor.clone(),
    );
    cfg.profiles.insert(
        "review".into(),
        Profile {
            preset: Some(Preset::Locked),
            sandbox: Sandbox::ReadOnly,
            ..Default::default()
        },
    );
    let review = cfg.acp_settings(Some("opencode"), "review")?;
    assert_eq!(
        review
            .values
            .get("OPENCODE_CONFIG_CONTENT")
            .map(String::as_str),
        Some(
            r#"{"permission":{"*":"ask","stateengine_stateengine_*":"allow"},"default_agent":"build","agent":{"build":{"permission":{"*":"ask","stateengine_stateengine_*":"allow"}}}}"#
        ),
        "custom locked profile must inherit opencode locked env"
    );
    assert!(
        cfg.acp_settings(Some("goose"), "review").is_err(),
        "custom locked profile must fail closed on unverified harness"
    );
    let missing_err = cfg
        .acp_settings(Some("opencode"), "no-such-profile")
        .err()
        .ok_or("unknown profile must report profile error")?
        .body
        .message();
    assert!(
        !missing_err.contains("has no mapping"),
        "missing profile must not be masked as missing harness mapping: {missing_err}"
    );

    // Editing [profiles.default] to read-only must use locked (not default) and fail closed on goose.
    cfg.profiles.insert(
        "default".into(),
        Profile {
            sandbox: Sandbox::ReadOnly,
            ..Default::default()
        },
    );
    let locked_default = cfg.acp_settings(Some("opencode"), "default")?;
    assert_eq!(
        locked_default
            .values
            .get("OPENCODE_CONFIG_CONTENT")
            .map(String::as_str),
        Some(
            r#"{"permission":{"*":"ask","stateengine_stateengine_*":"allow"},"default_agent":"build","agent":{"build":{"permission":{"*":"ask","stateengine_stateengine_*":"allow"}}}}"#
        )
    );
    assert!(cfg.acp_settings(Some("goose"), "default").is_err());

    let mut legacy = opencode.descriptor.clone();
    legacy.permissions.remove("locked");
    let mut legacy_cfg = ConfigFile::default();
    legacy_cfg.profiles.insert(
        "locked".into(),
        Profile {
            preset: Some(Preset::Locked),
            sandbox: Sandbox::ReadOnly,
            ..Default::default()
        },
    );
    legacy_cfg.harnesses.insert("opencode".into(), legacy);
    let err = legacy_cfg
        .acp_settings(Some("opencode"), "locked")
        .err()
        .ok_or("legacy descriptor without locked must fail closed")?
        .body
        .message();
    assert!(
        err.contains("[harnesses.opencode.permissions.locked]"),
        "unexpected error: {err}"
    );
    Ok(())
}

fn run_opencode_preset_launch(preset_name: &str) -> Check {
    let root = TempRoot::new(&format!("catalog-{preset_name}"))?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin_dir = root.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_opencode(&bin_dir)?;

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
        None,
    )?;

    let cfg_path = home.join("config.toml");
    let before = fs::read_to_string(&cfg_path)?;
    let after = before.replace(
        "\"OPENCODE_CONFIG_DIR\"",
        "\"OPENCODE_CONFIG_DIR\", \"TEST_OPENCODE_ENV_DUMP\"",
    );
    assert_ne!(
        before, after,
        "config.toml must include OPENCODE_CONFIG_DIR"
    );
    fs::write(&cfg_path, after)?;

    let _up = run_se_json_with_path(
        &home,
        &repo,
        &bin_dir,
        &["up"],
        Some(("TEST_OPENCODE_ENV_DUMP", &dump)),
    )?;
    let _launch = run_se_json_with_path(
        &home,
        &repo,
        &bin_dir,
        &["launch", "main", "--detach"],
        None,
    )?;
    let observed: Value = serde_json::from_str(&wait_file(&dump, Duration::from_secs(15))?)?;
    if preset_name == "locked" {
        assert_eq!(observed["project_disable"], "1");
        assert_eq!(observed["disable_project"], "1");
        assert_eq!(
            observed["content"],
            r#"{"permission":{"*":"ask","stateengine_stateengine_*":"allow"},"default_agent":"build","agent":{"build":{"permission":{"*":"ask","stateengine_stateengine_*":"allow"}}}}"#
        );
    } else if preset_name == "default" {
        assert!(observed["project_disable"].is_null());
        assert!(observed["disable_project"].is_null());
        assert_eq!(
            observed["content"],
            r#"{"permission":{"external_directory":"ask"},"default_agent":"build","agent":{"build":{"permission":{"external_directory":"ask"}}}}"#
        );
        assert!(
            !before.contains("[profiles.protocol]"),
            "default home must keep default (on-request) instead of legacy approval=never protocol profile:
{before}"
        );
    } else {
        assert!(observed["project_disable"].is_null());
        assert!(observed["disable_project"].is_null());
        assert!(observed["content"].is_null());
    }
    let _down = run_se_json_with_path(&home, &repo, &bin_dir, &["down"], None)?;
    Ok(())
}

#[test]
fn init_with_catalog_harness_presets_and_fail_closed_locked() -> Check {
    for preset_name in ["locked", "default", "full"] {
        run_opencode_preset_launch(preset_name)?;
    }

    let root = TempRoot::new("goose-presets")?;
    let repo = root.path().join("repo");
    let bin_dir = root.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_bin(&bin_dir, "goose")?;

    let locked_home = root.path().join("home-locked");
    let (ok, out, err) = run_se_with_path(
        &locked_home,
        &repo,
        &bin_dir,
        &[
            "init",
            "--repo",
            &repo.display().to_string(),
            "--harness",
            "goose",
            "--preset",
            "locked",
        ],
        None,
    )?;
    assert!(!ok, "goose --preset locked must fail closed:\n{out}\n{err}");
    assert!(
        format!("{out}{err}").contains("[harnesses.goose.permissions.locked]"),
        "expected missing locked mapping error:\n{out}\n{err}"
    );

    let full_home = root.path().join("home-full");
    let _full = run_se_json_with_path(
        &full_home,
        &repo,
        &bin_dir,
        &[
            "init",
            "--repo",
            &repo.display().to_string(),
            "--harness",
            "goose",
            "--preset",
            "full",
        ],
        None,
    )?;
    Ok(())
}

#[test]
fn custom_locked_profile_via_setup_keeps_opencode_lock_and_harness_add_refuses_locked() -> Check {
    let root = TempRoot::new("b2-custom-locked")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin_dir = root.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_opencode(&bin_dir)?;
    let custom_bin = install_fake_bin(&bin_dir, "custom-acp")?;

    let _init = run_se_json_with_path(
        &home,
        &repo,
        &bin_dir,
        &["init", "--repo", &repo.display().to_string()],
        None,
    )?;
    let cfg_path = home.join("config.toml");
    let mut cfg = fs::read_to_string(&cfg_path)?;
    cfg.push_str("\n[profiles.review]\npreset = \"locked\"\nsandbox = \"read-only\"\n");
    fs::write(&cfg_path, cfg)?;

    // Adding an unverified custom harness must not auto-map locked.
    let _add = run_se_json_with_path(
        &home,
        &repo,
        &bin_dir,
        &[
            "harness",
            "add",
            "custom-acp",
            "--command",
            &custom_bin.display().to_string(),
        ],
        None,
    )?;
    let _custom_agent = run_se_json_with_path(
        &home,
        &repo,
        &bin_dir,
        &[
            "agent",
            "add",
            "c1",
            "--harness",
            "custom-acp",
            "--profile",
            "locked",
        ],
        None,
    )?;

    // Real setup path for uninitialized opencode with custom locked profile `review`.
    let dump = root.path().join("review_env.txt");
    let _oc_agent = run_se_json_with_path(
        &home,
        &repo,
        &bin_dir,
        &[
            "agent",
            "add",
            "rev",
            "--harness",
            "opencode",
            "--profile",
            "review",
        ],
        None,
    )?;
    let before = fs::read_to_string(&cfg_path)?;
    let after = before.replace(
        "\"OPENCODE_CONFIG_DIR\"",
        "\"OPENCODE_CONFIG_DIR\", \"TEST_OPENCODE_ENV_DUMP\"",
    );
    assert_ne!(before, after, "config.toml must include opencode entry");
    fs::write(&cfg_path, after)?;

    let _up = run_se_json_with_path(
        &home,
        &repo,
        &bin_dir,
        &["up"],
        Some(("TEST_OPENCODE_ENV_DUMP", &dump)),
    )?;
    let (ok_custom, out_c, err_c) =
        run_se_with_path(&home, &repo, &bin_dir, &["launch", "c1", "--detach"], None)?;
    assert!(
        !ok_custom,
        "custom-acp locked must fail closed:\n{out_c}\n{err_c}"
    );
    assert!(
        format!("{out_c}{err_c}").contains("[harnesses.custom-acp.permissions.locked]"),
        "unexpected custom-acp error:\n{out_c}\n{err_c}"
    );

    let _launch =
        run_se_json_with_path(&home, &repo, &bin_dir, &["launch", "rev", "--detach"], None)?;
    let rev_env: Value = serde_json::from_str(&wait_file(&dump, Duration::from_secs(15))?)?;
    assert_eq!(rev_env["project_disable"], "1");
    assert_eq!(rev_env["disable_project"], "1");
    assert_eq!(
        rev_env["content"],
        r#"{"permission":{"*":"ask","stateengine_stateengine_*":"allow"},"default_agent":"build","agent":{"build":{"permission":{"*":"ask","stateengine_stateengine_*":"allow"}}}}"#
    );
    let _down = run_se_json_with_path(&home, &repo, &bin_dir, &["down"], None)?;
    Ok(())
}

fn add_agent_expect_profile(
    home: &Path,
    repo: &Path,
    bin_dir: &Path,
    agent: &str,
    harness: &str,
    expected: &str,
) -> Check {
    let added = run_se_json_with_path(
        home,
        repo,
        bin_dir,
        &["agent", "add", agent, "--harness", harness],
        None,
    )?;
    assert_eq!(added["agent"]["profile"], expected);
    let key = format!("agent.{agent}.profile");
    let prof = run_se_json_with_path(home, repo, bin_dir, &["config", "get", &key], None)?;
    assert_eq!(prof["value"]["value"], expected);
    Ok(())
}

#[test]
fn init_preset_locked_carries_over_to_later_opencode_and_fails_closed_on_goose() -> Check {
    let root = TempRoot::new("locked-carryover")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let bin_dir = root.path().join("bin");
    fs::create_dir_all(&repo)?;
    install_fake_opencode(&bin_dir)?;
    install_fake_bin(&bin_dir, "goose")?;

    let _init = run_se_json_with_path(
        &home,
        &repo,
        &bin_dir,
        &[
            "init",
            "--repo",
            &repo.display().to_string(),
            "--provider",
            "claude",
            "--preset",
            "locked",
        ],
        None,
    )?;

    let dump = root.path().join("oc_carryover.txt");
    for (agent, harness) in [("oc-later", "opencode"), ("goose-later", "goose")] {
        add_agent_expect_profile(&home, &repo, &bin_dir, agent, harness, "locked")?;
    }

    let cfg_path = home.join("config.toml");
    let before = fs::read_to_string(&cfg_path)?;
    assert!(
        !before.contains("[profiles.protocol]"),
        "locked home must not create a default protocol profile:\n{before}"
    );
    let after = before.replace(
        "\"OPENCODE_CONFIG_DIR\"",
        "\"OPENCODE_CONFIG_DIR\", \"TEST_OPENCODE_ENV_DUMP\"",
    );
    assert_ne!(before, after, "config.toml must include opencode entry");
    fs::write(&cfg_path, after)?;

    let _up = run_se_json_with_path(
        &home,
        &repo,
        &bin_dir,
        &["up"],
        Some(("TEST_OPENCODE_ENV_DUMP", &dump)),
    )?;
    let _launch = run_se_json_with_path(
        &home,
        &repo,
        &bin_dir,
        &["launch", "oc-later", "--detach"],
        None,
    )?;
    let observed: Value = serde_json::from_str(&wait_file(&dump, Duration::from_secs(15))?)?;
    assert_eq!(observed["project_disable"], "1");
    assert_eq!(observed["disable_project"], "1");
    assert_eq!(
        observed["content"],
        r#"{"permission":{"*":"ask","stateengine_stateengine_*":"allow"},"default_agent":"build","agent":{"build":{"permission":{"*":"ask","stateengine_stateengine_*":"allow"}}}}"#
    );

    let (ok_g, out_g, err_g) = run_se_with_path(
        &home,
        &repo,
        &bin_dir,
        &["launch", "goose-later", "--detach"],
        None,
    )?;
    assert!(
        !ok_g,
        "goose-later in locked home must fail closed:\n{out_g}\n{err_g}"
    );
    assert!(
        format!("{out_g}{err_g}").contains("[harnesses.goose.permissions.locked]"),
        "unexpected goose-later error:\n{out_g}\n{err_g}"
    );

    add_agent_expect_profile(&home, &repo, &bin_dir, "oc-live", "opencode", "locked")?;

    let _down = run_se_json_with_path(&home, &repo, &bin_dir, &["down"], None)?;
    Ok(())
}

fn assert_antigravity_catalog_preset(
    presets: &std::collections::BTreeMap<String, catalog::Preset>,
) -> Check {
    let antigravity = presets
        .get("antigravity")
        .ok_or("antigravity preset missing")?;
    assert_eq!(antigravity.descriptor.command, "agy");
    assert_eq!(antigravity.descriptor.arguments, vec!["acp"]);
    assert!(
        antigravity
            .descriptor
            .environment
            .iter()
            .any(|v| v == "GOOGLE_APPLICATION_CREDENTIALS"),
        "antigravity must forward GOOGLE_APPLICATION_CREDENTIALS"
    );
    assert!(
        !antigravity.descriptor.permissions.contains_key("locked"),
        "antigravity must remain fail-closed without locked until hooks/plugins/tmp writes can be disabled"
    );
    let ag_default = antigravity
        .descriptor
        .permissions
        .get("default")
        .ok_or("antigravity default")?;
    assert_eq!(
        ag_default.arguments,
        vec!["--cli_dir_name", "stateengine-default"]
    );
    assert_eq!(ag_default.mode, "default");
    let ag_full = antigravity
        .descriptor
        .permissions
        .get("full")
        .ok_or("antigravity full")?;
    assert!(ag_full.arguments.is_empty());
    assert!(ag_full.mode.is_empty());
    Ok(())
}
