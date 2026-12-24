//! Real-binary verification for `se init` root Python test detection and
//! re-running `se init --preset <locked|default|full>` in both direct and
//! live-host modes.
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use serde_json::Value;
use std::{
    fs,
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
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
        cmd.args(["--home", &self.0.join("home").display().to_string(), "down"]);
        provider_home::isolate(&mut cmd, &self.0);
        let _ = cmd.output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_se(
    root: &Path,
    home: &Path,
    cwd: &Path,
    args: &[&str],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.current_dir(cwd)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .arg("--home")
        .arg(home)
        .args(args);
    provider_home::isolate(&mut cmd, root);
    #[cfg(windows)]
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", system_root);
    }
    let out = cmd.output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn run_se_ok(
    root: &Path,
    home: &Path,
    cwd: &Path,
    args: &[&str],
) -> Result<String, Box<dyn std::error::Error>> {
    let (ok, stdout, stderr) = run_se(root, home, cwd, args)?;
    if !ok {
        return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
    }
    Ok(stdout)
}

fn saved_agent_profile(
    root: &Path,
    home: &Path,
    cwd: &Path,
    agent: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let key = format!("agent.{agent}.profile");
    let stdout = run_se_ok(root, home, cwd, &["config", "get", &key, "--json"])?;
    let json: Value = serde_json::from_str(&stdout)?;
    Ok(json["value"]["value"]
        .as_str()
        .ok_or("missing agent profile value")?
        .to_owned())
}

fn saved_profile(
    root: &Path,
    home: &Path,
    cwd: &Path,
) -> Result<String, Box<dyn std::error::Error>> {
    saved_agent_profile(root, home, cwd, "main")
}

#[test]
fn direct_reinit_updates_preset_and_detects_root_python_tests() -> Check {
    let root = TempRoot::new("init-preset-direct")?;
    let home = root.path().join("home");
    let repo = root.path().join("pyrepo");
    fs::create_dir_all(&repo)?;
    fs::write(
        repo.join("test_cart.py"),
        "def test_add(): assert 1 + 1 == 2\n",
    )?;

    let initial = run_se_ok(root.path(), &home, &repo, &["init", "--provider", "claude"])?;
    assert!(initial.contains("Preset full:"), "initial={initial}");
    assert!(
        initial.contains("full-access mode"),
        "expected full-access mode note in {initial}"
    );
    assert!(
        !initial.contains("on-request"),
        "headless init must never print on-request in {initial}"
    );
    assert_eq!(saved_profile(root.path(), &home, &repo)?, "full");

    let to_default = run_se_ok(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "claude", "--preset", "default"],
    )?;
    assert!(
        to_default.contains("Preset default:"),
        "to_default={to_default}"
    );
    assert!(
        to_default.contains("workspace-write OS sandbox")
            && to_default.contains("se approve / se deny"),
        "expected honest default preset note in {to_default}"
    );
    assert!(
        to_default.contains("updated main permission profile to default"),
        "to_default={to_default}"
    );
    assert_eq!(saved_profile(root.path(), &home, &repo)?, "default");

    let to_full = run_se_ok(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "claude", "--preset", "full"],
    )?;
    assert!(to_full.contains("Preset full:"), "to_full={to_full}");
    assert!(
        to_full.contains("updated main permission profile to full"),
        "to_full={to_full}"
    );
    assert_eq!(saved_profile(root.path(), &home, &repo)?, "full");

    // Plain re-init without --preset keeps the saved full profile.
    let kept = run_se_ok(root.path(), &home, &repo, &["init", "--provider", "claude"])?;
    assert!(kept.contains("Preset full:"), "kept={kept}");
    assert_eq!(saved_profile(root.path(), &home, &repo)?, "full");

    // Provider mismatch refuses without mutating the saved profile.
    let (ok, _, _) = run_se(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "codex", "--preset", "locked"],
    )?;
    assert!(!ok, "provider mismatch must refuse");
    assert_eq!(saved_profile(root.path(), &home, &repo)?, "full");
    run_se_ok(
        root.path(),
        &home,
        &repo,
        &["agent", "add", "after-refused", "--provider", "claude"],
    )?;
    assert_eq!(
        saved_agent_profile(root.path(), &home, &repo, "after-refused")?,
        "full"
    );

    verify_direct_locked_and_default_transitions(root.path(), &home, &repo)?;
    Ok(())
}

#[test]
fn init_creates_all_builtin_profiles_for_owner_even_under_max_preset() -> Check {
    // Plain `se init` creates locked, default, and full so `config set` works immediately.
    let root = TempRoot::new("init-all-builtins")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;
    run_se_ok(root.path(), &home, &repo, &["init", "--provider", "claude"])?;
    let cfg: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(home.join("config.toml"))?)?;
    for name in ["locked", "default", "full"] {
        assert!(
            cfg.profiles.contains_key(name),
            "plain init missing [profiles.{name}]"
        );
    }
    run_se_ok(
        root.path(),
        &home,
        &repo,
        &["agent", "add", "worker", "--provider", "claude"],
    )?;
    for target in ["locked", "default", "full"] {
        run_se_ok(
            root.path(),
            &home,
            &repo,
            &["config", "set", "agent.worker.profile", target],
        )?;
        assert_eq!(
            saved_agent_profile(root.path(), &home, &repo, "worker")?,
            target
        );
    }

    // `se init --preset default` also creates locked and full.
    // Use an isolated fixture root and repo so Claude's local MCP entry for `repo`
    // (registered to `home` above when `claude` is on PATH) does not collide with
    // the separate `home_def` init.
    let root_def = TempRoot::new("init-all-builtins-default")?;
    let home_def = root_def.path().join("home");
    let repo_def = root_def.path().join("repo");
    fs::create_dir_all(&repo_def)?;
    run_se_ok(
        root_def.path(),
        &home_def,
        &repo_def,
        &["init", "--provider", "claude", "--preset", "default"],
    )?;
    for target in ["locked", "full", "default"] {
        run_se_ok(
            root_def.path(),
            &home_def,
            &repo_def,
            &["config", "set", "agent.main.profile", target],
        )?;
        assert_eq!(
            saved_profile(root_def.path(), &home_def, &repo_def)?,
            target
        );
    }

    Ok(())
}

#[test]
fn init_under_max_preset_default_still_allows_owner_full_profile_and_preset() -> Check {
    // Even with [delegation].max_preset = "default" set before first init,
    // init creates all built-in profiles so the Owner stays uncapped for
    // `se agent add --profile full` and `se init --preset full`.
    let root = TempRoot::new("init-owner-full-under-max-preset")?;
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;
    se_proc::initialize_file_creation_owner()?;
    let home_cap = root.path().join("home-capped");
    let _protected = se_proc::NativeStateFiles::create(&home_cap)?;
    fs::write(
        home_cap.join("config.toml"),
        "version = 1\n\n[delegation]\nmax_preset = \"default\"\n",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            home_cap.join("config.toml"),
            fs::Permissions::from_mode(0o600),
        )?;
    }
    run_se_ok(
        root.path(),
        &home_cap,
        &repo,
        &["init", "--provider", "claude", "--preset", "default"],
    )?;
    let capped_cfg: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(home_cap.join("config.toml"))?)?;
    for name in ["locked", "default", "full"] {
        assert!(
            capped_cfg.profiles.contains_key(name),
            "init under max_preset=default must still create [profiles.{name}] for Owner use"
        );
    }
    assert_eq!(
        capped_cfg.delegation.max_preset,
        Some(se_config::config_policy::Preset::Default)
    );
    // Owner can add a full-profile agent and re-init with --preset full under max_preset=default.
    run_se_ok(
        root.path(),
        &home_cap,
        &repo,
        &[
            "agent",
            "add",
            "w",
            "--provider",
            "claude",
            "--profile",
            "full",
        ],
    )?;
    assert_eq!(
        saved_agent_profile(root.path(), &home_cap, &repo, "w")?,
        "full"
    );
    run_se_ok(
        root.path(),
        &home_cap,
        &repo,
        &["init", "--provider", "claude", "--preset", "full"],
    )?;
    assert_eq!(saved_profile(root.path(), &home_cap, &repo)?, "full");
    let after_full: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(home_cap.join("config.toml"))?)?;
    assert_eq!(
        after_full.delegation.max_preset,
        Some(se_config::config_policy::Preset::Default),
        "Owner init --preset full must preserve [delegation].max_preset"
    );
    Ok(())
}

fn verify_direct_locked_and_default_transitions(root: &Path, home: &Path, repo: &Path) -> Check {
    let to_locked = run_se_ok(
        root,
        home,
        repo,
        &["init", "--provider", "claude", "--preset", "locked"],
    )?;
    assert!(
        to_locked.contains("Preset locked:"),
        "to_locked={to_locked}"
    );
    assert!(
        to_locked.contains("after-refused: full"),
        "re-init --preset locked must warn about other saved agents left on full:\n{to_locked}"
    );
    assert_eq!(saved_profile(root, home, repo)?, "locked");
    for (name, provider) in [("claude-later", "claude"), ("codex-later", "codex")] {
        run_se_ok(
            root,
            home,
            repo,
            &["agent", "add", name, "--provider", provider],
        )?;
        assert_eq!(saved_agent_profile(root, home, repo, name)?, "locked");
    }
    let back_default = run_se_ok(
        root,
        home,
        repo,
        &["init", "--provider", "claude", "--preset", "default"],
    )?;
    assert!(
        back_default.contains("Preset default:"),
        "back_default={back_default}"
    );
    assert_eq!(saved_profile(root, home, repo)?, "default");
    run_se_ok(
        root,
        home,
        repo,
        &["agent", "add", "after-default", "--provider", "claude"],
    )?;
    assert_eq!(
        saved_agent_profile(root, home, repo, "after-default")?,
        "default"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn live_host_reinit_persists_and_applies_preset_without_restart() -> Check {
    let root = TempRoot::new("init-preset-live")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;

    let initial = run_se_ok(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "claude", "--preset", "default"],
    )?;
    assert!(initial.contains("Preset default:"), "initial={initial}");
    run_se_ok(root.path(), &home, &repo, &["up"])?;

    let to_full = run_se_ok(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "claude", "--preset", "full"],
    )?;
    assert!(to_full.contains("Preset full:"), "to_full={to_full}");
    assert_eq!(saved_profile(root.path(), &home, &repo)?, "full");

    let config_text = fs::read_to_string(home.join("config.toml"))?;
    assert!(
        config_text.contains("[profiles.full]"),
        "expected [profiles.full] in config.toml:\n{config_text}"
    );

    // Refused live re-init must not mutate config.toml provider defaults.
    let (ok_mismatch, _, _) = run_se(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "codex", "--preset", "locked"],
    )?;
    assert!(!ok_mismatch, "live provider mismatch must refuse");
    run_se_ok(
        root.path(),
        &home,
        &repo,
        &["agent", "add", "live-full", "--provider", "claude"],
    )?;
    assert_eq!(
        saved_agent_profile(root.path(), &home, &repo, "live-full")?,
        "full"
    );

    let to_locked = run_se_ok(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "claude", "--preset", "locked"],
    )?;
    assert!(
        to_locked.contains("Preset locked:"),
        "to_locked={to_locked}"
    );
    assert!(
        to_locked.contains("live-full: full"),
        "live re-init --preset locked must warn about other saved agents left on full:\n{to_locked}"
    );
    run_se_ok(
        root.path(),
        &home,
        &repo,
        &["agent", "add", "live-locked", "--provider", "claude"],
    )?;
    assert_eq!(
        saved_agent_profile(root.path(), &home, &repo, "live-locked")?,
        "locked"
    );

    let back_default = run_se_ok(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "claude", "--preset", "default"],
    )?;
    assert!(
        back_default.contains("Preset default:"),
        "back_default={back_default}"
    );
    assert_eq!(saved_profile(root.path(), &home, &repo)?, "default");
    run_se_ok(
        root.path(),
        &home,
        &repo,
        &["agent", "add", "live-default", "--provider", "claude"],
    )?;
    assert_eq!(
        saved_agent_profile(root.path(), &home, &repo, "live-default")?,
        "default"
    );

    run_se_ok(root.path(), &home, &repo, &["down"])?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn live_init_missing_harness_refuses_without_writing_preset_and_shorthands_stay_live() -> Check {
    let root = TempRoot::new("init-preset-atomic")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;

    run_se_ok(root.path(), &home, &repo, &["init", "--provider", "claude"])?;
    let cfg_path = home.join("config.toml");
    let mut parsed: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(&cfg_path)?)?;
    parsed.profiles.remove("locked");
    let mut cfg = toml::to_string_pretty(&parsed)?;
    cfg.push_str("\n[delegation]\nallow = [\"claude\"]\nremote_allow = [\"claude\"]\n");
    fs::write(&cfg_path, &cfg)?;

    // Start live host with an empty PATH so `opencode` is guaranteed missing.
    let mut up = Command::new(env!("CARGO_BIN_EXE_se"));
    up.current_dir(&repo)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env("PATH", "")
        .arg("--home")
        .arg(&home)
        .args(["up", "--json"]);
    provider_home::isolate(&mut up, root.path());
    let up_out = up.output()?;
    assert!(
        up_out.status.success(),
        "se up failed: {}",
        String::from_utf8_lossy(&up_out.stderr)
    );

    let repo2 = root.path().join("repo2");
    fs::create_dir_all(&repo2)?;
    let mut missing = Command::new(env!("CARGO_BIN_EXE_se"));
    missing
        .current_dir(&repo2)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env("PATH", "")
        .arg("--home")
        .arg(&home)
        .args(["init", "--harness", "opencode", "--preset", "locked"]);
    provider_home::isolate(&mut missing, root.path());
    let missing_out = missing.output()?;
    assert!(
        !missing_out.status.success(),
        "missing opencode executable must refuse on live host"
    );
    let after_refused = fs::read_to_string(&cfg_path)?;
    assert_eq!(
        after_refused, cfg,
        "refused live init must not mutate config.toml"
    );
    assert!(
        !after_refused.contains("[profiles.locked]"),
        "refused live init must not publish [profiles.locked]:\n{after_refused}"
    );
    let parsed_refused: se_config::config_policy::ConfigFile = toml::from_str(&after_refused)?;
    assert_eq!(
        parsed_refused
            .providers
            .get(se_config::config_policy::Provider::Claude)
            .profile,
        "full"
    );

    // Now switch the existing repo to locked on the live host and verify shorthand stays live.
    run_se_ok(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "claude", "--preset", "locked"],
    )?;
    let after_locked = fs::read_to_string(&cfg_path)?;
    let parsed_locked: se_config::config_policy::ConfigFile = toml::from_str(&after_locked)?;
    assert!(
        parsed_locked.delegation.is_allowed(
            se_config::config_policy::Provider::Claude,
            None,
            "locked"
        ),
        "shorthand allow = [\"claude\"] must resolve to locked after preset update:\n{after_locked}"
    );
    assert!(
        parsed_locked
            .delegation
            .require_remote_allowed(se_config::config_policy::Provider::Claude, None, "locked")
            .is_ok(),
        "shorthand remote_allow = [\"claude\"] must resolve to locked:\n{after_locked}"
    );

    run_se_ok(root.path(), &home, &repo, &["down"])?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn live_host_upgrades_legacy_non_bypass_full_profile_on_explicit_init() -> Check {
    let root = TempRoot::new("init-legacy-full-live")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;

    // Start from default, then simulate a pre-upgrade config with non-bypass [profiles.full]
    // and all provider defaults already pointing at "full".
    run_se_ok(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "claude", "--preset", "default"],
    )?;
    let cfg_path = home.join("config.toml");
    let mut cfg: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(&cfg_path)?)?;
    cfg.profiles.insert(
        "full".into(),
        se_config::config_policy::Profile {
            sandbox: se_config::config_policy::Sandbox::WorkspaceWrite,
            network: false,
            approval: None,
            bypass: false,
            git_write: false,
            preset: Some(se_config::config_policy::Preset::Full),
        },
    );
    cfg.providers.set_default_profile_for("full", None);
    fs::write(&cfg_path, toml::to_string_pretty(&cfg)?)?;
    run_se_ok(
        root.path(),
        &home,
        &repo,
        &["config", "set", "agent.main.profile", "full"],
    )?;

    let repo2 = root.path().join("repo2");
    fs::create_dir_all(&repo2)?;
    run_se_ok(
        root.path(),
        &home,
        &repo2,
        &["init", "--provider", "claude"],
    )?;

    run_se_ok(root.path(), &home, &repo, &["up"])?;
    let upgraded = run_se_ok(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "claude", "--preset", "full"],
    )?;
    assert!(upgraded.contains("full-access mode"), "upgraded={upgraded}");
    assert!(
        upgraded.contains("updated main permission profile to full"),
        "expected repo1 main resync: {upgraded}"
    );
    let after: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(&cfg_path)?)?;
    let full = after
        .profiles
        .get("full")
        .ok_or("missing [profiles.full]")?;
    assert!(
        full.bypass && full.network,
        "expected upgraded full bypass profile: {full:?}"
    );

    // Second project in the same home: config.toml is already upgraded (config_changed == false),
    // yet repo2's main still holds legacy WorkspaceWrite and must be resynced on explicit --preset full.
    let upgraded2 = run_se_ok(
        root.path(),
        &home,
        &repo2,
        &["init", "--provider", "claude", "--preset", "full"],
    )?;
    assert!(
        upgraded2.contains("updated main permission profile to full"),
        "expected repo2 main resync even when config.toml already upgraded: {upgraded2}"
    );
    let second_reinit = run_se_ok(
        root.path(),
        &home,
        &repo2,
        &["init", "--provider", "claude", "--preset", "full"],
    )?;
    assert!(
        !second_reinit.contains("updated main permission profile to full"),
        "already-synced main should not re-update on repeat init: {second_reinit}"
    );
    run_se_ok(root.path(), &home, &repo, &["down"])?;
    Ok(())
}

#[test]
fn plain_reinit_backfills_missing_builtin_profiles_without_changing_defaults() -> Check {
    let root = TempRoot::new("init-plain-backfill")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;

    run_se_ok(
        root.path(),
        &home,
        &repo,
        &["init", "--provider", "claude", "--preset", "default"],
    )?;
    let cfg_path = home.join("config.toml");
    let mut cfg: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(&cfg_path)?)?;
    cfg.profiles.remove("locked");
    cfg.profiles.remove("full");
    let mut raw = toml::to_string_pretty(&cfg)?;
    raw.push_str("\n[delegation]\nallow = [\"claude\"]\n");
    fs::write(&cfg_path, raw)?;

    // Plain `se init` adds missing built-ins without changing main, defaults, or delegation shorthands.
    run_se_ok(root.path(), &home, &repo, &["init", "--provider", "claude"])?;
    let after: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(&cfg_path)?)?;
    for name in ["locked", "default", "full"] {
        assert!(
            after.profiles.contains_key(name),
            "missing [profiles.{name}]"
        );
    }
    assert_eq!(saved_profile(root.path(), &home, &repo)?, "default");
    assert_eq!(
        after
            .providers
            .get(se_config::config_policy::Provider::Claude)
            .profile,
        "default"
    );
    assert!(
        after
            .delegation
            .is_allowed(se_config::config_policy::Provider::Claude, None, "default")
            && !after.delegation.is_allowed(
                se_config::config_policy::Provider::Claude,
                None,
                "full"
            ),
        "plain re-init must not widen delegation shorthand to full"
    );
    run_se_ok(
        root.path(),
        &home,
        &repo,
        &["config", "set", "agent.main.profile", "locked"],
    )?;
    assert_eq!(saved_profile(root.path(), &home, &repo)?, "locked");
    Ok(())
}

#[test]
fn init_provider_codex_writes_codex_as_launch_provider() -> Check {
    let root = TempRoot::new("init-provider-codex")?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&repo)?;

    run_se_ok(root.path(), &home, &repo, &["init", "--provider", "codex"])?;
    let cfg: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(home.join("config.toml"))?)?;
    assert_eq!(
        cfg.launch.provider,
        se_config::config_policy::Provider::Codex,
        "init --provider codex must write launch.provider = codex"
    );

    let listed_raw = run_se_ok(root.path(), &home, &repo, &["config", "list", "--json"])?;
    let listed: serde_json::Value = serde_json::from_str(&listed_raw)?;
    let launch_provider = listed["items"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["key"] == "launch.provider"))
        .and_then(|row| row["value"]["value"].as_str());
    assert_eq!(launch_provider, Some("codex"), "{listed}");

    let status_raw = run_se_ok(root.path(), &home, &repo, &["status", "--json"])?;
    let status: serde_json::Value = serde_json::from_str(&status_raw)?;
    assert_eq!(
        status["agents"]["items"][0]["provider"], "codex",
        "{status}"
    );

    let added_raw = run_se_ok(
        root.path(),
        &home,
        &repo,
        &["agent", "add", "helper", "--json"],
    )?;
    let added: serde_json::Value = serde_json::from_str(&added_raw)?;
    assert_eq!(added["agent"]["provider"], "codex", "{added}");

    run_se_ok(root.path(), &home, &repo, &["init"])?;
    let reread: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(home.join("config.toml"))?)?;
    assert_eq!(
        reread.launch.provider,
        se_config::config_policy::Provider::Codex
    );

    let home_default = root.path().join("home-default");
    run_se_ok(root.path(), &home_default, &repo, &["init"])?;
    let def_cfg: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(home_default.join("config.toml"))?)?;
    assert_eq!(
        def_cfg.launch.provider,
        se_config::config_policy::Provider::Claude
    );
    Ok(())
}

#[test]
fn init_provider_on_existing_home_preserves_launch_provider() -> Check {
    let root = TempRoot::new("init-provider-existing-home")?;
    let home = root.path().join("home");
    let repo1 = root.path().join("repo1");
    let repo2 = root.path().join("repo2");
    fs::create_dir_all(&repo1)?;
    fs::create_dir_all(&repo2)?;

    // Fresh home init with --provider codex sets launch.provider = "codex".
    run_se_ok(root.path(), &home, &repo1, &["init", "--provider", "codex"])?;
    let cfg1: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(home.join("config.toml"))?)?;
    assert_eq!(
        cfg1.launch.provider,
        se_config::config_policy::Provider::Codex
    );

    // Subsequent init of a second repo with --provider claude leaves launch.provider
    // untouched while creating repo2's agent with claude.
    run_se_ok(
        root.path(),
        &home,
        &repo2,
        &["init", "--provider", "claude"],
    )?;
    let cfg2: se_config::config_policy::ConfigFile =
        toml::from_str(&fs::read_to_string(home.join("config.toml"))?)?;
    assert_eq!(
        cfg2.launch.provider,
        se_config::config_policy::Provider::Codex,
        "subsequent init --provider claude must not flip existing home launch.provider"
    );
    let status2_raw = run_se_ok(root.path(), &home, &repo2, &["status", "--json"])?;
    let status2: serde_json::Value = serde_json::from_str(&status2_raw)?;
    assert_eq!(
        status2["agents"]["items"][0]["provider"], "claude",
        "repo2 main agent must still use requested --provider claude: {status2}"
    );

    #[cfg(target_os = "linux")]
    {
        let repo3 = root.path().join("repo3");
        fs::create_dir_all(&repo3)?;
        run_se_ok(root.path(), &home, &repo1, &["up"])?;
        run_se_ok(
            root.path(),
            &home,
            &repo3,
            &["init", "--provider", "claude"],
        )?;
        let cfg3: se_config::config_policy::ConfigFile =
            toml::from_str(&fs::read_to_string(home.join("config.toml"))?)?;
        assert_eq!(
            cfg3.launch.provider,
            se_config::config_policy::Provider::Codex,
            "live-host init --provider claude must not flip existing home launch.provider"
        );
        let status3_raw = run_se_ok(root.path(), &home, &repo3, &["status", "--json"])?;
        let status3: serde_json::Value = serde_json::from_str(&status3_raw)?;
        assert_eq!(
            status3["agents"]["items"][0]["provider"], "claude",
            "live-host repo3 main agent must still use requested --provider claude: {status3}"
        );
        run_se_ok(root.path(), &home, &repo1, &["down"])?;
    }
    Ok(())
}
