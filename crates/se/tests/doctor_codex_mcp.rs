//! Real-binary verification for `se doctor`'s `provider.codex_mcp` check.
#![cfg(target_os = "linux")]

#[path = "../../test-support/provider_home.rs"]
mod provider_home;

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

fn doctor_codex_check(
    home: &Path,
    repo: &Path,
    codex_home: &Path,
    extra_bin: &Path,
) -> Result<Value, Box<dyn std::error::Error>> {
    let out = Command::new(env!("CARGO_BIN_EXE_se"))
        .current_dir(repo)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env("CODEX_HOME", codex_home)
        .env("PATH", extra_bin)
        .args(["--home", &home.display().to_string(), "--json", "doctor"])
        .output()?;
    let body: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        format!(
            "doctor JSON parse failed ({e}): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })?;
    let checks = body["checks"].as_array().ok_or("doctor checks missing")?;
    let row = checks
        .iter()
        .find(|c| c["id"] == "provider.codex_mcp")
        .ok_or_else(|| format!("missing provider.codex_mcp check: {body}"))?;
    Ok(row.clone())
}

struct Fixture {
    root: TempRoot,
    home: PathBuf,
    repo: PathBuf,
    codex_home: PathBuf,
    empty_bin: PathBuf,
}

fn setup_fixture(label: &str) -> Result<Fixture, Box<dyn std::error::Error>> {
    let root = TempRoot::new(label)?;
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    let codex_home = root.path().join("codex-home");
    let empty_bin = root.path().join("empty-bin");
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(&codex_home)?;
    fs::create_dir_all(&empty_bin)?;

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    provider_home::for_state(&mut cmd, &home);
    let init = cmd
        .current_dir(&repo)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env("CODEX_HOME", &codex_home)
        .args([
            "--home",
            &home.display().to_string(),
            "init",
            "--name",
            "demo",
            "--json",
        ])
        .output()?;
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let config_toml = codex_home.join("config.toml");
    if config_toml.exists() {
        fs::remove_file(&config_toml)?;
    }
    Ok(Fixture {
        root,
        home,
        repo,
        codex_home,
        empty_bin,
    })
}

#[test]
fn doctor_codex_mcp_rejects_absent_unrelated_malformed_and_broken_toml() -> Check {
    let Fixture {
        root: _root,
        home,
        repo,
        codex_home,
        empty_bin,
    } = setup_fixture("doctor-codex-absent")?;
    let config_toml = codex_home.join("config.toml");

    // 1. Missing config.toml -> NOT ok.
    let missing = doctor_codex_check(&home, &repo, &codex_home, &empty_bin)?;
    assert_ne!(
        missing["state"], "ok",
        "missing config must not be ok: {missing}"
    );
    assert_eq!(missing["state"], "not-applicable", "{missing}");
    assert!(
        missing["observed"]
            .as_str()
            .is_some_and(|s| s.contains("No Codex configuration file exists")),
        "{missing}"
    );

    // 2. Unrelated TOML (no [mcp_servers.stateengine]) -> warning, NEVER ok!
    fs::write(&config_toml, "model = \"gpt-5.3-codex\"\n")?;
    let no_entry = doctor_codex_check(&home, &repo, &codex_home, &empty_bin)?;
    assert_eq!(
        no_entry["state"], "warning",
        "unrelated TOML must not be ok: {no_entry}"
    );
    assert!(
        no_entry["observed"]
            .as_str()
            .is_some_and(|s| s.contains("no `[mcp_servers.stateengine]` entry")),
        "{no_entry}"
    );
    let fix_text = no_entry["fix"]["text"]
        .as_str()
        .ok_or("missing codex fix text")?;
    assert!(
        fix_text.contains("se --home ")
            && fix_text.contains("init --harness codex")
            && fix_text.contains("codex mcp add stateengine -- se --home "),
        "non-default home must appear in both Codex registration commands: {fix_text}"
    );

    // 3. Malformed TOML -> unmeasured (NOT collapsed to absent or ok!).
    fs::write(&config_toml, "[mcp_servers.stateengine\ncommand = \n")?;
    let broken_toml = doctor_codex_check(&home, &repo, &codex_home, &empty_bin)?;
    assert_eq!(broken_toml["state"], "unmeasured", "{broken_toml}");
    assert!(
        broken_toml["observed"]
            .as_str()
            .is_some_and(|s| s.contains("invalid TOML") || s.contains("could not be read")),
        "{broken_toml}"
    );

    // 4. Malformed [mcp_servers.stateengine] -> failed.
    fs::write(
        &config_toml,
        "[mcp_servers.stateengine]\nargs = [\"mcp\"]\n",
    )?;
    let malformed_entry = doctor_codex_check(&home, &repo, &codex_home, &empty_bin)?;
    assert_eq!(malformed_entry["state"], "failed", "{malformed_entry}");
    Ok(())
}

#[test]
fn doctor_codex_mcp_distinguishes_wrong_stale_and_valid_homes() -> Check {
    let Fixture {
        root,
        home,
        repo,
        codex_home,
        empty_bin,
    } = setup_fixture("doctor-codex-homes")?;
    let config_toml = codex_home.join("config.toml");
    let other_home = root.path().join("other-home");
    fs::create_dir_all(&other_home)?;

    let runnable_se = root.path().join("fake-se");
    fs::write(&runnable_se, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&runnable_se, fs::Permissions::from_mode(0o755))?;
    let entry_for = |target: &Path| {
        format!(
            "[mcp_servers.stateengine]\ncommand = {:?}\nargs = [\"--home\", {:?}, \"mcp\"]\n",
            runnable_se.display().to_string(),
            target.display().to_string()
        )
    };

    // Wrong existing --home -> warning (NOT ok!).
    fs::write(&config_toml, entry_for(&other_home))?;
    let wrong_home = doctor_codex_check(&home, &repo, &codex_home, &empty_bin)?;
    assert_eq!(
        wrong_home["state"], "warning",
        "wrong home must not be ok: {wrong_home}"
    );
    assert!(
        wrong_home["observed"]
            .as_str()
            .is_some_and(|s| s.contains("not this home")),
        "{wrong_home}"
    );

    // Stale missing --home -> failed.
    fs::write(&config_toml, entry_for(&root.path().join("deleted-home")))?;
    let stale_home = doctor_codex_check(&home, &repo, &codex_home, &empty_bin)?;
    assert_eq!(stale_home["state"], "failed", "{stale_home}");

    // Valid [mcp_servers.stateengine] targeting this home -> ok!
    fs::write(&config_toml, entry_for(&home))?;
    let valid = doctor_codex_check(&home, &repo, &codex_home, &empty_bin)?;
    assert_eq!(valid["state"], "ok", "valid entry should be ok: {valid}");
    assert!(
        valid["observed"]
            .as_str()
            .is_some_and(|s| s.contains("configures `[mcp_servers.stateengine]`")),
        "{valid}"
    );
    Ok(())
}
