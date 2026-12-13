//! Unit/integration coverage for `codex_transport::observe_in` user-entry status classification.
#![cfg(feature = "listener")]

use se_host::provider_mcp::codex_transport::{self, Severity, UserEntryStatus};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

type Check = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);
impl TempDir {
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
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn codex_transport_distinguishes_absent_no_entry_malformed_unreadable_and_present() -> Check {
    let root = TempDir::new("codex-transport")?;
    let codex_home = root.path().join("codex");
    let project = root.path().join("project");
    let state_home = root.path().join("se-home");
    fs::create_dir_all(&codex_home)?;
    fs::create_dir_all(&project)?;
    fs::create_dir_all(&state_home)?;
    let cfg = codex_home.join("config.toml");

    let absent = codex_transport::observe_in(&codex_home, &project);
    assert_eq!(
        absent.user_status(),
        UserEntryStatus::Absent { path: cfg.clone() }
    );
    assert!(absent.findings().is_empty());

    fs::write(&cfg, "model = \"gpt-5.3-codex\"\n")?;
    let no_entry = codex_transport::observe_in(&codex_home, &project);
    assert_eq!(
        no_entry.user_status(),
        UserEntryStatus::NoEntry { path: cfg.clone() }
    );
    assert!(no_entry.findings().is_empty());

    fs::write(&cfg, "[mcp_servers.stateengine\ncommand = \n")?;
    let unreadable = codex_transport::observe_in(&codex_home, &project);
    assert!(
        matches!(unreadable.user_status(), UserEntryStatus::Unreadable { ref path, .. } if path == &cfg),
        "{:?}",
        unreadable.user_status()
    );
    assert!(
        unreadable
            .findings()
            .iter()
            .any(|f| f.severity == Severity::UnreadableUser)
    );

    fs::write(&cfg, "mcp_servers = \"broken\"\n")?;
    let malformed = codex_transport::observe_in(&codex_home, &project);
    assert!(
        matches!(malformed.user_status(), UserEntryStatus::Malformed { ref path, .. } if path == &cfg),
        "{:?}",
        malformed.user_status()
    );
    assert!(
        malformed
            .findings()
            .iter()
            .any(|f| f.severity == Severity::Blocking)
    );

    let cmd = std::env::current_exe()?;
    let toml_entry = format!(
        "[mcp_servers.stateengine]\ncommand = {:?}\nargs = [\"--home\", {:?}, \"mcp\"]\n",
        cmd.display().to_string(),
        state_home.display().to_string()
    );
    fs::write(&cfg, toml_entry)?;
    let present = codex_transport::observe_in(&codex_home, &project);
    assert_eq!(
        present.user_status(),
        UserEntryStatus::Present {
            path: cfg.clone(),
            home: Some(state_home.clone()),
        }
    );
    assert!(present.findings().is_empty(), "{:?}", present.findings());

    let env_entry = format!(
        "[mcp_servers.stateengine]\ncommand = {:?}\nargs = [\"mcp\"]\n\n[mcp_servers.stateengine.env]\nSE_HOME = {:?}\n",
        cmd.display().to_string(),
        state_home.display().to_string()
    );
    fs::write(&cfg, env_entry)?;
    let present_env = codex_transport::observe_in(&codex_home, &project);
    assert_eq!(
        present_env.user_status(),
        UserEntryStatus::Present {
            path: cfg,
            home: Some(state_home),
        }
    );
    assert!(
        present_env.findings().is_empty(),
        "{:?}",
        present_env.findings()
    );
    Ok(())
}
