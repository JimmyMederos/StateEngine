//! Public CLI verification that a StateEngine home's managed Codex app-server
//! is isolated from both an external Codex app-server serving CODEX_HOME's
//! default socket and another StateEngine home sharing the same CODEX_HOME.
//! No provider account, real model turn or network access is exercised.
#![cfg(target_os = "linux")]
use std::{path::PathBuf, process::Command};
#[path = "../../test-support/directory.rs"]
mod directory;

#[test]
fn codex_server_isolates_from_external_server_and_second_state_home()
-> Result<(), Box<dyn std::error::Error>> {
    let home = directory::private_case_directory()?;
    let root = home.join("run");
    let script =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/judges/codex_home_isolation_cli.py");
    let output = Command::new("python3")
        .arg(script)
        .args(["--se", env!("CARGO_BIN_EXE_se"), "--output"])
        .arg(&root)
        .output()?;
    assert!(
        output.status.success(),
        "public CLI Codex home-isolation verification failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    home.finish(Ok(()))
}
