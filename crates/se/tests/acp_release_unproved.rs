//! An owner can release an ACP agent whose stop stays unproved mid-prompt.
#![cfg(target_os = "linux")]
#[path = "../../test-support/directory.rs"]
mod directory;

#[test]
fn acp_release_settles_an_interrupted_prompt_and_can_repeat()
-> Result<(), Box<dyn std::error::Error>> {
    let root = directory::private_directory()?;
    let output = std::process::Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/judges/acp_release.py"
        ))
        .args(["--se", env!("CARGO_BIN_EXE_se"), "--output"])
        .arg(root.join("output"))
        .output()?;
    assert!(
        output.status.success(),
        "retained {}: {}{}",
        root.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
