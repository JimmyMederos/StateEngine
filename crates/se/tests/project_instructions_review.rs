//! Real CLI, host and MCP judge for private per-project instructions:
//! launch refusal, launched and external seat delivery, Chief of Staff exclusion.
#![cfg(target_os = "linux")]

#[test]
fn project_instructions_reach_every_repository_seat_and_refuse_unreadable_files()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::DirBuilderExt;
    // A fresh, owner-only root: `create` refuses one that already exists.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let parent =
        std::env::temp_dir().join(format!("se-instructions-{}-{nonce}", std::process::id()));
    std::fs::DirBuilder::new().mode(0o700).create(&parent)?;
    let root = parent.join("output");
    let output = std::process::Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/judges/project_instructions.py"
        ))
        .arg("--se")
        .arg(env!("CARGO_BIN_EXE_se"))
        .arg("--output")
        .arg(&root)
        .output()?;
    assert!(
        output.status.success(),
        "retained project instructions fixture {}: {} {}",
        root.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::remove_dir_all(&parent)?;
    Ok(())
}
