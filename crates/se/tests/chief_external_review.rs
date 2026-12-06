//! Real CLI, host and MCP judge for the Chief of Staff and external seats:
//! tool discovery, managed-tree claim refusal and host-crash recovery.
#![cfg(target_os = "linux")]

#[test]
fn chief_and_external_seats_survive_discovery_claims_and_host_crash()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::DirBuilderExt;
    // A fresh, owner-only root: `create` refuses one that already exists.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let parent = std::env::temp_dir().join(format!("se-chief-{}-{nonce}", std::process::id()));
    std::fs::DirBuilder::new().mode(0o700).create(&parent)?;
    let root = parent.join("output");
    let output = std::process::Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/judges/chief_external.py"
        ))
        .arg("--se")
        .arg(env!("CARGO_BIN_EXE_se"))
        .arg("--output")
        .arg(&root)
        .output()?;
    assert!(
        output.status.success(),
        "retained Chief of Staff fixture {}: {} {}",
        root.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::remove_dir_all(&parent)?;
    Ok(())
}
