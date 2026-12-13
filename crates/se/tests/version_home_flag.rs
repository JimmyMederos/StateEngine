use std::process::Command;

#[test]
fn version_flag_accepts_home_without_touching_directory() -> Result<(), Box<dyn std::error::Error>>
{
    let root = std::env::temp_dir().join(format!("se-version-home-test-{}", uuid::Uuid::new_v4()));
    let absent_home = root.join("never-created-home");
    let binary = env!("CARGO_BIN_EXE_se");

    for args in [
        vec![
            "--home",
            absent_home.to_str().ok_or("non-utf8 path")?,
            "--version",
        ],
        vec!["--home", absent_home.to_str().ok_or("non-utf8 path")?, "-V"],
        vec![
            "--home",
            absent_home.to_str().ok_or("non-utf8 path")?,
            "--no-color",
            "--version",
        ],
        vec![
            "--version",
            "--home",
            absent_home.to_str().ok_or("non-utf8 path")?,
        ],
    ] {
        let output = Command::new(binary).args(&args).output()?;
        assert!(
            output.status.success(),
            "args={args:?} failed: status={:?}, stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout)?;
        assert!(
            stdout.starts_with("stateengine "),
            "args={args:?} unexpected stdout: {stdout:?}"
        );
        assert!(
            output.stderr.is_empty(),
            "args={args:?} unexpected stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !absent_home.try_exists()?,
            "args={args:?} unexpectedly created --home directory"
        );
    }

    let json_output = Command::new(binary)
        .args([
            "--home",
            absent_home.to_str().ok_or("non-utf8 path")?,
            "--json",
            "--version",
        ])
        .output()?;
    assert!(
        json_output.status.success(),
        "json version failed: stderr={}",
        String::from_utf8_lossy(&json_output.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&json_output.stdout)?;
    assert_eq!(parsed["schema"].as_str(), Some("se.version/v1"));
    assert!(parsed["version"].as_str().is_some_and(|v| !v.is_empty()));
    assert!(!absent_home.try_exists()?);
    Ok(())
}
