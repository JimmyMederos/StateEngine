//! Real CLI and host judge for seat routing: `--as` the Chief of Staff from
//! inside a repository, `se external list` there, a seat wait longer than the
//! ordinary call budget, and (with the `remote` feature) a watch resumed after
//! one of its agents retired.
#![cfg(target_os = "linux")]
#[path = "../../test-support/directory.rs"]
mod directory;

#[test]
fn seats_route_to_their_home_and_waits_outlive_the_call_budget()
-> Result<(), Box<dyn std::error::Error>> {
    let parent = directory::private_directory()?;
    let root = parent.join("output");
    let mut judge = std::process::Command::new("python3");
    judge
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/judges/seat_routing.py"
        ))
        .arg("--se")
        .arg(env!("CARGO_BIN_EXE_se"))
        .arg("--output")
        .arg(&root);
    if cfg!(feature = "remote") {
        judge.arg("--remote");
    }
    let output = judge.output()?;
    assert!(
        output.status.success(),
        "retained seat routing fixture {}: {} {}",
        root.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
