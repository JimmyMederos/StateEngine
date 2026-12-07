//! The native observation must enforce its index guard before handing a
//! configured Git worktree to the command-line observer.
use se_repository::{Read, observe};
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

const CHILD_REPO: &str = "SE_TEST_V4_FALLBACK_REPO";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(root: &Path, args: &[&str]) -> Result<String, Box<dyn Error>> {
    let mut git = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.as_encoded_bytes().starts_with(b"GIT_") {
            git.env_remove(key);
        }
    }
    let output = git.arg("-C").arg(root).args(args).output()?;
    if !output.status.success() {
        return Err(String::from_utf8(output.stderr)?.into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

#[test]
fn configured_git_fallback_refuses_an_invalid_v4_index() -> Result<(), Box<dyn Error>> {
    if let Some(path) = std::env::var_os(CHILD_REPO) {
        let repo = PathBuf::from(path);
        let deadline = || Instant::now() + Duration::from_secs(5);
        assert!(matches!(observe(&repo, deadline()), Read::Fallback(_)));

        // The linked worktree's index belongs to its own Git directory.
        let gitdir = fs::read_to_string(repo.join(".git"))?;
        let index = repo
            .join(
                gitdir
                    .trim()
                    .strip_prefix("gitdir: ")
                    .ok_or("missing gitdir")?,
            )
            .join("index");
        let bytes = fs::read(&index)?;
        assert!(bytes.starts_with(b"DIRC\0\0\0\x04"));
        fs::write(&index, &bytes[..8])?;
        assert!(
            matches!(observe(&repo, deadline()), Read::Unreadable(reason) if reason.contains("index v4"))
        );
        return Ok(());
    }

    let mut nonce = [0; 8];
    se_proc::fill_entropy(&mut nonce)?;
    let scratch = Scratch(
        std::env::temp_dir().join(format!("se-v4-fallback-{:016x}", u64::from_le_bytes(nonce))),
    );
    fs::create_dir(&scratch.0)?;
    git(&scratch.0, &["init", "-q"])?;
    fs::write(scratch.0.join("file.txt"), "fixture\n")?;
    git(&scratch.0, &["add", "file.txt"])?;
    git(
        &scratch.0,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "fixture",
        ],
    )?;
    git(
        &scratch.0,
        &["worktree", "add", "--detach", "linked", "HEAD"],
    )?;
    let linked = scratch.0.join("linked");
    git(&linked, &["update-index", "--index-version=4"])?;
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "configured_git_fallback_refuses_an_invalid_v4_index",
        ])
        .env(CHILD_REPO, linked)
        .env("GIT_CONFIG_COUNT", "0")
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    Ok(())
}
