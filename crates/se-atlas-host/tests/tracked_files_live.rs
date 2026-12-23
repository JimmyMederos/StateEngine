//! A running index follows what Git tracks, not only what is on disk: files
//! enter and leave it with `git add` and `git rm`, and links with the folder.
mod support;

use se_atlas_host::service::Root;
use se_types::code::{RepoCoverage, SearchKind};
use std::{path::Path, process::Command, time::Instant};
use support::*;

fn git(repo: &Path, args: &[&str]) -> TestResult {
    let done = Command::new("git")
        .current_dir(repo)
        .args(["-c", "core.autocrlf=false"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .output()?;
    if done.status.success() {
        return Ok(());
    }
    Err(format!("git {args:?}: {}", String::from_utf8_lossy(&done.stderr)).into())
}

fn found(root: &Root, term: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let query = find_query(SearchKind::All, term, budget(20, 65_536)?, None)?;
    Ok(code_hit_paths(&present(
        root.find(&query, &DenyAllRecords)?.data,
    )?))
}

/// The outline of `path` as text.
#[cfg(unix)]
fn outlined(root: &Root, path: &str) -> Result<String, Box<dyn std::error::Error>> {
    let answer = root.outline(&outline_query(path)?, &DenyAllRecords)?;
    let surface = se_atlas::render::Surface::Cli;
    Ok(se_atlas::render::outline(&answer, 65_536, surface)?)
}

/// The coverage once it is full, with `files` files.
fn wait_full(root: &Root, files: u64) -> Result<RepoCoverage, Box<dyn std::error::Error>> {
    wait_until(SETTLE_TIMEOUT, &format!("{files} files in full"), || {
        let deadline = Instant::now() + SETTLE_TIMEOUT;
        let coverage = root.repo_coverage(deadline)?;
        Ok(coverage.filter(|found| found.full && found.files == files))
    })
}

#[test]
fn adding_and_dropping_a_file_in_git_moves_it_in_and_out_of_the_index() -> TestResult {
    let repo = TempDir::new("tracked-live-repo")?;
    git(repo.path(), &["init", "-q"])?;
    repo.write(".gitignore", "gen/\n")?;
    repo.write("src/lib.rs", "pub fn always_here() {}\n")?;
    repo.write("gen/table.rs", "pub fn made_first() {}\n")?;
    git(repo.path(), &["add", "."])?;
    let mut live = LiveRoot::start_in(repo, TempDir::new("tracked-live-state")?)?;
    let root = live.root()?;
    wait_full(root, 2)?;
    assert_eq!(found(root, "made_first")?, Vec::<String>::new());

    // Nothing on disk changes here: only Git's list does.
    git(live.repo.path(), &["add", "-f", "gen/table.rs"])?;
    wait_full(root, 3)?;
    assert_eq!(found(root, "made_first")?, ["gen/table.rs"]);

    // An edit to it is now followed like any other.
    live.repo
        .write("gen/table.rs", "pub fn made_second() {}\n")?;
    wait_find_path(root, "made_second", "gen/table.rs")?;

    git(
        live.repo.path(),
        &["rm", "-q", "--cached", "-f", "gen/table.rs"],
    )?;
    wait_full(root, 2)?;
    assert_eq!(found(root, "made_second")?, Vec::<String>::new());
    live.stop(STOP_TIMEOUT)
}

#[cfg(unix)]
#[test]
fn a_link_made_while_running_is_found_by_its_path() -> TestResult {
    use std::os::unix::fs::symlink;
    let mut live = LiveRoot::start("live-link", &[("src/lib.rs", "pub fn pointed_at() {}\n")])?;
    let root = live.root()?;
    wait_full(root, 1)?;
    let link = live.repo.join("shortcut.rs");
    symlink("src/lib.rs", &link)?;
    wait_full(root, 2)?;
    assert_eq!(found(root, "shortcut")?, ["shortcut.rs"]);
    assert_eq!(found(root, "pointed_at")?, ["src/lib.rs"]);
    let shown = outlined(root, "shortcut.rs")?;
    assert!(
        shown.starts_with("shortcut.rs · a link, found by its path and not followed\n")
            && !shown.contains("partial"),
        "{shown}"
    );

    // A file in its place is read as one, and a link in a file's place is not.
    std::fs::remove_file(&link)?;
    live.repo
        .write("shortcut.rs", "pub fn no_longer_a_link() {}\n")?;
    wait_find_path(root, "no_longer_a_link", "shortcut.rs")?;
    std::fs::remove_file(&link)?;
    symlink("nowhere", &link)?;
    wait_until(SETTLE_TIMEOUT, "the link's old words to go", || {
        Ok(found(root, "no_longer_a_link")?.is_empty().then_some(()))
    })?;
    wait_full(root, 2)?;
    assert_eq!(found(root, "shortcut")?, ["shortcut.rs"]);
    let shown = outlined(root, "shortcut.rs")?;
    assert!(
        shown.contains(" · a link, ") && !shown.contains("no_longer"),
        "{shown}"
    );
    live.stop(STOP_TIMEOUT)
}
