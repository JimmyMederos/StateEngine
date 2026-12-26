//! A running index follows what Git tracks, not only what is on disk: files
//! enter and leave it with `git add` and `git rm`, or when an ignore file
//! changes that lies outside the folder, and links come and go with it.
mod support;

use se_atlas_host::service::Root;
use se_types::code::{CoverageGap, RepoCoverage, SearchKind};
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

/// Wait until a search for `term` finds just these files. A folder can be
/// counted right before the index hears of a change, so a full count does not
/// tell that a file has left it.
fn wait_found(root: &Root, term: &str, paths: &[&str]) -> TestResult {
    wait_until(SETTLE_TIMEOUT, &format!("{term} in {paths:?}"), || {
        Ok((found(root, term)? == paths).then_some(()))
    })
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
    wait_found(root, "made_second", &["gen/table.rs"])?;

    git(
        live.repo.path(),
        &["rm", "-q", "--cached", "-f", "gen/table.rs"],
    )?;
    wait_found(root, "made_second", &[])?;
    wait_full(root, 2)?;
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
    wait_found(root, "no_longer_a_link", &["shortcut.rs"])?;
    std::fs::remove_file(&link)?;
    symlink("nowhere", &link)?;
    wait_found(root, "no_longer_a_link", &[])?;
    wait_full(root, 2)?;
    assert_eq!(found(root, "shortcut")?, ["shortcut.rs"]);
    let shown = outlined(root, "shortcut.rs")?;
    assert!(
        shown.contains(" · a link, ") && !shown.contains("no_longer"),
        "{shown}"
    );
    live.stop(STOP_TIMEOUT)
}

/// Run the test `name` of this file again as someone whose home is `home`.
fn as_user(name: &str, home: &TempDir) -> TestResult {
    let done = Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture"])
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env_remove("XDG_CONFIG_HOME")
        .env("ATLAS_TEST_HOME", home.path())
        .output()?;
    if done.status.success() {
        return Ok(());
    }
    Err(String::from_utf8_lossy(&[done.stdout, done.stderr].concat()).into())
}

#[test]
fn ignore_files_outside_the_folder_are_followed_while_running() -> TestResult {
    let Some(home) = std::env::var_os("ATLAS_TEST_HOME") else {
        let name = "ignore_files_outside_the_folder_are_followed_while_running";
        return as_user(name, &TempDir::new("live-home")?);
    };
    let home = Path::new(&home);
    let top = TempDir::new("live-top")?;
    git(top.path(), &["init", "-q"])?;
    top.write("svc/kept.py", "always_here = 1\n")?;
    git(top.path(), &["add", "."])?;
    for folder in ["parent", "exclude", "usual", "named"] {
        top.write(&format!("svc/{folder}/f.py"), &format!("in_{folder} = 1\n"))?;
    }
    let state = TempDir::new("live-inside-state")?;
    let mut live = LiveRoot::start_at("svc", top, state)?;
    let (root, top) = (live.root()?, &live.repo);
    wait_full(root, 5)?;
    let gone = |word: &str, left: u64| -> TestResult {
        wait_found(root, word, &[])?;
        wait_full(root, left).map(|_| ())
    };
    let write = |path: &str, text: &str| -> TestResult {
        let path = home.join(path);
        std::fs::create_dir_all(path.parent().ok_or("a folder")?)?;
        Ok(std::fs::write(path, text)?)
    };

    top.write(".gitignore", "parent/\n")?;
    gone("in_parent", 4)?;
    top.write(".git/info/exclude", "exclude/\n")?;
    gone("in_exclude", 3)?;
    write(".config/git/ignore", "usual/\n")?;
    gone("in_usual", 2)?;
    // Naming another list replaces the usual one.
    write("my list", "named/\n")?;
    write(".gitconfig", "[core]\n\texcludesFile = \"~/my list\"\n")?;
    wait_found(root, "in_usual", &["usual/f.py"])?;
    gone("in_named", 2)?;

    // What a rule lets back in is watched again.
    top.write(".gitignore", "")?;
    wait_found(root, "in_parent", &["parent/f.py"])?;
    top.write("svc/parent/f.py", "after_an_edit = 1\n")?;
    wait_found(root, "after_an_edit", &["parent/f.py"])?;
    live.stop(STOP_TIMEOUT)
}

/// An agent's worktree made inside the project never enters its index.
#[test]
fn a_worktree_made_inside_the_project_stays_out_while_running() -> TestResult {
    let repo = TempDir::new("agents-live-repo")?;
    git(repo.path(), &["init", "-q"])?;
    repo.write("src/lib.rs", "pub fn said_once() {}\n")?;
    git(repo.path(), &["add", "."])?;
    let user = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
    git(
        repo.path(),
        &[&user[..], &["commit", "-qm", "base"]].concat(),
    )?;
    let mut live = LiveRoot::start_in(repo, TempDir::new("agents-live-state")?)?;
    let root = live.root()?;
    wait_full(root, 1)?;

    let add = ["worktree", "add", "-q", "--detach", "agents/one"];
    git(live.repo.path(), &add)?;
    live.repo
        .write("agents/one/src/new.rs", "pub fn in_the_worktree() {}\n")?;
    // Seen after the worktree, so by then that was looked at too.
    live.repo
        .write("src/after.rs", "pub fn made_after() {}\n")?;
    wait_found(root, "made_after", &["src/after.rs"])?;
    let coverage = wait_full(root, 2)?;
    assert!(
        coverage
            .groups
            .iter()
            .any(|group| group.why == CoverageGap::Worktree),
        "{coverage:?}"
    );
    wait_found(root, "said_once", &["src/lib.rs"])?;
    assert_eq!(found(root, "in_the_worktree")?, Vec::<String>::new());
    live.stop(STOP_TIMEOUT)
}
