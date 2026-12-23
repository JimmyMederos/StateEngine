//! Host-made worktrees: where they may go, what is ever removed, and what an
//! interrupted or repeated call finds.
use git2::Repository;
use se_repository::managed_worktree::{
    Cleanup, MAX_LISTED_FILES, ManagedWorktree, Settled, create, exists, head_commit, settle,
};
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

type TestResult = Result<(), Box<dyn Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Case {
    dir: PathBuf,
    home: PathBuf,
    wanted: ManagedWorktree,
}

impl Case {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        Self::configured(label, None)
    }

    /// A case whose repository sets `core.autocrlf` itself, or leaves it to
    /// whatever this machine's Git settings say.
    fn configured(label: &str, autocrlf: Option<bool>) -> Result<Self, Box<dyn Error>> {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("se-managed-{label}-{}-{seq}", std::process::id()));
        fs::create_dir_all(dir.join("home"))?;
        fs::create_dir_all(dir.join("main"))?;
        let dir = se_proc::canonicalize_path(&dir)?;
        let (home, root) = (dir.join("home"), dir.join("main"));
        fs::write(root.join("README.md"), "hello\n")?;
        fs::write(root.join(".gitignore"), "*.ignored\n")?;
        let repository = Repository::init(&root)?;
        if let Some(convert) = autocrlf {
            repository
                .config()?
                .open_level(git2::ConfigLevel::Local)?
                .set_bool("core.autocrlf", convert)?;
        }
        commit(&repository, "HEAD")?;
        let wanted = ManagedWorktree {
            path: home.join("worktrees").join("project").join("agent"),
            branch: "se/delegate/tmp-helper-0a1b2c3d".into(),
            base: head_commit(&root, &home).map_err(|refusal| refusal.reason)?,
            root,
        };
        Ok(Self { dir, home, wanted })
    }

    fn made(label: &str) -> Result<Self, Box<dyn Error>> {
        let case = Self::new(label)?;
        create(&case.home, &case.wanted, soon()).map_err(|refusal| refusal.reason)?;
        Ok(case)
    }

    fn settle(&self) -> Result<Settled, String> {
        settle(&self.wanted, Cleanup::IfUntouched, soon())
    }

    fn branch(&self) -> Result<Option<String>, git2::Error> {
        let repository = Repository::open(&self.wanted.root)?;
        let found = repository.find_branch(&self.wanted.branch, git2::BranchType::Local);
        Ok(found
            .ok()
            .and_then(|branch| branch.get().target())
            .map(|tip| tip.to_string()))
    }

    /// Settle and require the folder and branch to survive, for `reason`.
    fn kept(&self, reason: &str) -> Result<se_repository::managed_worktree::Witness, String> {
        match self.settle()? {
            Settled::Kept { witness, reasons } if reasons.iter().any(|r| r.contains(reason)) => {
                assert!(self.wanted.path.exists());
                assert!(self.branch().is_ok_and(|tip| tip.is_some()));
                Ok(witness)
            }
            other => Err(format!(
                "expected a kept worktree for {reason:?}: {other:?}"
            )),
        }
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.dir) {
            eprintln!("cannot remove {}: {error}", self.dir.display());
        }
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

/// Commit everything in `repository`'s folder without running a Git program.
fn commit(repository: &Repository, reference: &str) -> Result<git2::Oid, git2::Error> {
    let mut index = repository.index()?;
    index.add_all(["*"], git2::IndexAddOption::DEFAULT, None)?;
    index.write()?;
    let tree = repository.find_tree(index.write_tree()?)?;
    let author = git2::Signature::now("Test", "test@example.invalid")?;
    let parent = match repository.head() {
        Ok(head) => Some(head.peel_to_commit()?),
        Err(_) => None,
    };
    let parents: Vec<_> = parent.iter().collect();
    repository.commit(Some(reference), &author, &author, "work", &tree, &parents)
}

#[test]
fn an_untouched_worktree_is_removed_with_its_branch_and_repeating_that_is_safe() -> TestResult {
    let case = Case::made("clean")?;
    assert!(exists(&case.wanted)?);
    assert_eq!(
        fs::read_to_string(case.wanted.path.join("README.md"))?.replace("\r\n", "\n"),
        "hello\n"
    );
    assert_eq!(case.branch()?.as_deref(), Some(case.wanted.base.as_str()));
    assert_eq!(case.settle()?, Settled::Cleaned { note: None });
    assert!(!case.wanted.path.exists() && case.branch()?.is_none());
    assert!(!case.wanted.root.join(".git").join("worktrees").exists());
    assert_eq!(case.settle()?, Settled::Gone { note: None });
    assert!(!exists(&case.wanted)?);
    Ok(())
}

/// Windows Git usually checks text out with CRLF. That is not a change, and a
/// real edit beside it still is.
#[test]
fn line_endings_converted_at_checkout_are_not_a_change() -> TestResult {
    for (convert, expected) in [(true, "hello\r\n"), (false, "hello\n")] {
        let case = Case::configured("autocrlf", Some(convert))?;
        create(&case.home, &case.wanted, soon()).map_err(|refusal| refusal.reason)?;
        let readme = case.wanted.path.join("README.md");
        assert_eq!(fs::read_to_string(&readme)?, expected);

        fs::write(&readme, format!("{expected}again\n"))?;
        let seen = case.kept("uncommitted changes")?;
        assert_eq!((seen.unstaged, seen.files.len()), (1, 1));
        assert_eq!(seen.files[0].lines, Some((1, 0)));

        fs::write(&readme, expected)?;
        let untouched = settle(&case.wanted, Cleanup::Never, soon())?;
        let Settled::Kept { witness, .. } = untouched else {
            return Err(format!("a look must not remove it: {untouched:?}").into());
        };
        assert_eq!((witness.unstaged, witness.files.len()), (0, 0));
        assert_eq!(case.settle()?, Settled::Cleaned { note: None });
        assert!(!case.wanted.path.exists() && case.branch()?.is_none());
    }
    Ok(())
}

#[test]
fn a_removal_cut_short_before_its_branch_is_finished_by_the_next_settlement() -> TestResult {
    let case = Case::made("resumed")?;
    se_repository::worktree::remove_worktree(&case.wanted.path, false)
        .map_err(|error| error.summary())?;
    assert!(case.branch()?.is_some());
    assert_eq!(case.settle()?, Settled::Gone { note: None });
    assert!(case.branch()?.is_none());
    Ok(())
}

#[test]
fn a_registry_shared_with_other_cleanups_never_costs_a_branch() -> TestResult {
    let case = Case::made("shared")?;
    let mut second = case.wanted.clone();
    second.path.set_file_name("second");
    second.branch = "se/delegate/tmp-second-4e5f6a7b".into();
    create(&case.home, &second, soon()).map_err(|refusal| refusal.reason)?;
    assert_eq!(case.settle()?, Settled::Cleaned { note: None });
    assert!(case.branch()?.is_none() && exists(&second)?);

    let registry = case.wanted.root.join(".git").join("worktrees");
    let held = se_native_path::dir_ops::DirHandle::open_root(&registry)
        .map_err(|error| format!("{error:?}"))?;
    let settled = settle(&second, Cleanup::IfUntouched, soon())?;
    assert_eq!(settled, Settled::Cleaned { note: None });
    drop(held);
    let repository = Repository::open(&case.wanted.root)?;
    let branch = repository.find_branch(&second.branch, git2::BranchType::Local);
    assert!(branch.is_err() && !second.path.exists());
    Ok(())
}

#[test]
fn every_kind_of_change_keeps_the_folder_and_is_counted() -> TestResult {
    let case = Case::made("dirty")?;
    let folder = &case.wanted.path;
    fs::write(folder.join("notes.ignored"), "x")?;
    assert_eq!(case.kept("ignored files")?.ignored, 1);
    fs::remove_file(folder.join("notes.ignored"))?;

    fs::write(folder.join("README.md"), "hello\nagain\n")?;
    fs::write(folder.join("staged.txt"), "staged\n")?;
    let worktree = Repository::open(folder)?;
    let mut index = worktree.index()?;
    index.add_path(Path::new("staged.txt"))?;
    index.write()?;
    for number in 0..MAX_LISTED_FILES {
        fs::write(folder.join(format!("untracked-{number:02}")), "x\n")?;
    }
    let seen = case.kept("uncommitted changes")?;
    assert_eq!(
        (
            seen.staged,
            seen.unstaged,
            seen.untracked,
            seen.commits_ahead
        ),
        (1, 1, MAX_LISTED_FILES, 0)
    );
    assert_eq!((seen.files.len(), seen.more_files), (MAX_LISTED_FILES, 2));
    let readme = seen.files.iter().find(|file| file.path == "README.md");
    assert_eq!(readme.and_then(|file| file.lines), Some((1, 0)));
    Ok(())
}

#[test]
fn commits_are_kept_even_when_the_folder_is_clean_or_gone() -> TestResult {
    let case = Case::made("ahead")?;
    fs::write(case.wanted.path.join("new.txt"), "new\n")?;
    let tip = commit(&Repository::open(&case.wanted.path)?, "HEAD")?.to_string();
    let seen = case.kept("new commits")?;
    assert_eq!((seen.commits_ahead, seen.head.as_str()), (1, tip.as_str()));
    assert_eq!(seen.files.len(), 1);
    se_repository::worktree::remove_worktree(&case.wanted.path, false)
        .map_err(|error| error.summary())?;
    assert!(matches!(case.settle()?, Settled::Unreadable { reason } if reason.contains(&tip)));
    assert_eq!(case.branch()?, Some(tip));
    Ok(())
}

#[test]
fn a_commit_left_only_on_the_branch_or_a_detached_head_is_kept() -> TestResult {
    let case = Case::made("detached")?;
    let worktree = Repository::open(&case.wanted.path)?;
    let base = git2::Oid::from_str(&case.wanted.base)?;
    fs::write(case.wanted.path.join("new.txt"), "new\n")?;
    let tip = commit(&worktree, "HEAD")?;
    worktree.set_head_detached(base)?;
    worktree.reset(
        worktree.find_commit(base)?.as_object(),
        git2::ResetType::Hard,
        None,
    )?;
    case.kept("its branch moved")?;
    worktree
        .find_reference(&format!("refs/heads/{}", case.wanted.branch))?
        .set_target(base, "test")?;
    worktree.set_head_detached(tip)?;
    worktree.reset(
        worktree.find_commit(tip)?.as_object(),
        git2::ResetType::Hard,
        None,
    )?;
    case.kept("new commits")?;
    Ok(())
}

#[test]
fn a_finished_agents_worktree_is_only_read() -> TestResult {
    let case = Case::made("read-only")?;
    let settled = settle(&case.wanted, Cleanup::Never, soon())?;
    assert!(matches!(settled, Settled::Kept { .. }), "{settled:?}");
    let late = settle(&case.wanted, Cleanup::IfUntouched, Instant::now())?;
    assert!(matches!(late, Settled::Kept { .. }), "{late:?}");
    assert!(case.wanted.path.exists() && case.branch()?.is_some());
    Ok(())
}

#[test]
fn a_git_file_pointed_at_another_repository_is_not_believed() -> TestResult {
    let case = Case::made("redirected")?;
    let other = case.dir.join("other");
    fs::create_dir(&other)?;
    fs::write(other.join("file"), "x")?;
    commit(&Repository::init(&other)?, "HEAD")?;
    let link = case.wanted.path.join(".git");
    fs::write(&link, format!("gitdir: {}\n", other.join(".git").display()))?;
    assert!(matches!(case.settle()?, Settled::Unreadable { .. }));
    fs::remove_file(&link)?;
    assert!(matches!(case.settle()?, Settled::Unreadable { .. }));
    assert!(case.wanted.path.join("README.md").exists() && case.branch()?.is_some());
    Ok(())
}

#[test]
fn a_late_or_blocked_creation_leaves_nothing_behind() -> TestResult {
    let case = Case::new("undone")?;
    let late = create(&case.home, &case.wanted, Instant::now());
    let late = late.err().ok_or("a late creation must be undone")?;
    assert!(late.reason.contains("it was undone"), "{}", late.reason);
    assert!(!case.wanted.path.exists() && case.branch()?.is_none());
    assert!(!case.wanted.root.join(".git").join("worktrees").exists());

    create(&case.home, &case.wanted, soon()).map_err(|refusal| refusal.reason)?;
    fs::write(case.wanted.path.join("work.txt"), "work\n")?;
    assert!(create(&case.home, &case.wanted, soon()).is_err());
    assert!(case.wanted.path.join("work.txt").exists() && case.branch()?.is_some());
    Ok(())
}

#[test]
fn roots_that_cannot_hold_an_isolated_worktree_are_refused() -> TestResult {
    let case = Case::new("roots")?;
    let plain = case.dir.join("plain");
    fs::create_dir(&plain)?;
    let refusal = |root: &Path| {
        head_commit(root, &case.home)
            .err()
            .map(|refusal| refusal.reason)
    };
    assert!(refusal(&plain).is_some_and(|reason| reason.contains("not a Git repository")));
    Repository::init(&plain)?;
    assert!(refusal(&plain).is_some_and(|reason| reason.contains("no commit yet")));
    let below = case.wanted.root.join("below");
    fs::create_dir(&below)?;
    assert!(refusal(&below).is_some_and(|reason| reason.contains("not its top folder")));

    let mut nested = case.wanted.clone();
    nested.path = below.join("worktrees").join("p").join("a");
    let refused = create(&below, &nested, soon()).err().ok_or("nested")?;
    assert!(refused.reason.contains("inside the project's repository"));
    let early = head_commit(&case.wanted.root, &below).err();
    assert_eq!(early, Some(refused), "planning must refuse it too");
    let mut escaping = case.wanted.clone();
    escaping.path = case.home.join("..").join("escaped");
    assert!(create(&case.home, &escaping, soon()).is_err());
    assert!(!case.dir.join("escaped").exists() && case.branch()?.is_none());
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_linked_folder_on_the_way_is_refused_and_never_followed() -> TestResult {
    let case = Case::new("linked")?;
    let outside = case.dir.join("outside");
    fs::create_dir(&outside)?;
    std::os::unix::fs::symlink(&outside, case.home.join("worktrees"))?;
    assert!(create(&case.home, &case.wanted, soon()).is_err());
    fs::remove_file(case.home.join("worktrees"))?;
    fs::create_dir(case.home.join("worktrees"))?;
    std::os::unix::fs::symlink(&outside, case.home.join("worktrees").join("project"))?;
    assert!(create(&case.home, &case.wanted, soon()).is_err());
    assert!(fs::read_dir(&outside)?.next().is_none() && case.branch()?.is_none());
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_repository_with_a_tracked_link_is_kept_with_the_guards_reason() -> TestResult {
    let case = Case::new("tracked-link")?;
    std::os::unix::fs::symlink("README.md", case.wanted.root.join("LINK.md"))?;
    commit(&Repository::open(&case.wanted.root)?, "HEAD")?;
    let mut wanted = case.wanted.clone();
    wanted.base = head_commit(&wanted.root, &case.home).map_err(|refusal| refusal.reason)?;
    create(&case.home, &wanted, soon()).map_err(|refusal| refusal.reason)?;
    match settle(&wanted, Cleanup::IfUntouched, soon())? {
        Settled::Kept { reasons, .. } => {
            assert!(reasons.iter().any(|r| r.contains("LINK.md")), "{reasons:?}");
        }
        other => return Err(format!("the link guard must keep it: {other:?}").into()),
    }
    assert!(wanted.path.join("README.md").exists());
    Ok(())
}
