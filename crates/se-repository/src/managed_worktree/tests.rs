//! Taking back a creation that stopped part way, and what may name a worktree.
use super::*;
use std::{error::Error, fs};

type Check = Result<(), Box<dyn Error>>;

const NAME: &str = "tmp-helper-0a1b2c3d";

/// A repository whose managed branch exists but whose worktree folder does not.
struct Partial {
    dir: PathBuf,
    repository: Repository,
    wanted: ManagedWorktree,
    record: PathBuf,
}

impl Partial {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let dir = std::env::temp_dir().join(format!("se-undo-{label}-{}", std::process::id()));
        fs::create_dir_all(dir.join("home"))?;
        let dir = se_proc::canonicalize_path(&dir)?;
        let root = dir.join("main");
        let repository = Repository::init(&root)?;
        let author = git2::Signature::now("Test", "test@example.invalid")?;
        let tree = repository.treebuilder(None)?.write()?;
        let base = repository.commit(
            Some("HEAD"),
            &author,
            &author,
            "base",
            &repository.find_tree(tree)?,
            &[],
        )?;
        let wanted = ManagedWorktree {
            path: dir.join("home").join("agent"),
            branch: format!("{BRANCH_PREFIX}{NAME}"),
            base: base.to_string(),
            root,
        };
        repository.branch(&wanted.branch, &repository.find_commit(base)?, false)?;
        let record = repository.commondir().join("worktrees").join(NAME);
        Ok(Self {
            dir,
            repository,
            wanted,
            record,
        })
    }

    /// What Git writes before the checkout, with `gitdir` as given.
    fn write_record(&self, gitdir: &str) -> std::io::Result<()> {
        fs::create_dir_all(self.record.join("refs"))?;
        fs::write(self.record.join("commondir"), "../..\n")?;
        fs::write(self.record.join("gitdir"), gitdir)?;
        fs::write(
            self.record.join("HEAD"),
            format!("ref: refs/heads/{}\n", self.wanted.branch),
        )
    }

    fn undo(&self) -> Result<(), String> {
        undo(&self.repository, &self.wanted, NAME)
    }

    fn has_branch(&self) -> Result<bool, String> {
        branch_tip(&self.repository, &self.wanted.branch).map(|tip| tip.is_some())
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.dir) {
            eprintln!("cannot remove {}: {error}", self.dir.display());
        }
    }
}

#[test]
fn a_partial_record_is_taken_back_with_its_branch() -> Check {
    let case = Partial::new("partial")?;
    let finished = format!("{}\n", case.wanted.path.join(".git").display());
    for gitdir in [finished.as_str(), "", "/cut/sho"] {
        case.write_record(gitdir)?;
        case.undo()?;
        assert!(!case.record.exists(), "{gitdir:?}");
        assert!(!case.repository.commondir().join("worktrees").exists());
        assert!(!case.has_branch()?);
        let base = Oid::from_str(&case.wanted.base)?;
        case.repository.branch(
            &case.wanted.branch,
            &case.repository.find_commit(base)?,
            false,
        )?;
    }
    Ok(())
}

#[test]
fn a_record_of_another_folder_is_kept_and_both_failures_are_named() -> Check {
    let case = Partial::new("foreign")?;
    let other = case.dir.join("home").join("other").join(".git");
    case.write_record(&format!("{}\n", other.display()))?;
    let base = case
        .repository
        .find_commit(Oid::from_str(&case.wanted.base)?)?;
    let author = base.author();
    case.repository.commit(
        Some(&format!("refs/heads/{}", case.wanted.branch)),
        &author,
        &author,
        "moved",
        &base.tree()?,
        &[&base],
    )?;
    let left = case.undo().err().ok_or("another worktree was removed")?;
    assert!(left.contains("records another worktree folder"), "{left}");
    assert!(left.contains("moved off its base commit"), "{left}");
    assert!(case.record.join("HEAD").exists() && case.has_branch()?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_record_that_cannot_be_removed_does_not_keep_the_branch() -> Check {
    let case = Partial::new("linked")?;
    let outside = case.dir.join("outside");
    fs::create_dir_all(&outside)?;
    fs::write(outside.join("file"), "x")?;
    fs::create_dir_all(case.repository.commondir().join("worktrees"))?;
    std::os::unix::fs::symlink(&outside, &case.record)?;
    let left = case.undo().err().ok_or("a linked record was accepted")?;
    assert!(left.contains(NAME), "{left}");
    assert!(outside.join("file").exists() && !case.has_branch()?);
    Ok(())
}

#[test]
fn only_a_plain_name_below_the_managed_prefix_names_a_worktree() {
    let named = |branch: &str| {
        let wanted = ManagedWorktree {
            root: PathBuf::new(),
            path: PathBuf::new(),
            branch: branch.into(),
            base: String::new(),
        };
        admin_name(&wanted).map(str::to_owned).ok()
    };
    assert_eq!(named("se/delegate/tmp-a_1").as_deref(), Some("tmp-a_1"));
    assert!(named(&format!("se/delegate/{}", "a".repeat(64))).is_some());
    let long = format!("se/delegate/{}", "a".repeat(65));
    for refused in [
        "main",
        "se/delegate/",
        "se/delegate/.",
        "se/delegate/..",
        "se/delegate/a/b",
        "se/delegate/a\\b",
        "se/delegate/a\u{7}",
        "se/delegate/\u{e9}",
        &long,
    ] {
        assert_eq!(named(refused), None, "{refused:?}");
    }
}
