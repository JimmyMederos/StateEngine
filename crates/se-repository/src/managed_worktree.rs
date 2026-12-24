//! Linked worktrees the host makes for one temporary agent, outside the user's
//! repository, and settles after that agent has finished.
//!
//! Nothing here runs a Git command, hook, filter or any other program, and
//! nothing touches the primary working tree, its index or its `HEAD`. Settling
//! reads first and removes only an untouched worktree, through the same
//! non-following guard as `se worktree remove`. Work is never force-deleted.
use crate::{
    Flight, Reservations,
    backend::{describe, open_repository},
    worktree::{record::prune_partial_record, remove_worktree},
    worktree_types::{WorktreeRemoveError, format_dir_op_err},
};
use git2::{
    BranchType, Diff, DiffOptions, ErrorCode, Oid, Patch, Repository, RepositoryOpenFlags,
    RepositoryState, Status, StatusOptions, WorktreeAddOptions,
};
use se_native_path::dir_ops::{ChildKind, DirHandle, DirOpError};
use std::{
    ffi::OsStr,
    path::{Component, Path, PathBuf},
    sync::OnceLock,
    time::Instant,
};

pub(crate) mod linked;

/// Changed files listed by name in a [`Witness`]; the rest are only counted.
pub const MAX_LISTED_FILES: usize = 10;
/// Files larger than this are listed without line counts.
const MAX_COUNTED_FILE_BYTES: i64 = 512 * 1024;
/// Every managed branch is below this name, as its registration requires.
const BRANCH_PREFIX: &str = "se/delegate/";
const MAX_NAME_BYTES: usize = 64;

/// Creations and settlements in flight, by worktree path. A caller's deadline
/// ends its wait, not the work, so a second caller is refused meanwhile.
static MANAGED: Reservations = OnceLock::new();

/// One managed worktree, exactly as its worker's registration recorded it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedWorktree {
    /// The project root whose repository the worktree is linked to.
    pub root: PathBuf,
    pub path: PathBuf,
    /// Local branch name, without `refs/heads/`.
    pub branch: String,
    /// Commit the branch started at, in hexadecimal.
    pub base: String,
}

/// Why no worktree was made, and what the caller can do about it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Refusal {
    pub reason: String,
    pub next_step: &'static str,
}

const WITHOUT_WORKTREE: &str =
    "Fix the named problem, or delegate without a worktree to work in the project folder.";

impl Refusal {
    fn new(reason: impl Into<String>, next_step: &'static str) -> Self {
        Self {
            reason: reason.into(),
            next_step,
        }
    }

    fn failed(step: &str, cause: impl std::fmt::Display) -> Self {
        Self::new(format!("{step}: {cause}"), WITHOUT_WORKTREE)
    }
}

/// What the host saw in a worktree. Every count comes from Git's own records.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Witness {
    pub head: String,
    pub commits_ahead: usize,
    pub staged: usize,
    pub unstaged: usize,
    pub untracked: usize,
    /// Ignored files, with an ignored folder counted once.
    pub ignored: usize,
    /// Changes against the base commit, committed or not.
    pub files: Vec<ChangedFile>,
    pub more_files: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangedFile {
    pub path: String,
    pub change: &'static str,
    /// Lines added and removed; `None` for a binary, large or unreadable file.
    pub lines: Option<(usize, usize)>,
}

/// How a finished worker's worktree was left.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Settled {
    /// Nothing changed, so the folder and its branch are gone. `note` names
    /// any part of that cleanup which did not finish.
    Cleaned { note: Option<String> },
    /// Nothing is at the path any more, so this look witnessed no state: an
    /// earlier settlement, or someone else, removed it. `note` as above.
    Gone { note: Option<String> },
    /// The folder and branch are untouched, for these reasons.
    Kept {
        witness: Witness,
        reasons: Vec<String>,
    },
    /// The state could not be read, so nothing was removed.
    Unreadable { reason: String },
}

/// Whether a settlement may remove an untouched worktree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cleanup {
    IfUntouched,
    Never,
}

/// The commit a worktree for `root`, kept below the data home `home`, would
/// start at. Reads only, and refuses what [`create`] would refuse about either.
pub fn head_commit(root: &Path, home: &Path) -> Result<String, Refusal> {
    let repository = open_top(root)?;
    refuse_inside(&repository, home)?;
    let head = match repository.head() {
        Ok(head) => head,
        Err(error) if matches!(error.code(), ErrorCode::UnbornBranch | ErrorCode::NotFound) => {
            return Err(Refusal::new(
                "the project's Git repository has no commit yet, so there is nothing to check out",
                "Make a first commit, then retry; or delegate without a worktree.",
            ));
        }
        Err(error) => return Err(Refusal::failed("cannot read HEAD", error.message())),
    };
    head.peel_to_commit()
        .map(|commit| commit.id().to_string())
        .map_err(|error| Refusal::failed("cannot read the HEAD commit", error.message()))
}

/// Make the recorded worktree and its branch. `home` is the data home that
/// must hold `wanted.path`. A failure undoes what this call made, and work
/// that outlives `deadline` is undone as well, since its caller has left.
pub fn create(home: &Path, wanted: &ManagedWorktree, deadline: Instant) -> Result<(), Refusal> {
    let _flight = reserve(wanted).map_err(|busy| Refusal::failed("worktree", busy))?;
    let repository = open_top(&wanted.root)?;
    let name = admin_name(wanted)?;
    refuse_inside(&repository, home)?;
    // Held until the worktree exists, so on Windows no parent can be swapped.
    let _parent = prepare_parent(home, &wanted.path)?;
    refuse_registered(&repository, name)?;
    let base = Oid::from_str(&wanted.base)
        .and_then(|id| repository.find_commit(id))
        .map_err(|error| Refusal::failed("cannot read the base commit", error.message()))?;
    let branch = repository
        .branch(&wanted.branch, &base, false)
        .map_err(|error| {
            Refusal::failed(
                &format!("cannot create branch {}", wanted.branch),
                error.message(),
            )
        })?;
    let mut options = WorktreeAddOptions::new();
    options.reference(Some(branch.get()));
    let made = repository
        .worktree(name, &wanted.path, Some(&options))
        .map_err(|error| error.message().to_owned())
        .and_then(|_| {
            open_managed(&repository, wanted)?
                .map(|_| ())
                .ok_or_else(|| "worktree folder was not created".to_owned())
        })
        .and_then(|()| {
            if Instant::now() < deadline {
                Ok(())
            } else {
                Err("the checkout outlasted this request's deadline".to_owned())
            }
        });
    made.map_err(|cause| {
        let left = undo(&repository, wanted, name).map_or_else(
            |left| format!("; undoing it also failed: {left}"),
            |()| "; it was undone".to_owned(),
        );
        Refusal::failed("cannot create the worktree", format!("{cause}{left}"))
    })
}

/// Whether the recorded worktree exists as this repository's own linked
/// worktree. `Ok(false)` means nothing is at its path.
pub fn exists(recorded: &ManagedWorktree) -> Result<bool, String> {
    let _flight = reserve(recorded)?;
    is_linked(recorded)
}

/// As [`exists`], for a reader of a finished worktree. It holds no
/// reservation, so it never makes a settlement of the same path refuse.
pub fn is_linked(recorded: &ManagedWorktree) -> Result<bool, String> {
    let repository = open_top(&recorded.root).map_err(|refusal| refusal.reason)?;
    open_managed(&repository, recorded).map(|found| found.is_some())
}

/// Read a finished worker's worktree and, when `cleanup` allows it and nothing
/// changed, remove it with its branch. Repeating a settlement is safe: one that
/// was cut short after the removal finds it gone and finishes with its branch.
/// `Err` means an earlier creation or settlement of this path is still running.
pub fn settle(
    recorded: &ManagedWorktree,
    cleanup: Cleanup,
    deadline: Instant,
) -> Result<Settled, String> {
    let _flight = reserve(recorded)?;
    Ok(settle_reserved(recorded, cleanup, deadline)
        .unwrap_or_else(|reason| Settled::Unreadable { reason }))
}

fn settle_reserved(
    recorded: &ManagedWorktree,
    cleanup: Cleanup,
    deadline: Instant,
) -> Result<Settled, String> {
    let repository = open_top(&recorded.root).map_err(|refusal| refusal.reason)?;
    let Some(worktree) = open_managed(&repository, recorded)? else {
        return settle_absent(&repository, recorded, cleanup);
    };
    let base = Oid::from_str(&recorded.base).map_err(describe)?;
    let witness = witness(&worktree, base)?;
    let mut reasons = changes(&worktree, &repository, recorded, &witness)?;
    drop(worktree);
    if reasons.is_empty() {
        match cleanup {
            Cleanup::Never => reasons.push("this agent had already finished".into()),
            Cleanup::IfUntouched if Instant::now() >= deadline => {
                reasons.push("no time was left to remove it".into());
            }
            Cleanup::IfUntouched => match remove_worktree(&recorded.path, false) {
                Ok(_) => {
                    return Ok(Settled::Cleaned {
                        note: drop_branch(&repository, recorded).err(),
                    });
                }
                // The folder is gone and only Git's record of it is left, so
                // the unchanged branch has nothing more to protect.
                Err(error @ WorktreeRemoveError::PruneFailed { .. }) => {
                    let branch = drop_branch(&repository, recorded);
                    return Ok(Settled::Cleaned {
                        note: both(Err(error.summary()), branch).err(),
                    });
                }
                Err(error) => reasons.push(format!("cleanup was refused: {}", error.summary())),
            },
        }
    }
    Ok(Settled::Kept { witness, reasons })
}

/// Nothing is at the path. That leaves nothing behind, unless Git still knows
/// the worktree or its branch moved on.
fn settle_absent(
    repository: &Repository,
    recorded: &ManagedWorktree,
    cleanup: Cleanup,
) -> Result<Settled, String> {
    let name = admin_name(recorded).map_err(|refusal| refusal.reason)?;
    if registered(repository, name)? {
        let branch = match branch_tip(repository, &recorded.branch)? {
            Some(_) => "its branch was kept",
            None => "its branch is gone too",
        };
        return Err(format!(
            "the worktree folder is gone but Git still lists it, so its changes cannot be read; {branch}"
        ));
    }
    match (branch_tip(repository, &recorded.branch)?, cleanup) {
        (None, _) => Ok(Settled::Gone { note: None }),
        (Some(tip), _) if tip.to_string() != recorded.base => Err(format!(
            "the worktree folder is gone; its branch was kept and is at {tip}"
        )),
        (Some(_), Cleanup::Never) => Err("the worktree folder is gone; its branch was kept".into()),
        (Some(_), Cleanup::IfUntouched) => Ok(Settled::Gone {
            note: drop_branch(repository, recorded).err(),
        }),
    }
}

/// Everything in the worktree or on its branch that removal would lose.
fn changes(
    worktree: &Repository,
    repository: &Repository,
    recorded: &ManagedWorktree,
    witness: &Witness,
) -> Result<Vec<String>, String> {
    let mut reasons = Vec::new();
    if witness.commits_ahead > 0 {
        reasons.push("it has new commits".to_owned());
    } else if witness.head != recorded.base {
        reasons.push("its HEAD moved off the base commit".to_owned());
    }
    if witness.staged + witness.unstaged + witness.untracked > 0 {
        reasons.push("it has uncommitted changes".to_owned());
    }
    if witness.ignored > 0 {
        reasons.push("it has ignored files".to_owned());
    }
    if worktree.state() != RepositoryState::Clean {
        reasons.push("a merge, rebase or similar Git operation is unfinished".to_owned());
    }
    if let Some(tip) = branch_tip(repository, &recorded.branch)?
        && tip.to_string() != recorded.base
        && tip.to_string() != witness.head
    {
        reasons.push(format!("its branch moved to {tip}"));
    }
    Ok(reasons)
}

fn witness(worktree: &Repository, base: Oid) -> Result<Witness, String> {
    let head = worktree
        .head()
        .and_then(|head| head.peel_to_commit())
        .map_err(describe)?
        .id();
    let (commits_ahead, _) = worktree.graph_ahead_behind(head, base).map_err(describe)?;
    let mut found = Witness {
        head: head.to_string(),
        commits_ahead,
        ..Witness::default()
    };
    let mut options = StatusOptions::new();
    options
        .include_untracked(true)
        .recurse_untracked_dirs(true)
        .include_ignored(true)
        .exclude_submodules(false);
    let statuses = worktree.statuses(Some(&mut options)).map_err(describe)?;
    for status in statuses.iter().map(|entry| entry.status()) {
        let any = |flags: Status| usize::from(status.intersects(flags));
        found.staged += any(Status::INDEX_NEW
            | Status::INDEX_MODIFIED
            | Status::INDEX_DELETED
            | Status::INDEX_RENAMED
            | Status::INDEX_TYPECHANGE);
        found.unstaged += any(Status::WT_MODIFIED
            | Status::WT_DELETED
            | Status::WT_RENAMED
            | Status::WT_TYPECHANGE
            | Status::WT_UNREADABLE
            | Status::CONFLICTED);
        found.untracked += any(Status::WT_NEW);
        found.ignored += any(Status::IGNORED);
    }
    let tree = worktree
        .find_commit(base)
        .and_then(|commit| commit.tree())
        .map_err(describe)?;
    let mut options = DiffOptions::new();
    options
        .include_untracked(true)
        .recurse_untracked_dirs(true)
        .show_untracked_content(true)
        .max_size(MAX_COUNTED_FILE_BYTES);
    let diff = worktree
        .diff_tree_to_workdir_with_index(Some(&tree), Some(&mut options))
        .map_err(describe)?;
    let total = diff.deltas().len();
    found.files = (0..total.min(MAX_LISTED_FILES))
        .filter_map(|index| changed_file(&diff, index))
        .collect();
    found.more_files = total - found.files.len();
    Ok(found)
}

fn changed_file(diff: &Diff<'_>, index: usize) -> Option<ChangedFile> {
    use git2::Delta;
    let delta = diff.get_delta(index)?;
    let bytes = delta
        .new_file()
        .path_bytes()
        .or_else(|| delta.old_file().path_bytes())?;
    let change = match delta.status() {
        Delta::Added | Delta::Copied => "added",
        Delta::Deleted => "deleted",
        Delta::Modified => "modified",
        Delta::Renamed => "renamed",
        Delta::Typechange => "type changed",
        Delta::Untracked => "untracked",
        Delta::Conflicted => "conflicted",
        Delta::Unreadable => "unreadable",
        Delta::Unmodified | Delta::Ignored => "listed",
    };
    // A binary or oversized file has no patch text and so no line counts.
    let lines = match Patch::from_diff(diff, index) {
        Ok(Some(patch)) if !patch.delta().flags().is_binary() => patch
            .line_stats()
            .ok()
            .map(|(_, added, removed)| (added, removed)),
        Ok(_) | Err(_) => None,
    };
    Some(ChangedFile {
        path: String::from_utf8_lossy(bytes).into_owned(),
        change,
        lines,
    })
}

/// The repository whose top folder is exactly `root`.
fn open_top(root: &Path) -> Result<Repository, Refusal> {
    let repository = open_repository(root).map_err(|error| {
        if error.code() == ErrorCode::NotFound {
            Refusal::new(
                format!(
                    "the project folder {} is not a Git repository",
                    root.display()
                ),
                "Run git init and make a first commit there, or delegate without a worktree.",
            )
        } else {
            Refusal::failed("cannot open the project's Git repository", error.message())
        }
    })?;
    let Some(top) = repository.workdir() else {
        return Err(Refusal::new(
            "the project's Git repository is bare and has no working tree",
            "Use a project with a normal checkout, or delegate without a worktree.",
        ));
    };
    let (top, root) = (real(top)?, real(root)?);
    if top != root {
        return Err(Refusal::new(
            format!(
                "the project folder {} is inside the Git repository {}, not its top folder",
                root.display(),
                top.display()
            ),
            "Delegate from a project registered at the repository's top folder, or without a worktree.",
        ));
    }
    Ok(repository)
}

fn real(path: &Path) -> Result<PathBuf, Refusal> {
    se_proc::canonicalize_path(path)
        .map_err(|error| Refusal::failed(&format!("cannot resolve {}", path.display()), error))
}

/// Git's own name for the worktree: its branch below [`BRANCH_PREFIX`]. It
/// also names a folder in Git's metadata, so it is one plain path part.
fn admin_name(worktree: &ManagedWorktree) -> Result<&str, Refusal> {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    worktree
        .branch
        .strip_prefix(BRANCH_PREFIX)
        .filter(|name| (1..=MAX_NAME_BYTES).contains(&name.len()) && name.bytes().all(plain))
        .ok_or_else(|| {
            Refusal::failed(
                "worktree branch",
                "it must be se/delegate/ and 1 to 64 ASCII letters, digits, hyphens or underscores",
            )
        })
}

/// A worktree inside the repository would show up in the user's own status.
fn refuse_inside(repository: &Repository, home: &Path) -> Result<(), Refusal> {
    let home = real(home)?;
    for folder in repository
        .workdir()
        .into_iter()
        .chain([repository.commondir()])
    {
        if home.starts_with(real(folder)?) {
            return Err(Refusal::new(
                format!(
                    "the StateEngine data home {} is inside the project's repository, so a worktree would nest in it",
                    home.display()
                ),
                "Use a data home outside the repository, or delegate without a worktree.",
            ));
        }
    }
    Ok(())
}

fn refuse_registered(repository: &Repository, name: &str) -> Result<(), Refusal> {
    match registered(repository, name) {
        Ok(false) => Ok(()),
        Ok(true) => Err(Refusal::failed(
            "worktree name",
            format!("Git already has a worktree called {name}"),
        )),
        Err(cause) => Err(Refusal::failed("worktree name", cause)),
    }
}

fn registered(repository: &Repository, name: &str) -> Result<bool, String> {
    match std::fs::symlink_metadata(repository.commondir().join("worktrees").join(name)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("cannot read Git's worktree list: {error}")),
    }
}

/// Make the folders between `home` and the worktree, owner-only, refusing any
/// that is a link, junction or mount instead of a real folder.
fn prepare_parent(home: &Path, path: &Path) -> Result<Vec<DirHandle>, Refusal> {
    let refuse = |at: &Path, what: &str| {
        Refusal::new(
            format!("the managed worktree folder {} {what}", at.display()),
            "Move it aside so StateEngine can make a real folder there, then retry.",
        )
    };
    let below = path
        .strip_prefix(home)
        .map_err(|_| refuse(path, "is outside the data home"))?;
    let mut names = Vec::new();
    for part in below.components() {
        let Component::Normal(name) = part else {
            return Err(refuse(path, "is not a plain path below the data home"));
        };
        names.push(name);
    }
    let Some(leaf) = names.pop() else {
        return Err(refuse(path, "is the data home itself"));
    };
    let open = |error: DirOpError, at: &Path| refuse(at, &format_dir_op_err(&error));
    let mut at = home.to_path_buf();
    let mut held = vec![DirHandle::open_root(home).map_err(|error| open(error, home))?];
    for name in names {
        at.push(name);
        let next = {
            let Some(parent) = held.last() else {
                return Err(refuse(&at, "has no parent folder"));
            };
            if matches!(parent.inspect_child(name), Err(DirOpError::NotFound)) {
                private_folder(&at)
                    .map_err(|error| refuse(&at, &format!("cannot be created: {error}")))?;
            }
            parent
                .open_child_dir(name)
                .map_err(|error| open(error, &at))?
        };
        match next.stat_self() {
            Ok((_, false)) => held.push(next),
            Ok((_, true)) => return Err(refuse(&at, "is a mount point")),
            Err(error) => return Err(refuse(&at, &format!("cannot be read: {error}"))),
        }
    }
    match held.last().map(|parent| parent.inspect_child(leaf)) {
        Some(Err(DirOpError::NotFound)) => Ok(held),
        Some(Err(DirOpError::Io(error))) => Err(refuse(path, &format!("cannot be read: {error}"))),
        Some(Ok(_) | Err(DirOpError::Link(_) | DirOpError::NotDir)) | None => {
            Err(refuse(path, "already exists"))
        }
    }
}

fn private_folder(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    match builder.create(path) {
        // Another delegation made it first; the caller still checks what it is.
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        made => made,
    }
}

/// Open the recorded path only when it is this repository's own linked
/// worktree. The agent could rewrite the folder's `.git` file, so both ends of
/// the link must agree before anything read through it is believed.
fn open_managed(
    repository: &Repository,
    recorded: &ManagedWorktree,
) -> Result<Option<Repository>, String> {
    let name = admin_name(recorded).map_err(|refusal| refusal.reason)?;
    open_linked(repository, &recorded.path, name)
}

/// The worktree Git knows as `name`, when a real folder at `path` is it.
fn open_linked(
    repository: &Repository,
    path: &Path,
    name: &str,
) -> Result<Option<Repository>, String> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot read the worktree folder: {error}")),
        Ok(found) if !found.is_dir() => {
            return Err("the worktree path is not a real folder any more".into());
        }
        Ok(_) => {}
    }
    let parent = path
        .parent()
        .ok_or("the worktree path has no parent folder")?;
    let leaf = path.file_name().unwrap_or(OsStr::new(""));
    match DirHandle::open_root(parent).and_then(|parent| parent.inspect_child(leaf)) {
        Ok(found) if found.kind == ChildKind::Dir && !found.is_mount_root => {}
        Ok(_) => return Err("the worktree path is a link or mount".into()),
        Err(error) => return Err(format_dir_op_err(&error)),
    }
    let worktree = Repository::open_ext(path, RepositoryOpenFlags::NO_SEARCH, &[] as &[&OsStr])
        .map_err(|error| format!("cannot open the worktree: {}", error.message()))?;
    let same = |a: &Path, b: &Path| -> Result<bool, String> {
        Ok(real(a).map_err(|r| r.reason)? == real(b).map_err(|r| r.reason)?)
    };
    let admin = repository.commondir().join("worktrees").join(name);
    if !worktree.is_worktree() || !same(worktree.path(), &admin)? {
        return Err("the folder no longer belongs to the project's repository".into());
    }
    let listed = repository
        .find_worktree(name)
        .map_err(|error| format!("Git cannot read its worktree record: {}", error.message()))?;
    if !same(listed.path(), path)? {
        return Err("Git lists this worktree at another path".into());
    }
    Ok(Some(worktree))
}

fn branch_tip(repository: &Repository, name: &str) -> Result<Option<Oid>, String> {
    match repository.find_branch(name, BranchType::Local) {
        Ok(branch) => branch
            .get()
            .target()
            .map(Some)
            .ok_or_else(|| format!("branch {name} does not point at a commit")),
        Err(error) if error.code() == ErrorCode::NotFound => Ok(None),
        Err(error) => Err(format!("cannot read branch {name}: {}", error.message())),
    }
}

/// Delete the worktree's branch, only while it still points at its base. Git
/// compares that value again as it deletes, so a commit landing in between
/// keeps the branch.
fn drop_branch(repository: &Repository, recorded: &ManagedWorktree) -> Result<(), String> {
    let kept = |why: &str| format!("branch {} was kept: {why}", recorded.branch);
    let mut branch = match repository.find_branch(&recorded.branch, BranchType::Local) {
        Ok(branch) => branch,
        Err(error) if error.code() == ErrorCode::NotFound => return Ok(()),
        Err(error) => return Err(kept(error.message())),
    };
    match branch.get().target() {
        Some(tip) if tip.to_string() == recorded.base => {
            branch.delete().map_err(|error| kept(error.message()))
        }
        Some(_) | None => Err(kept("it moved off its base commit")),
    }
}

/// Take back a creation no agent ever ran in. Only here is an incomplete
/// checkout removed by force, and the link, mount and nested-repository guard
/// still applies. The branch is tried even when the folder or record stays.
fn undo(repository: &Repository, wanted: &ManagedWorktree, name: &str) -> Result<(), String> {
    let folder = match remove_worktree(&wanted.path, true) {
        Ok(_) => Ok(()),
        Err(WorktreeRemoveError::Absent { .. }) => {
            prune_partial_record(repository.commondir(), name, &wanted.path)
        }
        Err(error) => Err(error.summary()),
    };
    both(folder, drop_branch(repository, wanted))
}

/// Two independent steps' outcome, naming every one that failed.
fn both(first: Result<(), String>, second: Result<(), String>) -> Result<(), String> {
    match (first, second) {
        (Err(first), Err(second)) => Err(format!("{first}; {second}")),
        (first, second) => first.and(second),
    }
}

fn reserve(worktree: &ManagedWorktree) -> Result<Flight, String> {
    Flight::hold(
        &MANAGED,
        worktree.path.clone(),
        "an earlier creation or cleanup of this worktree is still running",
    )
}

#[cfg(test)]
mod tests;
