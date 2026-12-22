//! The files recent commits touched, walked from `HEAD` along first parents.
//! A repository without commits, or no repository at all, has no history,
//! which is an answer and not a failure. Nothing here reads file contents.
use crate::backend::open_repository;
use git2::{Commit, ErrorCode, ObjectType, Oid, Repository, Tree, TreeEntry};
use std::{collections::HashSet, path::Path, time::Instant};

/// How far back a walk goes and how large a commit may be to say anything.
#[derive(Clone, Copy, Debug)]
pub struct HistoryLimits {
    pub commits: usize,
    /// A commit touching more files is a bulk change; its files are not listed.
    pub files_per_commit: usize,
}

/// One commit and the files it touched, relative to the walked root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitFiles {
    /// The raw object id.
    pub oid: Vec<u8>,
    pub unix_seconds: i64,
    /// Empty for a merge, a bulk change and the cut end of a shallow clone.
    pub files: Vec<String>,
}

/// One bounded read of recent history.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct History {
    /// Commits in range, newest first; the first is `HEAD`.
    pub window: Vec<Vec<u8>>,
    /// The deadline left `window` short of the range.
    pub window_cut: bool,
    /// Commits of the window the caller did not know, newest first.
    pub read: Vec<CommitFiles>,
    /// Commits whose objects could not be read.
    pub unreadable: usize,
    /// The deadline left unknown commits of the window unread.
    pub unread: bool,
}

/// Read the commits in range that `known` does not hold. `None` when `root`
/// has no Git repository, no working tree or no commit yet.
pub fn recent_history(
    root: &Path,
    limits: HistoryLimits,
    known: &HashSet<Vec<u8>>,
    deadline: Instant,
) -> Result<Option<History>, String> {
    let repository = match open_repository(root) {
        Ok(repository) => repository,
        Err(error) if error.code() == ErrorCode::NotFound => return Ok(None),
        Err(error) => return Err(error.message().to_owned()),
    };
    let head = match repository.head().and_then(|head| head.peel_to_commit()) {
        Ok(head) => head,
        Err(error) if matches!(error.code(), ErrorCode::UnbornBranch | ErrorCode::NotFound) => {
            return Ok(None);
        }
        Err(error) => return Err(error.message().to_owned()),
    };
    let Some(below) = below(&repository, root)? else {
        return Ok(None);
    };
    let mut found = History::default();
    let mut unknown = Vec::new();
    let mut next = Some(head);
    while let Some(commit) = next.take() {
        if found.window.len() == limits.commits {
            break;
        }
        // `HEAD` itself is always read, so repeated calls make progress.
        if !found.window.is_empty() && Instant::now() >= deadline {
            found.window_cut = true;
            break;
        }
        let oid = commit.id().as_bytes().to_vec();
        if !known.contains(&oid) {
            unknown.push(commit.id());
        }
        found.window.push(oid);
        next = match commit.parent(0) {
            Ok(parent) => Some(parent),
            // The first commit, or a parent this clone does not hold.
            Err(error) if error.code() == ErrorCode::NotFound || commit.parent_count() == 0 => None,
            Err(_) => {
                found.unreadable += 1;
                None
            }
        };
    }
    for oid in unknown {
        if !found.read.is_empty() && Instant::now() >= deadline {
            found.unread = true;
            break;
        }
        match read_commit(&repository, oid, &below, limits.files_per_commit) {
            Ok(commit) => found.read.push(commit),
            Err(_) => found.unreadable += 1,
        }
    }
    Ok(Some(found))
}

/// `root` inside its working tree as a slash-ended prefix, empty at the top.
fn below(repository: &Repository, root: &Path) -> Result<Option<String>, String> {
    let Some(top) = repository.workdir() else {
        return Ok(None);
    };
    let real = |path: &Path| {
        path.canonicalize()
            .map_err(|error| format!("cannot identify the working tree: {error}"))
    };
    let (top, root) = (real(top)?, real(root)?);
    let Ok(below) = root.strip_prefix(&top) else {
        return Ok(None);
    };
    let mut prefix = String::new();
    for part in below.components() {
        let Some(part) = part.as_os_str().to_str() else {
            return Err("the project folder's path inside its repository is not UTF-8".into());
        };
        prefix.push_str(part);
        prefix.push('/');
    }
    Ok(Some(prefix))
}

fn read_commit(
    repository: &Repository,
    oid: Oid,
    below: &str,
    cap: usize,
) -> Result<CommitFiles, git2::Error> {
    let commit = repository.find_commit(oid)?;
    let files = match commit.parent_count() {
        // The oldest commit of a shallow clone holds the whole tree, not a change.
        0 if repository.is_shallow() => None,
        0 => touched(repository, None, &commit, cap)?,
        1 => match commit.parent(0) {
            Ok(parent) => touched(repository, Some(&parent), &commit, cap)?,
            Err(error) if error.code() == ErrorCode::NotFound => None,
            Err(error) => return Err(error),
        },
        _ => None,
    };
    let inside = |path: String| path.strip_prefix(below).map(str::to_owned);
    Ok(CommitFiles {
        oid: oid.as_bytes().to_vec(),
        unix_seconds: commit.time().seconds(),
        files: files
            .unwrap_or_default()
            .into_iter()
            .filter_map(inside)
            .collect(),
    })
}

/// Files that differ between two commits' trees, or `None` past `cap`. Equal
/// subtrees are never opened and the walk stops at the cap, so a bulk commit
/// costs no more than a small one.
fn touched(
    repository: &Repository,
    before: Option<&Commit<'_>>,
    after: &Commit<'_>,
    cap: usize,
) -> Result<Option<Vec<String>>, git2::Error> {
    let mut walk = TreeWalk {
        files: Vec::new(),
        count: 0,
        folders: vec![Folder {
            prefix: String::new(),
            before: before.map(Commit::tree_id),
            after: Some(after.tree_id()),
        }],
    };
    while let Some(folder) = walk.folders.pop() {
        let open = |oid: Option<Oid>| oid.map(|oid| repository.find_tree(oid)).transpose();
        let (before, after) = (open(folder.before)?, open(folder.after)?);
        let twin = |tree: Option<&Tree<'_>>, entry: &TreeEntry<'_>| {
            tree.and_then(|tree| tree.get_name_bytes(entry.name_bytes()))
                .map(|twin| Side::of(&twin))
        };
        for entry in after.iter().flat_map(Tree::iter) {
            let was = twin(before.as_ref(), &entry);
            walk.compare(
                &folder.prefix,
                entry.name_bytes(),
                was,
                Some(Side::of(&entry)),
            );
            if walk.count > cap {
                return Ok(None);
            }
        }
        for entry in before.iter().flat_map(Tree::iter) {
            if twin(after.as_ref(), &entry).is_none() {
                walk.compare(
                    &folder.prefix,
                    entry.name_bytes(),
                    Some(Side::of(&entry)),
                    None,
                );
            }
            if walk.count > cap {
                return Ok(None);
            }
        }
    }
    Ok(Some(walk.files))
}

/// A folder that differs between the two trees.
struct Folder {
    prefix: String,
    before: Option<Oid>,
    after: Option<Oid>,
}

/// One name on one side of the comparison.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Side {
    oid: Oid,
    mode: i32,
    kind: Option<ObjectType>,
}

impl Side {
    fn of(entry: &TreeEntry<'_>) -> Self {
        Self {
            oid: entry.id(),
            mode: entry.filemode(),
            kind: entry.kind(),
        }
    }

    fn folder(self) -> Option<Oid> {
        (self.kind == Some(ObjectType::Tree)).then_some(self.oid)
    }

    fn is_file(self) -> bool {
        self.kind == Some(ObjectType::Blob)
    }
}

struct TreeWalk {
    files: Vec<String>,
    /// Files found, those whose names are not UTF-8 included.
    count: usize,
    folders: Vec<Folder>,
}

impl TreeWalk {
    fn compare(&mut self, prefix: &str, name: &[u8], before: Option<Side>, after: Option<Side>) {
        if before == after {
            return;
        }
        let sides = [before, after];
        let is_file = sides.iter().flatten().any(|side| side.is_file());
        self.count += usize::from(is_file);
        // A name that is not UTF-8 is never an indexed path.
        let Ok(name) = std::str::from_utf8(name) else {
            return;
        };
        if is_file {
            self.files.push(format!("{prefix}{name}"));
        }
        let [before, after] = sides.map(|side| side.and_then(Side::folder));
        if before.is_some() || after.is_some() {
            self.folders.push(Folder {
                prefix: format!("{prefix}{name}/"),
                before,
                after,
            });
        }
    }
}
