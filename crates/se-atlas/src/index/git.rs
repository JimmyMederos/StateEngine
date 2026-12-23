//! What a repository says about its own files: the names Git tracks and the
//! ignore rules kept inside the Git directory. Everything is read through
//! retained no-follow handles and nothing is ever locked or written. Missing
//! or unusual metadata is stated as such, never taken for an empty list.
mod entries;

pub use entries::{Tracked, TrackedKind};

use crate::index::rules::{self, Patterns};
use se_proc::NativeSourceRoot;
use std::{
    io::{self, Read},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

/// Bytes read from one small Git metadata file.
const MAX_FILE: u64 = 64 * 1024;
/// Largest index read: about a million tracked files.
const MAX_INDEX: u64 = 128 << 20;

/// A worktree's Git directory, held through custody.
pub struct GitDir {
    pub root: NativeSourceRoot,
    /// Its spelling, to resolve a relative `commondir` against.
    path: PathBuf,
}

impl GitDir {
    /// The `.git` directory of the worktree at `source`, or the one a linked
    /// worktree's or submodule's `.git` file names.
    pub fn of(source: &Path) -> Option<Self> {
        Self::within(&NativeSourceRoot::open(source).ok()?, source)
    }

    fn within(tree: &NativeSourceRoot, spelled: &Path) -> Option<Self> {
        if read_text(tree, ".git/HEAD", MAX_FILE).is_some() {
            return Some(Self {
                root: tree.subroot(".git").ok()?,
                path: spelled.join(".git"),
            });
        }
        let text = read_text(tree, ".git", MAX_FILE)?;
        let path = resolve(spelled, text.trim().strip_prefix("gitdir:")?.trim())?;
        Some(Self {
            root: NativeSourceRoot::open(&path).ok()?,
            path,
        })
    }

    /// Whether this is not the `.git` folder inside `source` itself.
    pub fn is_linked(&self, source: &Path) -> bool {
        self.path != source.join(".git")
    }

    /// The directory linked worktrees share, when it is not this one.
    pub fn common(&self) -> Option<NativeSourceRoot> {
        let text = read_text(&self.root, "commondir", MAX_FILE)?;
        NativeSourceRoot::open(&resolve(&self.path, text.trim())?).ok()
    }

    pub fn read(&self, path: &str) -> Option<String> {
        read_text(&self.root, path, MAX_FILE)
    }
}

/// A Git-written path, absolute or relative to `base`, with `.` and `..`
/// resolved by name: custody opens only absolute, normalized roots.
fn resolve(base: &Path, spelling: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in base.join(spelling).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir if !out.pop() => return None,
            Component::ParentDir => {}
            other => out.push(other),
        }
    }
    out.is_absolute().then_some(out)
}

/// One Git metadata file as text, or `None` when it is missing, not text,
/// longer than `limit`, or replaced while it was read.
pub fn read_text(root: &NativeSourceRoot, path: &str, limit: u64) -> Option<String> {
    let mut file = root.open_relative(path).ok()??;
    let mut text = String::new();
    (&mut file).take(limit + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= limit && file.validate_name().ok()?).then_some(text)
}

/// What decides that a file kept from an earlier look is still the same one.
type Stamp = Option<([u8; 16], u64, i128)>;

/// One repository's say over the files below its worktree.
#[derive(Debug)]
pub struct Repository {
    /// The tracked names, or why they are unknown.
    pub tracked: Result<Tracked, &'static str>,
    /// Rules of `info/exclude`, which rank below every `.gitignore`.
    pub(crate) exclude: Patterns,
    stamp: [Stamp; 2],
}

impl Repository {
    /// Whether `other` was read from the same `info/exclude`.
    pub fn same_rules(&self, other: &Self) -> bool {
        self.stamp[1] == other.stamp[1]
    }

    pub fn tracked(&self) -> Option<&Tracked> {
        self.tracked.as_ref().ok()
    }

    /// The repository whose worktree is `folder` (empty for the root), read
    /// again only when Git replaced its files since `known`. `None` when the
    /// folder is no worktree.
    pub(crate) fn read(
        root: &NativeSourceRoot,
        spelled: &Path,
        folder: &str,
        known: Option<Arc<Self>>,
    ) -> Option<Arc<Self>> {
        let nested;
        let (tree, spelled) = if folder.is_empty() {
            (root, spelled.to_path_buf())
        } else {
            nested = root.subroot(folder).ok()?;
            (&nested, spelled.join(folder))
        };
        let git = GitDir::within(tree, &spelled)?;
        let common = git.common();
        let shared = common.as_ref().unwrap_or(&git.root);
        let stamp = [stamp(&git.root, "index"), stamp(shared, "info/exclude")];
        if let Some(known) = known.filter(|known| known.stamp == stamp) {
            return Some(known);
        }
        let exclude = read_text(shared, "info/exclude", rules::MAX_RULE_BYTES as u64);
        Some(Arc::new(Self {
            tracked: read_index(&git.root),
            exclude: Patterns::build(&spelled, exclude.as_deref().unwrap_or_default().lines()).0,
            stamp,
        }))
    }
}

fn stamp(root: &NativeSourceRoot, path: &str) -> Stamp {
    let facts = root.open_relative(path).ok()??.opened_revision();
    Some((facts.file, facts.size, i128::from(facts.mtime_unix_nanos)))
}

/// Git replaces its index by rename, so an opened one is whole. A repository
/// with no index yet tracks nothing.
fn read_index(git: &NativeSourceRoot) -> Result<Tracked, &'static str> {
    let bytes = match git.open_relative("index") {
        Ok(None) => return Ok(Tracked::default()),
        Ok(Some(file)) if file.opened_revision().size > MAX_INDEX => {
            return Err("Git's index is larger than Atlas reads");
        }
        Ok(Some(mut file)) => read_whole(&mut file),
        Err(error) => Err(error),
    };
    let bytes = bytes.map_err(|_| entries::Unread::Damaged.reason())?;
    entries::parse(&bytes).map_err(entries::Unread::reason)
}

fn read_whole(file: &mut se_proc::NativeRootFile<'_>) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(MAX_INDEX).read_to_end(&mut bytes)?;
    Ok(bytes)
}
