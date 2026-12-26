//! What a repository says about its own files: the names Git tracks and the
//! ignore rules kept outside the folder that is read, which may be only a part
//! of the worktree. Everything is read through retained no-follow handles and
//! nothing is ever locked or written. Missing or unusual metadata is stated as
//! such, never taken for an empty list.
mod entries;

pub use entries::{Tracked, TrackedKind};

use crate::index::rules::{self, Patterns, RuleNotes};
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
        NativeSourceRoot::open(&self.shared()?).ok()
    }

    fn shared(&self) -> Option<PathBuf> {
        resolve(&self.path, self.read("commondir")?.trim())
    }

    /// The directory every worktree of this repository shares, by its real
    /// name.
    fn home(&self) -> Option<PathBuf> {
        let shared = self.shared().unwrap_or_else(|| self.path.clone());
        se_proc::canonicalize_path(shared).ok()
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

/// One repository's say over the files below one folder of its worktree.
#[derive(Debug)]
pub struct Repository {
    /// The tracked names below the folder, or why they are unknown.
    pub tracked: Result<Tracked, &'static str>,
    index: Stamp,
    /// The same for every worktree of one repository.
    home: Option<PathBuf>,
    /// Git's ignore files kept outside the folder, highest rank first: each
    /// `.gitignore` above it, `info/exclude`, then the user's own list.
    files: Vec<RuleFile>,
    /// Whether the rules read capitals and small letters as the same.
    pub(crate) fold: bool,
    pub(crate) outside: Vec<Patterns>,
    pub(crate) notes: RuleNotes,
    /// Those rules leave out the folder itself, so only tracked files are in.
    pub(crate) ignored: bool,
}

/// The folder an ignore file's patterns are relative to, and its bytes: none
/// when it is absent, `None` when it cannot be read.
type RuleFile = (PathBuf, Option<Vec<u8>>);

impl Repository {
    /// Whether `other` was read from the same ignore files.
    pub fn same_rules(&self, other: &Self) -> bool {
        self.files == other.files && self.fold == other.fold
    }

    pub fn tracked(&self) -> Option<&Tracked> {
        self.tracked.as_ref().ok()
    }

    /// Whether this repository has a say here at all. A folder it ignores
    /// and tracks nothing of was opened by someone who wants it read.
    pub(crate) fn governs(&self) -> bool {
        !self.ignored || self.tracked().is_some_and(|tracked| !tracked.is_empty())
    }

    /// Whether `folder` is another worktree of this repository. One without
    /// files of its own here, such as a bare one, leaves them to the project.
    pub(crate) fn repeats(&self, folder: &Path) -> bool {
        self.tracked().is_none_or(|tracked| !tracked.is_empty())
            && GitDir::of(folder)
                .and_then(|git| git.home())
                .is_some_and(|home| self.home == Some(home))
    }

    /// The repository that holds `folder` (empty for the root), parsed again
    /// only when its files changed since `known`. The root may lie anywhere in
    /// a worktree; any other folder must be where one starts. `list` is the
    /// user's own ignore list.
    pub(crate) fn read(
        root: &NativeSourceRoot,
        spelled: &Path,
        folder: &str,
        list: Option<PathBuf>,
        known: Option<Arc<Self>>,
    ) -> Option<Arc<Self>> {
        let nested;
        let (tree, spelled) = if folder.is_empty() {
            (root, spelled.to_path_buf())
        } else {
            nested = root.subroot(folder).ok()?;
            (&nested, spelled.join(folder))
        };
        let above = || spelled.ancestors().skip(1);
        let (git, top) = match GitDir::within(tree, &spelled) {
            Some(git) => (git, spelled.as_path()),
            None if folder.is_empty() => above().find_map(|at| Some((GitDir::of(at)?, at)))?,
            None => return None,
        };
        let mut parts = spelled.strip_prefix(top).ok()?.components();
        let within = parts.try_fold(String::new(), |path, part| {
            Some(path + part.as_os_str().to_str()? + "/")
        })?;
        let mut files: Vec<RuleFile> = above()
            .take_while(|at| at.starts_with(top))
            .map(|at| (at.to_path_buf(), rule_bytes(&at.join(".gitignore"))))
            .collect();
        let home = git.home();
        let shared = git.shared().unwrap_or(git.path);
        let fold = folds_case(&shared);
        let lists = std::iter::once(shared.join("info/exclude")).chain(list);
        files.extend(lists.map(|list| (top.to_path_buf(), linked_rules(&top.join(list)))));
        let index = stamp(&git.root, "index");
        let same =
            |known: &Arc<Self>| known.index == index && known.files == files && known.fold == fold;
        if let Some(known) = known.filter(same) {
            return Some(known);
        }
        let mut notes = RuleNotes::default();
        let mut outside = Vec::new();
        for (base, bytes) in &files {
            notes.unreadable += u32::from(bytes.is_none());
            let bytes = bytes.as_deref().unwrap_or_default();
            outside.push(Patterns::read(base, fold, Some(bytes), &mut notes));
        }
        // The nth folder up from here is judged by the files above it only.
        let mut folders = spelled.ancestors().take_while(|at| *at != top).enumerate();
        let ignored = folders.any(|(at, folder)| {
            let mut above = outside.iter().skip(at);
            above.find_map(|rules| rules.verdict(folder, true)) == Some(true)
        });
        Some(Arc::new(Self {
            tracked: read_index(&git.root, &within),
            index,
            home,
            files,
            fold,
            outside,
            notes,
            ignored,
        }))
    }
}

/// Whether Git takes `Build` and `build` for one name in the repository that
/// keeps its settings in `shared`. `git init` writes so (`core.ignorecase`)
/// where the disk does, as on macOS and Windows.
fn folds_case(shared: &Path) -> bool {
    let settings = NativeSourceRoot::open(shared).ok();
    let settings = settings.and_then(|root| read_text(&root, "config", MAX_FILE));
    let (mut core, mut folds) = (false, false);
    for raw in settings.unwrap_or_default().lines() {
        // Strip unquoted `#` or `;` comments before parsing section/key/value.
        let line = raw.split(['#', ';']).next().unwrap_or(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(section) = line.strip_prefix('[') {
            core = section
                .trim_end_matches(']')
                .trim()
                .eq_ignore_ascii_case("core");
            continue;
        }
        // A setting without a value is on.
        let (name, value) = line.split_once('=').unwrap_or((line, "true"));
        if core && name.trim().eq_ignore_ascii_case("ignorecase") {
            let on = ["true", "yes", "on", "1"];
            folds = on.iter().any(|on| value.trim().eq_ignore_ascii_case(on));
        }
    }
    folds
}

/// The bytes of a list that is not part of any checkout. Like Git, and unlike
/// for a `.gitignore`, this follows a link; one to no file is an empty list.
fn linked_rules(list: &Path) -> Option<Vec<u8>> {
    let list = se_proc::canonicalize_path(list).ok();
    let file = list.filter(|list| list.is_file());
    file.map_or_else(|| Some(Vec::new()), |list| rule_bytes(&list))
}

/// The bytes of one ignore file, one too many when it is too large.
fn rule_bytes(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let folder = NativeSourceRoot::open(path.parent()?).ok()?;
    if let Some(file) = folder.open_relative(path.file_name()?.to_str()?).ok()? {
        let mut file = file.take(rules::MAX_RULE_BYTES as u64 + 1);
        file.read_to_end(&mut bytes).ok()?;
    }
    Some(bytes)
}

fn stamp(root: &NativeSourceRoot, path: &str) -> Stamp {
    let facts = root.open_relative(path).ok()??.opened_revision();
    Some((facts.file, facts.size, facts.mtime_unix_nanos))
}

/// Git replaces its index by rename, so an opened one is whole. A repository
/// with no index yet tracks nothing. Only names starting with `within` are
/// kept, without it.
fn read_index(git: &NativeSourceRoot, within: &str) -> Result<Tracked, &'static str> {
    let bytes = match git.open_relative("index") {
        Ok(None) => return Ok(Tracked::default()),
        Ok(Some(file)) if file.opened_revision().size > MAX_INDEX => {
            return Err("Git's index is larger than Atlas reads");
        }
        Ok(Some(mut file)) => read_whole(&mut file),
        Err(error) => Err(error),
    };
    let bytes = bytes.map_err(|_| entries::Unread::Damaged.reason())?;
    entries::parse(&bytes)
        .and_then(|all| all.below(within))
        .map_err(entries::Unread::reason)
}

fn read_whole(file: &mut se_proc::NativeRootFile<'_>) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(MAX_INDEX).read_to_end(&mut bytes)?;
    Ok(bytes)
}
