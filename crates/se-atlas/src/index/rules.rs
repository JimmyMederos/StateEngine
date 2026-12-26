//! Which names below a root belong in the index. The walk, the watcher and
//! the live scan all ask [`judge`], so they can never disagree.
//!
//! In order: `.atlasignore` is the user's explicit choice and always wins.
//! Whatever Git tracks is in, whatever folder or rule would leave it out.
//! Then Git's own rules decide (the user's own list, `info/exclude`, then
//! every `.gitignore` from the repository's top down, which may lie above the
//! root). Last, an untracked folder that shows it was written by a tool is
//! dependency or build output.
use crate::index::{
    IndexError, Result,
    custody::{GuardedRead, IndexSourceRoot},
    git::Repository,
};
use ignore::{
    Match,
    gitignore::{Gitignore, GitignoreBuilder},
};
use std::{path::Path, sync::Arc};

/// Rule file bytes read. Past this the rules are unknown, so below that
/// folder only tracked files are certain to be wanted.
pub const MAX_RULE_BYTES: usize = 1 << 20;
const GIT_RULES: &str = ".gitignore";
const ATLAS_RULES: &str = ".atlasignore";

/// Folders only a package manager or framework writes.
const TOOL_FOLDERS: [&str; 3] = ["node_modules", ".venv", ".next"];
/// Outside Git, a folder with one of these common names is output when the
/// manifest of a tool that writes it stands beside it.
const OUTPUT_FOLDERS: [(&str, &[&str]); 4] = [
    ("target", &["Cargo.toml", "pom.xml", "build.sbt"]),
    ("dist", &["package.json", "pyproject.toml", "setup.py"]),
    (
        "build",
        &[
            "package.json",
            "build.gradle",
            "build.gradle.kts",
            "CMakeLists.txt",
            "pyproject.toml",
            "setup.py",
        ],
    ),
    ("vendor", &["go.mod", "composer.json", "Gemfile"]),
];
pub const CACHE_TAG: &str = "CACHEDIR.TAG";
const CACHE_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
pub const PYTHON_ENVIRONMENT: &str = "pyvenv.cfg";

/// Named classes Git reads inside `[...]`, spelled out for the matcher.
const CLASSES: [(&str, &str); 5] = [
    ("[:alpha:]", "a-zA-Z"),
    ("[:digit:]", "0-9"),
    ("[:alnum:]", "a-zA-Z0-9"),
    ("[:lower:]", "a-z"),
    ("[:upper:]", "A-Z"),
];

/// Why a name is not in the index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Why {
    /// The private-file policy: never opened, only named.
    Private,
    /// Private, and Git ignores it too, so nothing expects it here.
    PrivateIgnored,
    /// Not a name every platform and the Atlas protocol can carry.
    Unnameable,
    /// A socket, pipe or device.
    Special,
    /// A folder that could not be listed.
    Unreadable,
    /// A folder that went away or was replaced while it was walked.
    Vanished,
    /// Nested past the depth bound.
    TooDeep,
    /// Below an ignore file too large to read.
    RulesTooLarge,
    /// Below an ignore file that could not be read (e.g. symlink or permissions).
    RulesUnreadable,
    /// An untracked dependency or build folder.
    BuildOutput,
    /// Another worktree of the same repository, which has its own index.
    Worktree,
    AtlasIgnored,
    GitIgnored,
}

/// The compiled lines of one ignore file; none at all costs nothing to ask.
#[derive(Clone, Debug, Default)]
pub(crate) struct Patterns(Option<Gitignore>);

impl Patterns {
    /// Compile `lines`, whose patterns are relative to `base`, counting the
    /// lines the matcher cannot read; Git skips those too. With `fold`,
    /// capitals and small letters are the same.
    fn build<'l>(base: &Path, fold: bool, lines: impl Iterator<Item = &'l str>) -> (Self, u32) {
        let mut builder = GitignoreBuilder::new(base);
        let mut invalid = u32::from(builder.case_insensitive(fold).is_err());
        for line in lines {
            let mut line = line.to_owned();
            for (class, spelled) in CLASSES {
                line = line.replace(class, spelled);
            }
            if builder.add_line(None, &line).is_err() {
                invalid += 1;
            }
        }
        match builder.build() {
            Ok(built) => (Self((!built.is_empty()).then_some(built)), invalid),
            Err(_) => (Self(None), invalid + 1),
        }
    }

    /// Compile the bytes of one ignore file, `None` when it is too large.
    pub fn read(base: &Path, fold: bool, bytes: Option<&[u8]>, notes: &mut RuleNotes) -> Self {
        let Some(bytes) = bytes.filter(|bytes| bytes.len() <= MAX_RULE_BYTES) else {
            notes.oversized += 1;
            notes.unreadable += 1;
            return Self::default();
        };
        let text = String::from_utf8_lossy(bytes);
        let lines = text.strip_prefix('\u{feff}').unwrap_or(&text).lines();
        // A lone `!` keeps nothing for Git, but everything for the matcher.
        let lines = lines.filter(|line| line.trim_end() != "!");
        let (built, invalid) = Self::build(base, fold, lines);
        notes.invalid_lines += invalid;
        built
    }

    /// `Some(true)` to leave the name out, `Some(false)` to keep it (`!name`).
    pub fn verdict(&self, absolute: &Path, directory: bool) -> Option<bool> {
        match self.0.as_ref()?.matched(absolute, directory) {
            Match::None => None,
            Match::Ignore(_) => Some(true),
            Match::Whitelist(_) => Some(false),
        }
    }
}

/// What to do with one name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Keep,
    /// Enter this folder for its tracked files; the rest is out, and why.
    OnlyTracked(Why),
    Skip(Why),
}

/// One folder on the way down, and what it says about the names below it.
#[derive(Debug)]
pub struct Level {
    path: String,
    git: Patterns,
    atlas: Patterns,
    /// Set where a repository's worktree starts.
    repository: Option<Arc<Repository>>,
    only_tracked: Option<Why>,
}

/// What reading a folder's rule files ran into.
#[derive(Clone, Copy, Debug, Default)]
pub struct RuleNotes {
    pub invalid_lines: u32,
    pub unreadable: u32,
    pub oversized: u32,
}

/// Whether a folder, and the folder it is in, hold a file of a given name.
pub struct Neighbours<'a> {
    pub inside: &'a dyn Fn(&str) -> bool,
    pub beside: &'a dyn Fn(&str) -> bool,
    /// What Git says of a worktree that starts in the folder.
    pub repository: &'a dyn Fn() -> Option<Arc<Repository>>,
}

impl Level {
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn repository(&self) -> Option<&Arc<Repository>> {
        self.repository.as_ref()
    }

    /// Read what the folder `path` says, `verdict` being what [`judge`] said
    /// of the folder itself. `Err` holds why it is left out after all.
    pub fn open(
        root: &IndexSourceRoot,
        above: &[&Level],
        path: &str,
        verdict: Verdict,
        near: &Neighbours<'_>,
    ) -> Result<(std::result::Result<Self, Why>, RuleNotes)> {
        let starts = (near.inside)(".git");
        let absolute = root.physical_root().join(path);
        if starts
            && home(above).is_some_and(|(_, home)| home.repeats(&absolute))
            && atlas_said(above, &absolute, true) != Some(false)
        {
            return Ok((Err(Why::Worktree), RuleNotes::default()));
        }
        let repository = (path.is_empty() || starts)
            .then(|| (near.repository)())
            .flatten();
        let mut notes = repository
            .as_ref()
            .map_or(RuleNotes::default(), |found| found.notes);
        let mut only_tracked = match (&repository, verdict) {
            // A worktree of its own is judged by its own index.
            (Some(found), _) => found.ignored.then_some(Why::GitIgnored),
            (None, Verdict::Keep) => None,
            (None, Verdict::OnlyTracked(why)) => Some(why),
            (None, Verdict::Skip(why)) => return Ok((Err(why), notes)),
        };
        if only_tracked.is_none() && !path.is_empty() && tool_output(root, above, path, near)? {
            if !tracks(above, path, true) {
                return Ok((Err(Why::BuildOutput), notes));
            }
            only_tracked = Some(Why::BuildOutput);
        }
        let governs = repository.as_ref().or(home(above).map(|(_, home)| home));
        let fold = governs.is_some_and(|governs| governs.fold);
        let git = rule_file(root, (path, GIT_RULES), fold, near, &mut notes)?;
        let atlas = rule_file(root, (path, ATLAS_RULES), fold, near, &mut notes)?;
        if notes.oversized > 0 {
            only_tracked = Some(Why::RulesTooLarge);
        } else if notes.unreadable > 0 {
            only_tracked = Some(Why::RulesUnreadable);
        }
        let level = Self {
            path: path.to_owned(),
            git,
            atlas,
            repository,
            only_tracked,
        };
        Ok((Ok(level), notes))
    }
}

fn joined(folder: &str, name: &str) -> String {
    if folder.is_empty() {
        name.to_owned()
    } else {
        format!("{folder}/{name}")
    }
}

/// One rule file, read through custody. One that is absent, private or
/// unreadable applies no rules; only a changed root is an error.
fn rule_file(
    root: &IndexSourceRoot,
    (folder, name): (&str, &str),
    fold: bool,
    near: &Neighbours<'_>,
    notes: &mut RuleNotes,
) -> Result<Patterns> {
    if !(near.inside)(name) {
        return Ok(Patterns::default());
    }
    let file = match root.read_guarded_file(&joined(folder, name)) {
        Ok(GuardedRead::Source(file)) => file,
        Ok(GuardedRead::Absent | GuardedRead::Denied) => return Ok(Patterns::default()),
        Ok(GuardedRead::Refused) => {
            notes.unreadable += 1;
            return Ok(Patterns::default());
        }
        Err(_) => {
            root.check()?;
            notes.unreadable += 1;
            return Ok(Patterns::default());
        }
    };
    let whole = (!file.prefix_only).then_some(file.bytes.as_slice());
    let base = root.physical_root().join(folder);
    Ok(Patterns::read(&base, fold, whole, notes))
}

/// Whether a file of this name tells which tool writes the folders beside it.
pub(crate) fn is_manifest(name: &str) -> bool {
    let mut beside = OUTPUT_FOLDERS.iter().flat_map(|(_, beside)| beside.iter());
    beside.any(|manifest| *manifest == name)
}

/// Whether the folder shows that a tool wrote it. A rule that keeps the
/// folder (`!build/`) is the user's word that it is source.
fn tool_output(
    root: &IndexSourceRoot,
    above: &[&Level],
    path: &str,
    near: &Neighbours<'_>,
) -> Result<bool> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let evidence = TOOL_FOLDERS.contains(&name)
        || (near.inside)(PYTHON_ENVIRONMENT)
        || ((near.inside)(CACHE_TAG) && cache_tag(root, path)?)
        || (home(above).is_none()
            && OUTPUT_FOLDERS
                .iter()
                .filter(|(folder, _)| *folder == name)
                .any(|(_, beside)| beside.iter().any(|manifest| (near.beside)(manifest))));
    let absolute = root.physical_root().join(path);
    Ok(evidence && said(above, &absolute, true) != Some(false))
}

/// Whether the folder's `CACHEDIR.TAG` is the real marker.
fn cache_tag(root: &IndexSourceRoot, folder: &str) -> Result<bool> {
    match root.read_guarded_file(&joined(folder, CACHE_TAG)) {
        Ok(GuardedRead::Source(file)) => Ok(file.bytes.starts_with(CACHE_SIGNATURE)),
        Ok(GuardedRead::Absent | GuardedRead::Denied | GuardedRead::Refused) => Ok(false),
        Err(_) => root.check().map(|()| false).map_err(IndexError::Io),
    }
}

/// Where the worktree holding the last level starts.
fn home<'l>(levels: &[&'l Level]) -> Option<(usize, &'l Arc<Repository>)> {
    levels
        .iter()
        .enumerate()
        .rev()
        .find_map(|(at, level)| level.repository.as_ref().map(|found| (at, found)))
}

/// Whether the governing repository tracks `path`, or for a folder anything
/// below it.
fn tracks(levels: &[&Level], path: &str, directory: bool) -> bool {
    let Some((at, repository)) = home(levels) else {
        return false;
    };
    let base = levels.get(at).map_or("", |level| level.path.as_str());
    let inner = path.strip_prefix(base).unwrap_or(path);
    let inner = inner.strip_prefix('/').unwrap_or(inner);
    repository.tracked().is_some_and(|tracked| {
        tracked.kind(inner).is_some() || (directory && tracked.holds_below(inner))
    })
}

/// What the last matching `.atlasignore` line says; deeper files come last.
fn atlas_said(levels: &[&Level], absolute: &Path, directory: bool) -> Option<bool> {
    let mut deepest = levels.iter().rev();
    deepest.find_map(|level| level.atlas.verdict(absolute, directory))
}

/// What the ignore rules say of a name, `.atlasignore` before Git's.
fn said(levels: &[&Level], absolute: &Path, directory: bool) -> Option<bool> {
    let git = || {
        // An outer repository's rules stop where another worktree starts.
        let (start, outside) = match home(levels) {
            Some((at, repository)) => (at, repository.outside.as_slice()),
            None => (0, [].as_slice()),
        };
        let own = levels.get(start..).unwrap_or_default();
        let mut deepest = own.iter().rev().map(|level| &level.git).chain(outside);
        deepest.find_map(|patterns| patterns.verdict(absolute, directory))
    };
    atlas_said(levels, absolute, directory).or_else(git)
}

/// Whether `path`, a direct child of the last of `levels`, belongs in the
/// index. `levels` runs from the root down.
pub fn judge(root: &IndexSourceRoot, levels: &[&Level], path: &str, directory: bool) -> Verdict {
    let absolute = root.physical_root().join(path);
    let explicit = atlas_said(levels, &absolute, directory);
    let inherited = levels.last().and_then(|level| level.only_tracked);
    let why = match (explicit, inherited) {
        (Some(true), _) => return Verdict::Skip(Why::AtlasIgnored),
        (Some(false), _) => None,
        (None, Some(why)) => Some(why),
        (None, None) => {
            (said(levels, &absolute, directory) == Some(true)).then_some(Why::GitIgnored)
        }
    };
    match why {
        None => Verdict::Keep,
        Some(why) if !tracks(levels, path, directory) => Verdict::Skip(why),
        Some(why) if directory => Verdict::OnlyTracked(why),
        Some(_) => Verdict::Keep,
    }
}
