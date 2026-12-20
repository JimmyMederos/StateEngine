//! Streaming no-follow discovery. Directories are enumerated through retained
//! handles; `.gitignore` and `.atlasignore` are read through the same guarded
//! custody as source files, and the `ignore` crate only matches names.
use crate::index::{
    IndexError, Result,
    custody::{self, GuardedRead, IndexSourceRoot},
    policy,
};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use se_proc::{NativeRootDirectory, NativeSourceEntry, NativeSourceKind};
use std::{io, path::Path, time::Instant};

const MAX_DEPTH: usize = 128;
const MAX_DIRECTORIES: u32 = 65_536;
const MAX_IGNORE_BYTES: usize = 64 * 1024;
const IGNORE_FILES: [&str; 2] = [".gitignore", ".atlasignore"];

/// Caller-supplied discovery bounds and patterns.
#[derive(Clone, Debug)]
pub struct WalkOptions {
    /// Gitignore-syntax patterns applied below every ignore file.
    pub global_patterns: Vec<String>,
    /// Discovery stops, incomplete, once this many files are found.
    pub max_files: usize,
    /// Discovery stops, incomplete, once this instant has passed.
    pub deadline: Option<Instant>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            global_patterns: Vec::new(),
            max_files: 200_000,
            deadline: None,
        }
    }
}

/// Everything discovery saw. Skips are counted by reason, never folded
/// together, and `complete` is false when a bound stopped the walk early.
#[derive(Debug, Default)]
pub struct Discovery {
    /// Root-relative slash-separated file paths, sorted.
    pub files: Vec<String>,
    /// Root-relative directories entered, empty ones included, in walk order.
    pub directories: Vec<String>,
    pub denied: u32,
    pub ignored: u32,
    pub links: u32,
    /// Names that are not portable UTF-8 path components (see the custody
    /// rule), such as a Windows device name.
    pub unnameable: u32,
    /// Ignore-file lines the matcher could not compile, skipped like Git does.
    pub invalid_ignore_lines: u32,
    /// Ignore files that could not be read through custody (a link, a
    /// device, no permission); their rules were not applied.
    pub unreadable_ignore_files: u32,
    /// Ignore files exceeding 64 KiB; their governed subtrees fail closed with
    /// partial coverage while unaffected subtrees continue.
    pub oversized_ignore_files: u32,
    /// Directories that disappeared or were replaced between listing and
    /// entering them, or while they were listed.
    pub vanished_dirs: u32,
    /// Directories the walker had no permission to list.
    pub unreadable_dirs: u32,
    /// Directories custody refused to enter, such as one swapped for a link,
    /// and directories nested past the depth bound; each is skipped with
    /// everything below it while the rest of the tree is still walked.
    pub refused_dirs: u32,
    /// False when a bound stopped the walk or any directory was skipped.
    pub complete: bool,
}

struct Frame<'a> {
    path: String,
    cursor: NativeRootDirectory<'a>,
    pending: std::vec::IntoIter<NativeSourceEntry>,
    rules: Vec<Gitignore>,
}

enum FrameOpen<'a> {
    Opened(Box<Frame<'a>>),
    Vanished,
    /// Directory holds an oversized (>64 KiB) ignore file; fail closed for its
    /// subtree so ignored files below it are never exposed.
    OversizedIgnore,
}

/// Walk the registered root depth-first without following any link.
pub fn discover(root: &IndexSourceRoot, options: &WalkOptions) -> Result<Discovery> {
    discover_for_watch(root, options).map_err(|failure| failure.error)
}

/// A failed walk retains the directories it safely opened for a recovery watch.
pub struct DiscoveryFailure {
    pub error: IndexError,
    pub directories: Vec<String>,
}

/// Walk the root, retaining watch targets even if discovery cannot finish.
pub fn discover_for_watch(
    root: &IndexSourceRoot,
    options: &WalkOptions,
) -> std::result::Result<Discovery, DiscoveryFailure> {
    let mut out = Discovery::default();
    if let Err(error) = walk(root, options, &mut out) {
        return Err(DiscoveryFailure {
            error,
            directories: out.directories,
        });
    }
    out.files.sort_unstable();
    Ok(out)
}

fn walk(root: &IndexSourceRoot, options: &WalkOptions, out: &mut Discovery) -> Result<()> {
    let physical = root.physical_root();
    let global = build_rules(physical, options.global_patterns.iter().map(String::as_str))?;
    out.invalid_ignore_lines += global.1;
    let top = match open_frame(root, String::new(), out)? {
        FrameOpen::Opened(frame) => *frame,
        FrameOpen::Vanished => {
            let gone = io::Error::new(io::ErrorKind::NotFound, "the source root is gone");
            return Err(gone.into());
        }
        FrameOpen::OversizedIgnore => {
            out.complete = false;
            return Ok(());
        }
    };
    let mut stack = vec![top];
    let mut directories = 1u32;
    let mut skipped = false;
    while let Some(frame) = stack.last_mut() {
        if options
            .deadline
            .is_some_and(|until| Instant::now() >= until)
        {
            return Ok(());
        }
        let entry = match next_entry(frame) {
            Ok(Some(entry)) => entry,
            Ok(None) => {
                stack.pop();
                continue;
            }
            // The root itself is exempt: losing it is never a skip.
            Err(error) if stack.len() > 1 => {
                skip(root, out, &error)?;
                skipped = true;
                stack.pop();
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let Some(path) = child_path(&frame.path, &entry, out) else {
            continue;
        };
        let directory = entry.kind == NativeSourceKind::Directory;
        if denied(&path, directory) {
            out.denied += 1;
            continue;
        }
        if ignored(physical, &path, directory, &global.0, &stack) {
            out.ignored += 1;
            continue;
        }
        if !directory {
            out.files.push(path);
            if out.files.len() >= options.max_files {
                return Ok(());
            }
            continue;
        }
        if stack.len() >= MAX_DEPTH {
            out.refused_dirs += 1;
            skipped = true;
            continue;
        }
        directories += 1;
        if directories > MAX_DIRECTORIES {
            return Ok(());
        }
        match open_frame(root, path, out) {
            Ok(FrameOpen::Opened(frame)) => stack.push(*frame),
            Ok(FrameOpen::OversizedIgnore) => {
                skipped = true;
            }
            Ok(FrameOpen::Vanished) => {
                out.vanished_dirs += 1;
                skipped = true;
            }
            Err(IndexError::Io(error)) => {
                skip(root, out, &error)?;
                skipped = true;
            }
            Err(error) => return Err(error),
        }
    }
    out.complete = !skipped && out.oversized_ignore_files == 0;
    Ok(())
}

/// Count a directory that could not be entered or listed. Custody's verdict
/// that a directory changed carries no portable kind, so the root is checked
/// again: a changed root is still an error, never a skip.
fn skip(root: &IndexSourceRoot, out: &mut Discovery, error: &io::Error) -> Result<()> {
    root.check()?;
    if error.kind() == io::ErrorKind::NotFound {
        out.vanished_dirs += 1;
    } else if custody::refusal(error) {
        out.refused_dirs += 1;
    } else {
        out.unreadable_dirs += 1;
    }
    Ok(())
}

fn denied(path: &str, directory: bool) -> bool {
    if directory {
        policy::directory_denied(path)
    } else {
        policy::file_denied(path)
    }
}

fn next_entry(frame: &mut Frame<'_>) -> io::Result<Option<NativeSourceEntry>> {
    if let Some(entry) = frame.pending.next() {
        return Ok(Some(entry));
    }
    let batch = frame.cursor.next_batch()?;
    if batch.is_empty() {
        return Ok(None);
    }
    frame.pending = batch.into_iter();
    Ok(frame.pending.next())
}

fn child_path(parent: &str, entry: &NativeSourceEntry, out: &mut Discovery) -> Option<String> {
    if matches!(entry.kind, NativeSourceKind::Link | NativeSourceKind::Other) {
        out.links += 1;
        return None;
    }
    let Some(name) = entry.name.to_str() else {
        out.unnameable += 1;
        return None;
    };
    if !custody::portable_name(name) {
        out.unnameable += 1;
        return None;
    }
    Some(if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    })
}

fn ignored(
    physical: &Path,
    path: &str,
    directory: bool,
    global: &Gitignore,
    stack: &[Frame<'_>],
) -> bool {
    let absolute = physical.join(path);
    let mut ignored = global.matched(&absolute, directory).is_ignore();
    for rules in stack.iter().flat_map(|frame| frame.rules.iter()) {
        let matched = rules.matched(&absolute, directory);
        if matched.is_ignore() {
            ignored = true;
        } else if matched.is_whitelist() {
            ignored = false;
        }
    }
    ignored
}

/// Open one directory and load its ignore files. Fails closed if any ignore
/// file in this directory exceeds `MAX_IGNORE_BYTES`, keeping the directory in
/// `out.directories` so the watcher still observes repairs to the rule file.
fn open_frame<'a>(
    root: &'a IndexSourceRoot,
    path: String,
    out: &mut Discovery,
) -> Result<FrameOpen<'a>> {
    let Some(cursor) = root.native().open_directory(&path)? else {
        return Ok(FrameOpen::Vanished);
    };
    if !path.is_empty() {
        out.directories.push(path.clone());
    }
    let base = root.physical_root().join(&path);
    let mut rules = Vec::new();
    let mut oversized = false;
    for name in IGNORE_FILES {
        let relative = if path.is_empty() {
            name.to_owned()
        } else {
            format!("{path}/{name}")
        };
        let file = match root.read_guarded_file(&relative) {
            Ok(GuardedRead::Source(file)) => file,
            Ok(GuardedRead::Absent | GuardedRead::Denied) => continue,
            Ok(GuardedRead::Refused) => {
                out.unreadable_ignore_files += 1;
                continue;
            }
            Err(_) => {
                // A changed root is an error; anything else about this one
                // file (no permission, edited mid-read) skips its rules.
                root.check()?;
                out.unreadable_ignore_files += 1;
                continue;
            }
        };
        if file.prefix_only || file.bytes.len() > MAX_IGNORE_BYTES {
            out.oversized_ignore_files += 1;
            out.unreadable_ignore_files += 1;
            oversized = true;
            continue;
        }
        let text = String::from_utf8_lossy(&file.bytes);
        let (built, invalid) = build_rules(&base, text.lines())?;
        out.invalid_ignore_lines += invalid;
        rules.push(built);
    }
    if oversized {
        return Ok(FrameOpen::OversizedIgnore);
    }
    Ok(FrameOpen::Opened(Box::new(Frame {
        path,
        cursor,
        pending: Vec::new().into_iter(),
        rules,
    })))
}

fn build_rules<'l>(base: &Path, lines: impl Iterator<Item = &'l str>) -> Result<(Gitignore, u32)> {
    let mut builder = GitignoreBuilder::new(base);
    let mut invalid = 0;
    for line in lines {
        if builder.add_line(None, line).is_err() {
            invalid += 1;
        }
    }
    let built = builder
        .build()
        .map_err(|error| IndexError::IgnoreRule(error.to_string()))?;
    Ok((built, invalid))
}
