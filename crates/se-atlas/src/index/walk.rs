//! No-follow discovery. Directories are enumerated through retained handles;
//! ignore files and Git's own list are read through the same guarded custody
//! as source files, and [`rules`](crate::index::rules) decides which names
//! belong in the index. Whatever is left out is named, with the reason.
//!
//! Listing waits on the disk, so once a tree shows more than a few folders
//! several threads list side by side. What they find is merged and sorted:
//! the outcome never depends on their timing.
use crate::index::{
    IndexError, Result,
    custody::{self, IndexSourceRoot, Repositories},
    policy,
    rules::{self, Level, Neighbours, Verdict, Why},
};
use se_proc::{NativeSourceEntry, NativeSourceKind};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    io,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Instant,
};

/// Threads listing one tree, and the waiting folders that call for them.
const LISTERS: usize = 16;
const PARALLEL_FROM: usize = 16;
const MAX_DEPTH: usize = 128;
const MAX_DIRECTORIES: usize = 262_144;
/// Names kept per reason; the counts always cover every one.
pub const MAX_NAMED: usize = 2_000;

/// Caller-supplied discovery bounds.
#[derive(Clone, Debug)]
pub struct WalkOptions {
    /// Discovery stops, incomplete, once this many files are found.
    pub max_files: usize,
    /// Discovery stops, incomplete, once this instant has passed.
    pub deadline: Option<Instant>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            max_files: 1_000_000,
            deadline: None,
        }
    }
}

/// The names one reason left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Skipped {
    pub total: u32,
    /// Root-relative, folders ending in `/`: the first [`MAX_NAMED`] in
    /// order. A name that is not UTF-8 is shown with replacement characters.
    pub names: BTreeSet<String>,
}

/// Everything discovery saw. Skips are counted by reason, never folded
/// together, and `complete` is false when a bound stopped the walk early.
#[derive(Debug, Default)]
pub struct Discovery {
    /// Root-relative slash-separated file paths, sorted.
    pub files: Vec<String>,
    /// Links, sorted: findable by name, never followed.
    pub links: Vec<String>,
    /// Root-relative directories entered, empty ones included, sorted.
    pub directories: Vec<String>,
    pub skipped: BTreeMap<Why, Skipped>,
    /// Ignore-file lines the matcher could not compile, skipped like Git does.
    pub invalid_ignore_lines: u32,
    /// Ignore files that could not be read through custody (a link, a
    /// device, no permission); their rules were not applied.
    pub unreadable_ignore_files: u32,
    /// Ignore files past the size bound. Below one only tracked files are
    /// certain to be wanted, so the rest is left out and coverage is partial.
    pub oversized_ignore_files: u32,
    /// What governed the walk, by the folder it starts in (empty for the root).
    pub repositories: Repositories,
    /// Folders whose list of tracked files could not be read, and why.
    pub untold: Vec<(String, &'static str)>,
    /// False when a bound stopped the walk or any directory was skipped
    /// without being asked to.
    pub complete: bool,
}

impl Discovery {
    /// How many names `why` left out.
    pub fn count(&self, why: Why) -> u32 {
        self.skipped.get(&why).map_or(0, |skipped| skipped.total)
    }

    /// Whether folders were left out that belong here.
    pub fn lost_folders(&self) -> bool {
        let lost = [Why::Vanished, Why::Unreadable, Why::TooDeep];
        lost.iter().any(|why| self.count(*why) > 0)
    }

    fn skip(&mut self, why: Why, path: &str, directory: bool) {
        let skipped = self.skipped.entry(why).or_default();
        skipped.total = skipped.total.saturating_add(1);
        let end = if directory { "/" } else { "" };
        skipped.names.insert(format!("{path}{end}"));
        if skipped.names.len() > MAX_NAMED {
            skipped.names.pop_last();
        }
    }

    /// Take in what another thread found.
    fn absorb(&mut self, other: Self) {
        self.files.extend(other.files);
        self.links.extend(other.links);
        self.directories.extend(other.directories);
        for (why, more) in other.skipped {
            let skipped = self.skipped.entry(why).or_default();
            skipped.total = skipped.total.saturating_add(more.total);
            skipped.names.extend(more.names);
            while skipped.names.len() > MAX_NAMED {
                skipped.names.pop_last();
            }
        }
        self.invalid_ignore_lines += other.invalid_ignore_lines;
        self.unreadable_ignore_files += other.unreadable_ignore_files;
        self.oversized_ignore_files += other.oversized_ignore_files;
        self.repositories.extend(other.repositories);
        self.untold.extend(other.untold);
    }

    fn settle(&mut self) {
        self.files.sort_unstable();
        self.links.sort_unstable();
        self.directories.sort_unstable();
        self.untold.sort_unstable();
    }
}

/// Walk the registered root without following any link.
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
    let walk = Walk {
        root,
        options,
        files: AtomicUsize::new(0),
        directories: AtomicUsize::new(1),
        queue: Mutex::default(),
        changed: Condvar::new(),
    };
    let mut out = Discovery::default();
    let ended = walk.run(&mut out);
    out.settle();
    match ended {
        Ok(whole) => {
            out.complete = whole
                && out.oversized_ignore_files == 0
                && out.unreadable_ignore_files == 0
                && !out.lost_folders();
            Ok(out)
        }
        Err(error) => Err(DiscoveryFailure {
            error,
            directories: out.directories,
        }),
    }
}

/// An entered folder and the ones above it, kept while any below it wait.
struct Folder {
    level: Level,
    above: Option<Arc<Folder>>,
    depth: usize,
    /// Files in it that tell which tool writes the folders beside them.
    manifests: Vec<String>,
}

impl Folder {
    /// The levels from the root down to this one.
    fn levels(&self) -> Vec<&Level> {
        let mut levels = vec![&self.level];
        let mut at = self;
        while let Some(above) = at.above.as_deref() {
            levels.push(&above.level);
            at = above;
        }
        levels.reverse();
        levels
    }
}

/// A folder waiting to be entered.
struct Waiting {
    path: String,
    verdict: Verdict,
    above: Option<Arc<Folder>>,
}

#[derive(Default)]
struct Queue {
    waiting: Vec<Waiting>,
    /// Threads inside a folder, which may still find more.
    busy: usize,
    /// A bound was reached or the walk failed: nothing more is entered.
    stopped: bool,
    failure: Option<IndexError>,
}

struct Walk<'a> {
    root: &'a IndexSourceRoot,
    options: &'a WalkOptions,
    files: AtomicUsize,
    directories: AtomicUsize,
    queue: Mutex<Queue>,
    changed: Condvar,
}

impl Walk<'_> {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Enter every folder. False when a bound ended the walk early.
    fn run(&self, out: &mut Discovery) -> Result<bool> {
        self.queue().waiting.push(Waiting {
            path: String::new(),
            verdict: Verdict::Keep,
            above: None,
        });
        self.list(out, PARALLEL_FROM);
        if !self.queue().waiting.is_empty() {
            let found = thread::scope(|scope| {
                let listers: Vec<_> = (1..LISTERS)
                    .map(|_| {
                        scope.spawn(|| {
                            let mut found = Discovery::default();
                            self.list(&mut found, usize::MAX);
                            found
                        })
                    })
                    .collect();
                self.list(out, usize::MAX);
                listers
                    .into_iter()
                    .map(thread::ScopedJoinHandle::join)
                    .collect::<Vec<_>>()
            });
            for found in found {
                let died = || IndexError::Io(io::Error::other("a source walk thread failed"));
                out.absorb(found.map_err(|_| died())?);
            }
        }
        let mut queue = self.queue();
        match queue.failure.take() {
            Some(error) => Err(error),
            None => Ok(!queue.stopped),
        }
    }

    /// Enter waiting folders until none is left and no thread may add one, or
    /// until `enough` wait at once.
    fn list(&self, out: &mut Discovery, enough: usize) {
        while let Some(next) = self.next(enough) {
            let entered = self.enter(next, out);
            let mut queue = self.queue();
            queue.busy -= 1;
            match entered {
                Ok(Some(below)) => queue.waiting.extend(below),
                Ok(None) => queue.stopped = true,
                Err(error) => {
                    queue.stopped = true;
                    queue.failure.get_or_insert(error);
                }
            }
            drop(queue);
            self.changed.notify_all();
        }
    }

    fn next(&self, enough: usize) -> Option<Waiting> {
        let mut queue = self.queue();
        loop {
            if queue.stopped || queue.waiting.len() >= enough {
                return None;
            }
            if let Some(next) = queue.waiting.pop() {
                queue.busy += 1;
                return Some(next);
            }
            if queue.busy == 0 {
                return None;
            }
            queue = self
                .changed
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn expired(&self) -> bool {
        let deadline = self.options.deadline;
        deadline.is_some_and(|until| Instant::now() >= until)
    }

    /// List one folder, returning the folders in it to enter next, or `None`
    /// once a bound is reached. Only the root's own loss is an error.
    fn enter(&self, next: Waiting, out: &mut Discovery) -> Result<Option<Vec<Waiting>>> {
        if self.expired() {
            return Ok(None);
        }
        let path = next.path.clone();
        let (folder, entries) = match self.open(next, out) {
            Ok(Some(opened)) => opened,
            Ok(None) => return Ok(Some(Vec::new())),
            Err(IndexError::Io(error)) if !path.is_empty() => {
                // Custody's verdict that a folder changed carries no portable
                // kind, so the root is checked again: a changed root is still
                // an error, never a skip.
                self.root.check()?;
                let gone = error.kind() == io::ErrorKind::NotFound || custody::refusal(&error);
                let why = if gone { Why::Vanished } else { Why::Unreadable };
                out.skip(why, &path, true);
                return Ok(Some(Vec::new()));
            }
            Err(error) => return Err(error),
        };
        let folder = Arc::new(folder);
        let levels = folder.levels();
        let mut below = Vec::new();
        for entry in entries {
            let Some((path, verdict)) = self.admit(&levels, &entry.name, entry.kind, out) else {
                continue;
            };
            match entry.kind {
                NativeSourceKind::Link => out.links.push(path),
                NativeSourceKind::Directory if folder.depth >= MAX_DEPTH => {
                    out.skip(Why::TooDeep, &path, true);
                }
                NativeSourceKind::Directory => {
                    if self.directories.fetch_add(1, Ordering::Relaxed) >= MAX_DIRECTORIES {
                        return Ok(None);
                    }
                    below.push(Waiting {
                        path,
                        verdict,
                        above: Some(folder.clone()),
                    });
                }
                NativeSourceKind::File | NativeSourceKind::Other => {
                    out.files.push(path);
                    if self.files.fetch_add(1, Ordering::Relaxed) + 1 >= self.options.max_files {
                        return Ok(None);
                    }
                }
            }
        }
        Ok(Some(below))
    }

    /// The path of one listed name and what to do with it, or `None` once it
    /// is recorded as left out.
    fn admit(
        &self,
        levels: &[&Level],
        name: &OsStr,
        kind: NativeSourceKind,
        out: &mut Discovery,
    ) -> Option<(String, Verdict)> {
        let parent = levels.last().map_or("", |level| level.path());
        let directory = kind == NativeSourceKind::Directory;
        let join = |name: &str| {
            if parent.is_empty() {
                name.to_owned()
            } else {
                format!("{parent}/{name}")
            }
        };
        let Some(portable) = name.to_str().filter(|name| custody::portable_name(name)) else {
            out.skip(Why::Unnameable, &join(&name.to_string_lossy()), directory);
            return None;
        };
        let path = join(portable);
        let denied = if directory {
            policy::directory_denied(&path)
        } else {
            policy::file_denied(&path)
        };
        let verdict = rules::judge(self.root, levels, &path, directory);
        let why = if denied {
            match verdict {
                Verdict::Skip(_) => Why::PrivateIgnored,
                _ => Why::Private,
            }
        } else {
            match verdict {
                Verdict::Skip(why) => why,
                _ if kind == NativeSourceKind::Other => Why::Special,
                verdict => return Some((path, verdict)),
            }
        };
        // The repository's own folder is not part of what it holds.
        if portable != ".git" {
            out.skip(why, &path, directory);
        }
        None
    }

    /// List one folder and read its rules. `None` once it is recorded as
    /// skipped. A folder whose rules could not be read whole stays in
    /// `out.directories`, so the watcher still sees them repaired.
    fn open(
        &self,
        next: Waiting,
        out: &mut Discovery,
    ) -> Result<Option<(Folder, Vec<NativeSourceEntry>)>> {
        let path = next.path;
        let Some(mut cursor) = self.root.native().open_directory(&path)? else {
            let gone = io::Error::new(io::ErrorKind::NotFound, "the folder is gone");
            return Err(gone.into());
        };
        let mut entries = Vec::new();
        loop {
            let batch = cursor.next_batch()?;
            if batch.is_empty() {
                break;
            }
            entries.extend(batch);
        }
        let above = next.above;
        let levels = above.as_ref().map_or_else(Vec::new, |above| above.levels());
        let near = Neighbours {
            inside: &|name| entries.iter().any(|entry| entry.name == name),
            beside: &|name| {
                let above = above.as_ref();
                above.is_some_and(|above| above.manifests.iter().any(|held| held == name))
            },
            repository: &|| self.root.repository(&path),
        };
        let (level, notes) = Level::open(self.root, &levels, &path, next.verdict, &near)?;
        out.invalid_ignore_lines += notes.invalid_lines;
        out.unreadable_ignore_files += notes.unreadable;
        out.oversized_ignore_files += notes.oversized;
        let level = match level {
            Ok(level) => level,
            Err(why) => {
                out.skip(why, &path, true);
                return Ok(None);
            }
        };
        if let Some(found) = level.repository() {
            out.repositories.insert(path.clone(), found.clone());
            if let Err(reason) = found.tracked {
                out.untold.push((path.clone(), reason));
            }
        }
        if !path.is_empty() {
            out.directories.push(path);
        }
        let manifests = entries
            .iter()
            .filter_map(|entry| entry.name.to_str())
            .filter(|name| rules::is_manifest(name))
            .map(str::to_owned)
            .collect();
        let depth = above.as_ref().map_or(1, |above| above.depth + 1);
        let folder = Folder {
            level,
            above: above.clone(),
            depth,
            manifests,
        };
        Ok(Some((folder, entries)))
    }
}
