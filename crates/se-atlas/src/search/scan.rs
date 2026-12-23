//! Reading many files at once and keeping the best lines found.
//!
//! The calling thread and a few helpers, started for this one search and gone
//! when it ends, take files off a shared list in small groups. Each keeps
//! only as many hits as the page can use and counts the rest, so memory does
//! not grow with the number of matches; the order of hits is total, so the
//! ones kept never depend on which thread read which file.
//!
//! Every byte comes through [`IndexSourceRoot`] custody. A group of sibling
//! files shares verified directory handles; when a directory changed while
//! the group was read, its files are read again one by one.
use crate::index::{
    custody::{GuardedRead, IndexSourceRoot, SourceFile},
    decode,
};
use crate::search::{
    Budget, HitField, Scope, SearchOutcome,
    confirm::{Lines, hit_text},
    rank::{Candidate, Candidates, Length, Order, Origin, Signal},
};
use grep_searcher::Searcher;
use std::{
    collections::HashMap,
    io,
    num::NonZeroUsize,
    sync::{
        Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
};

/// Files taken off the list at a time.
const GROUP: usize = 16;
/// Threads one search starts beside its caller's.
const MAX_HELPERS: usize = 7;
/// Files that keep one more thread busy.
const FILES_PER_THREAD: usize = 12;
/// A file larger than this is read after the others, and only when the time
/// left covers it: a few data files would otherwise take all of it.
const LARGE: u64 = 512 << 10;
/// Files above this size are held one at a time in the whole process, so
/// memory stays bounded however many of them there are.
const HUGE: u64 = 4 << 20;

/// Whose turn it is to hold a huge file.
static HUGE_TURN: Mutex<()> = Mutex::new(());

/// One file to read.
#[derive(Clone, Debug)]
pub(crate) struct ScanFile {
    pub id: i64,
    pub path: String,
    /// The index does not hold it as it is now, so its declarations are read
    /// from the file too.
    pub live: bool,
    pub content: Content,
    /// Bytes it had when it was indexed; zero when that is not known.
    pub size: u64,
    pub origin: Origin,
}

/// What of a file can match besides its path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Content {
    Text,
    /// Nothing: it is not text.
    Data,
    /// Nothing: a link is never followed.
    Link,
}

/// The hit one line makes, without its path and text, or nothing.
pub(crate) type Judge<'a> = dyn Fn(&ScanFile, u32, HitField, &str) -> Option<Candidate> + Sync + 'a;
/// The declarations a live file makes hits of, from its whole text.
pub(crate) type Declarations<'a> = dyn Fn(&ScanFile, &SourceFile) -> Vec<Candidate> + Sync + 'a;

/// What a scan looks for and what is known before it.
pub(crate) struct Scan<'a> {
    pub root: &'a IndexSourceRoot,
    pub scope: &'a Scope,
    pub lines: &'a Lines,
    pub budget: &'a Budget,
    pub judge: &'a Judge<'a>,
    /// `None` when the query wants no declarations.
    pub declarations: Option<&'a Declarations<'a>>,
    /// Whether lines are hits; a symbol search wants declarations alone.
    pub text: bool,
    /// The lines declaring a symbol in each indexed file, in order.
    pub declared: &'a HashMap<i64, Vec<u32>>,
    /// Hits found without reading: a line at the same place is the same hit.
    pub known: &'a Candidates,
    /// Hits worth keeping.
    pub keep: usize,
}

/// The best hits found and a count of all of them.
#[derive(Default)]
pub(crate) struct Best {
    keep: usize,
    ranked: Vec<(Order, Candidate)>,
    /// The last hit kept when a cut was made: one after it is only counted.
    last: Option<(Order, String, u32)>,
    /// Lines at a known place, to be merged with the hit there.
    same: Vec<Candidate>,
    /// Hits found, kept or not, except those in `same`.
    pub hits: usize,
    /// Files with a hit.
    pub files: Vec<i64>,
}

impl Best {
    pub fn new(keep: usize) -> Self {
        Self {
            keep,
            ..Self::default()
        }
    }

    /// Count a hit and keep it when it may be among the best.
    fn add(&mut self, order: Order, path: &str, line: u32, hit: impl FnOnce() -> Candidate) {
        self.hits += 1;
        let after_last = self.last.as_ref().is_some_and(|(last, last_path, at)| {
            (last, last_path.as_str(), *at) < (&order, path, line)
        });
        if after_last {
            return;
        }
        self.ranked.push((order, hit()));
        if self.ranked.len() >= self.keep.saturating_mul(2).max(256) {
            self.cut();
        }
    }

    fn cut(&mut self) {
        let Some(last) = self.keep.checked_sub(1) else {
            self.ranked.clear();
            return;
        };
        if self.ranked.len() <= self.keep {
            return;
        }
        let (_, last, _) = self.ranked.select_nth_unstable_by(last, |(a, x), (b, y)| {
            (a, &x.path, x.line).cmp(&(b, &y.path, y.line))
        });
        self.last = Some((last.0, last.1.path.clone(), last.1.line));
        self.ranked.truncate(self.keep);
    }

    pub fn merge(&mut self, other: Self) {
        self.ranked.extend(other.ranked);
        self.same.extend(other.same);
        self.files.extend(other.files);
        self.hits += other.hits;
        self.cut();
    }

    /// Whether the page is full of hits matching more than `terms` terms, so
    /// that a file holding at most that many cannot change it.
    pub fn settled_above(&self, terms: usize) -> bool {
        let above = |hit: &Candidate| hit.matched() > terms && hit.length == Length::Readable;
        self.ranked.len() >= self.keep && self.ranked.iter().all(|(_, hit)| above(hit))
    }

    pub fn into_hits(self) -> impl Iterator<Item = Candidate> {
        let kept = self.ranked.into_iter().map(|(_, candidate)| candidate);
        kept.chain(self.same)
    }
}

/// How the files of a scan ended, each counted once.
#[derive(Clone, Copy, Debug, Default)]
struct Tally {
    read: usize,
    /// Of those read, files longer than custody hands over.
    partly: usize,
    binary: usize,
    absent: usize,
    refused: usize,
    failed: usize,
    /// Large files the time left did not cover.
    too_long: usize,
}

/// What one thread, or one group, read.
struct Part {
    best: Best,
    tally: Tally,
}

impl Part {
    fn new(keep: usize) -> Self {
        Self {
            best: Best::new(keep),
            tally: Tally::default(),
        }
    }

    fn merge(&mut self, other: Self) {
        self.best.merge(other.best);
        let (tally, more) = (&mut self.tally, other.tally);
        tally.read += more.read;
        tally.partly += more.partly;
        tally.binary += more.binary;
        tally.absent += more.absent;
        tally.refused += more.refused;
        tally.failed += more.failed;
        tally.too_long += more.too_long;
    }

    fn files(&self) -> usize {
        let tally = &self.tally;
        tally.read + tally.binary + tally.absent + tally.refused + tally.failed + tally.too_long
    }
}

/// The files still to read, shared by every thread of a scan: the usual ones
/// in groups, then the large ones singly.
struct Queue<'f> {
    usual: Vec<&'f ScanFile>,
    large: Vec<&'f ScanFile>,
    next: AtomicUsize,
    /// The deadline passed with files left.
    late: AtomicBool,
}

impl<'f> Queue<'f> {
    fn new(files: &'f [ScanFile]) -> Self {
        let (large, usual) = files.iter().partition(|file| file.size > LARGE);
        Self {
            usual,
            large,
            next: AtomicUsize::new(0),
            late: AtomicBool::new(false),
        }
    }

    /// The next files to read together, and whether they are the first.
    fn group(&self) -> Option<(&[&'f ScanFile], bool)> {
        let at = self.next.fetch_add(1, Ordering::Relaxed);
        let groups = self.usual.len().div_ceil(GROUP);
        let group = match at.checked_sub(groups) {
            None => self.usual.chunks(GROUP).nth(at),
            Some(at) => self.large.chunks(1).nth(at),
        };
        group.map(|group| (group, at == 0))
    }

    /// Threads worth starting beside the caller's.
    fn helpers(&self) -> usize {
        (self.usual.len() / FILES_PER_THREAD + self.large.len()).min(MAX_HELPERS)
    }
}

impl Scan<'_> {
    /// Read `files` until all are read or the deadline passes, and count in
    /// `outcome` how each one ended.
    pub fn run(&self, files: &[ScanFile], outcome: &mut SearchOutcome) -> Best {
        let queue = Queue::new(files);
        let helpers = Helpers::take(queue.helpers());
        let mut all = Part::new(self.keep);
        thread::scope(|scope| {
            // A helper that cannot start leaves its share to the others.
            let started: Vec<_> = (0..helpers.0)
                .filter_map(|_| {
                    thread::Builder::new()
                        .name("se-atlas-search".into())
                        .spawn_scoped(scope, || self.take(&queue))
                        .ok()
                })
                .collect();
            all.merge(self.take(&queue));
            // A thread that stopped took the files it held with it: they stay
            // uncounted here and are reported below.
            started
                .into_iter()
                .filter_map(|helper| helper.join().ok())
                .for_each(|part| all.merge(part));
        });
        let left = files.len().saturating_sub(all.files());
        if queue.late.load(Ordering::Relaxed) {
            outcome.deadline_reached = true;
            outcome.files_unread += left;
        } else {
            all.tally.failed += left;
        }
        outcome.deadline_reached |= all.tally.too_long > 0;
        outcome.files_unread += all.tally.too_long;
        outcome.files_read += all.tally.read;
        outcome.files_partly_read += all.tally.partly;
        outcome.files_binary += all.tally.binary;
        outcome.files_absent += all.tally.absent;
        outcome.files_refused += all.tally.refused;
        outcome.files_read_failed += all.tally.failed;
        all.best
    }

    fn take(&self, queue: &Queue<'_>) -> Part {
        let mut part = Part::new(self.keep);
        let mut searcher = self.lines.searcher();
        while !queue.late.load(Ordering::Relaxed)
            && let Some((group, first)) = queue.group()
        {
            // One file too long for the time left ends only its own reading.
            let covered = |size| size <= LARGE || self.budget.covers(size);
            if !first && !group.iter().all(|file| covered(file.size)) {
                part.tally.too_long += group.len();
                continue;
            }
            let read = self
                .together(group, &mut searcher, &queue.late)
                // A folder changed under the group: open each file afresh.
                .unwrap_or_else(|_| self.singly(group, &mut searcher, &queue.late));
            part.merge(read);
        }
        part
    }

    /// Read one group through shared directory handles; an error means that
    /// nothing read from them can be trusted.
    fn together(
        &self,
        group: &[&ScanFile],
        searcher: &mut Searcher,
        late: &AtomicBool,
    ) -> io::Result<Part> {
        let mut part = Part::new(self.keep);
        let mut reads = self.root.begin_reads()?;
        for file in group {
            if self.expired(late) {
                break;
            }
            // The lock guards no data that a panic could tear.
            let turn = || HUGE_TURN.lock().unwrap_or_else(PoisonError::into_inner);
            let hold = |size| (size > HUGE).then(turn);
            let (read, _held) = reads.read_holding(&file.path, hold)?;
            self.file(file, read, searcher, &mut part);
        }
        reads.finish()?;
        Ok(part)
    }

    fn singly(&self, group: &[&ScanFile], searcher: &mut Searcher, late: &AtomicBool) -> Part {
        let mut part = Part::new(self.keep);
        for file in group {
            if self.expired(late) {
                break;
            }
            match self.together(std::slice::from_ref(file), searcher, late) {
                Ok(read) => part.merge(read),
                Err(_) => part.tally.failed += 1,
            }
        }
        part
    }

    fn expired(&self, late: &AtomicBool) -> bool {
        let expired = self.budget.expired();
        if expired {
            late.store(true, Ordering::Relaxed);
        }
        expired
    }

    fn file(&self, file: &ScanFile, read: GuardedRead, searcher: &mut Searcher, part: &mut Part) {
        let source = match read {
            GuardedRead::Source(source) => source,
            GuardedRead::Absent => {
                part.tally.absent += 1;
                return;
            }
            GuardedRead::Denied | GuardedRead::Refused => {
                part.tally.refused += 1;
                return;
            }
        };
        let Some(text) = decode::text(&source.bytes) else {
            part.tally.binary += 1;
            return;
        };
        if !self.scope.admits_text(&file.path, &text) {
            part.tally.read += 1;
            return;
        }
        let mut found = Found::new(self, file, &mut part.best);
        let read = self.lines.each(searcher, &text, |line, text, at| {
            found.line(line, text, at);
        });
        found.finish(&source);
        match read {
            Ok(()) => {
                part.tally.read += 1;
                part.tally.partly += usize::from(source.prefix_only);
            }
            Err(_) => part.tally.failed += 1,
        }
    }
}

/// The hits of one file on their way into the best ones.
struct Found<'a, 's> {
    scan: &'a Scan<'s>,
    file: &'a ScanFile,
    declared: &'a [u32],
    signal: Signal,
    best: &'a mut Best,
    /// The hits of a live file, held until its declarations are known.
    held: Option<Candidates>,
    any: bool,
}

impl<'a, 's> Found<'a, 's> {
    fn new(scan: &'a Scan<'s>, file: &'a ScanFile, best: &'a mut Best) -> Self {
        Self {
            scan,
            file,
            // The index's lines are those of the file as it was.
            declared: match scan.declared.get(&file.id) {
                Some(lines) if !file.live => lines,
                _ => &[],
            },
            signal: Signal::of(&file.path, false),
            best,
            held: (file.live && scan.declarations.is_some()).then(Candidates::default),
            any: false,
        }
    }

    fn line(&mut self, line: u32, text: &str, at: Option<usize>) {
        let field = if self.declared.binary_search(&line).is_ok() {
            HitField::Signature
        } else {
            HitField::Body
        };
        let Some(mut hit) = (self.scan.judge)(self.file, line, field, text) else {
            return;
        };
        self.any = true;
        hit.origin = self.file.origin;
        let path = &self.file.path;
        let lines = self.scan.lines;
        let complete = |mut hit: Candidate| {
            hit.path.clone_from(path);
            hit.at = at.or(hit.at).or_else(|| lines.position(text));
            hit.text = hit_text(text, hit.at.unwrap_or(0));
            hit
        };
        if let Some(held) = &mut self.held {
            held.add(complete(hit));
        } else if self.scan.known.holds(self.file.id, line) {
            self.best.same.push(complete(hit));
        } else {
            hit.path = String::new();
            let order = hit.order(self.signal);
            self.best.add(order, path, line, || complete(hit));
        }
    }

    /// Add the declarations of a live file, then count the file.
    fn finish(self, source: &SourceFile) {
        if !self.any {
            return;
        }
        if let (Some(mut held), Some(declarations)) = (self.held, self.scan.declarations) {
            for mut declaration in declarations(self.file, source) {
                declaration.origin = self.file.origin;
                held.add(declaration);
            }
            held.retain(|hit| self.scan.text || hit.field == HitField::Symbol);
            for hit in held.into_values() {
                let signal = hit.signal();
                let (order, path, line) = (hit.order(signal), hit.path.clone(), hit.line);
                self.best.add(order, &path, line, || hit);
            }
        }
        self.best.files.push(self.file.id);
    }
}

/// Helper threads one scan may start, returned when it ends. All searches of
/// the process share half the machine's threads, so many at once slow each
/// other down instead of everything else.
struct Helpers(usize);

static HELPERS_BUSY: AtomicUsize = AtomicUsize::new(0);

impl Helpers {
    fn take(wanted: usize) -> Self {
        static LIMIT: OnceLock<usize> = OnceLock::new();
        let limit = *LIMIT.get_or_init(|| {
            thread::available_parallelism()
                .map_or(1, NonZeroUsize::get)
                .div_ceil(2)
        });
        let mut granted = 0;
        // The closure always returns a count, so the update cannot fail.
        let _busy = HELPERS_BUSY.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |busy| {
            granted = wanted.min(limit.saturating_sub(busy));
            Some(busy + granted)
        });
        Self(granted)
    }
}

impl Drop for Helpers {
    fn drop(&mut self) {
        HELPERS_BUSY.fetch_sub(self.0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_files_come_last_and_one_at_a_time() {
        let file = |id: i64, size: u64| ScanFile {
            id,
            path: id.to_string(),
            live: false,
            content: Content::Text,
            size,
            origin: Origin::Own,
        };
        let mut files = vec![file(0, LARGE + 1), file(1, HUGE + 1)];
        files.extend((2..20).map(|id| file(id, LARGE)));
        let queue = Queue::new(&files);
        let mut groups = Vec::new();
        while let Some((group, first)) = queue.group() {
            assert_eq!(first, groups.is_empty());
            groups.push(group.iter().map(|file| file.id).collect::<Vec<_>>());
        }
        let usual: Vec<i64> = (2..18).collect();
        assert_eq!(groups, [usual, vec![18, 19], vec![0], vec![1]]);
    }

    #[test]
    fn a_large_file_is_read_only_when_the_time_left_covers_it() {
        let budget = |ms| Budget::start(std::time::Duration::from_millis(ms));
        assert!(!budget(0).covers(HUGE));
        assert!(budget(0).covers(0));
        assert!(budget(60_000).covers(HUGE));
    }
}
