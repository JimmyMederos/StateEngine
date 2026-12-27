//! The parallel cold builder. Workers read through the shared custody and
//! extract; one writer commits in batches, so readers can query every
//! committed one. Each batch touches most pages of the token indexes, so
//! batches grow with the build instead of rewriting those pages again and
//! again. Reading waits on
//! the disk and extracting on the processor, so there are more workers than
//! may extract at once. Each worker re-verifies its scan's custody after every claim, before handing the
//! claim's files to the writer, so no batch publishes an unverified read; a
//! custody failure stops the build and clears what it committed.
//!
//! Files are numbered by sorted path before reading, so import targets get
//! ids at once. Postings accumulate in memory as compact varints and are
//! written once, sorted, in chunked transactions when the build ends; until
//! then readers find committed files through `file_tok` (see [`super::read`]).
use super::{
    Store, history, schema, varint,
    write::{self, FileRecord},
};
use crate::index::{
    IndexError, Result,
    custody::{FULL_READ_LIMIT, GuardedRead, GuardedReads, IndexSourceRoot},
    extract::{
        self,
        covers::{self, CoverFile, CoverGraph},
        flags,
        imports::Resolver,
        tokens,
    },
    walk::{self, WalkOptions},
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};

/// Files a worker claims at once.
const CLAIM: usize = 16;
const MAX_WORKERS: usize = 8;
/// Workers per one that may extract: the others wait on the disk.
const READERS_PER_WORKER: usize = 2;
const FINISH_CHUNK: usize = 4_096;
/// Words a batch holds in memory at most before it is written.
const BATCH_WORDS: usize = 500_000;
/// A list longer than this waits for room among the words not yet written,
/// so many files of distinct words cannot fill the memory between them.
const LONG_LIST: usize = 4_000;
const WORDS_AT_ONCE: usize = 4 * BATCH_WORDS;
/// Files above this size are read and outlined only while their sizes
/// together stay within [`LARGE_AT_ONCE`], whatever the number of workers.
const LARGE_FILE: u64 = 1 << 20;
const LARGE_AT_ONCE: u64 = FULL_READ_LIMIT;
/// Distinct words a build holds in memory, a little over a gigabyte of them.
/// Past this a file keeps the words already listed and is marked truncated.
const MAX_VOCABULARY: usize = 8_000_000;

#[derive(Clone, Debug)]
pub struct BuildOptions {
    pub walk: WalkOptions,
    /// How many files are extracted at once. Zero picks `min(cores, 8)`.
    pub workers: usize,
    /// The first batches commit after this many files or this long; later
    /// ones wait for a quarter of what is already done.
    pub batch_files: usize,
    pub batch_time: Duration,
    /// Optional in-memory committed file counter updated after each batch commit.
    pub progress: Option<Arc<AtomicU64>>,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            walk: WalkOptions::default(),
            workers: 0,
            batch_files: 500,
            batch_time: Duration::from_secs(1),
            progress: None,
        }
    }
}

/// What one cold build saw, counted by outcome.
#[derive(Clone, Debug, Default)]
pub struct BuildReport {
    /// Files and links discovery listed.
    pub discovered: usize,
    pub indexed: usize,
    pub absent: usize,
    pub denied: usize,
    /// Files custody refused: links, devices, Windows short-name aliases.
    pub refused: usize,
    pub read_failed: usize,
    pub extract_failed: usize,
    pub binary: usize,
    pub minified: usize,
    pub links: usize,
    pub unreadable_ignore_files: u32,
    pub oversized_ignore_files: u32,
    pub tokens: usize,
    pub batches: usize,
    pub discovery_complete: bool,
    pub elapsed: Duration,
}

enum Outcome<'a> {
    /// The last part is the room a long word list takes until it is written.
    Indexed(i64, Box<FileRecord>, Option<Hold<'a>>),
    Absent,
    Denied,
    Refused,
    ReadFailed,
    ScanFailed(io::Error),
}

impl Store {
    /// Replace the code index with a fresh build of `root`.
    pub fn cold_build(
        &mut self,
        root: &IndexSourceRoot,
        options: &BuildOptions,
    ) -> Result<BuildReport> {
        let discovery = walk::discover(root, &options.walk)?;
        self.cold_build_with_discovery(root, options, discovery)
    }

    /// Replace the code index with a fresh build using an already-completed discovery.
    pub fn cold_build_with_discovery(
        &mut self,
        root: &IndexSourceRoot,
        options: &BuildOptions,
        discovery: walk::Discovery,
    ) -> Result<BuildReport> {
        schema::rare_checkpoints(self.connection(), true)?;
        let built = self.build(root, options, &discovery);
        let restored = schema::rare_checkpoints(self.connection(), false);
        built.and_then(|report| restored.map(|()| report))
    }

    fn build(
        &mut self,
        root: &IndexSourceRoot,
        options: &BuildOptions,
        discovery: &walk::Discovery,
    ) -> Result<BuildReport> {
        let started = Instant::now();
        let paths = &discovery.files;
        let resolver = Resolver::from_root(root, paths.iter().map(String::as_str));
        let ids: HashMap<&str, i64> = paths
            .iter()
            .zip(1i64..)
            .map(|(p, id)| (p.as_str(), id))
            .collect();
        clear_index(self.connection_mut())?;
        self.relink = Default::default();
        let workers = match options.workers {
            0 => thread::available_parallelism()
                .map_or(4, |n| n.get())
                .min(MAX_WORKERS),
            n => n.min(MAX_WORKERS),
        };
        let work = Work {
            root,
            paths,
            next: AtomicUsize::new(0),
            large: Room::new(LARGE_AT_ONCE),
            extracting: Room::new(workers as u64),
            words: Room::new(WORDS_AT_ONCE as u64),
            resolver: &resolver,
            ids: &ids,
        };
        let (sender, receiver) = mpsc::sync_channel(256);
        let mut writer = ColdWriter::new(self.connection_mut(), options);
        let consumed = thread::scope(|scope| {
            for _ in 0..workers * READERS_PER_WORKER {
                let (sender, work) = (sender.clone(), &work);
                scope.spawn(move || work.run(&sender));
            }
            drop(sender);
            writer.consume(receiver)
        });
        if let Some(error) = consumed? {
            // Lost custody: publish nothing further, and leave no partial
            // build looking current.
            drop(writer);
            clear_index(self.connection_mut())?;
            return Err(IndexError::Io(error));
        }
        writer.links(&discovery.links, paths.len() as i64 + 1)?;
        writer.finish(discovery.complete, &resolver.manifest_digest())?;
        Ok(BuildReport {
            discovered: paths.len() + discovery.links.len(),
            links: discovery.links.len(),
            unreadable_ignore_files: discovery.unreadable_ignore_files,
            oversized_ignore_files: discovery.oversized_ignore_files,
            discovery_complete: discovery.complete,
            elapsed: started.elapsed(),
            ..std::mem::take(&mut writer.report)
        })
    }
}

fn clear_index(conn: &mut Connection) -> Result<()> {
    let tx = conn.transaction()?;
    write::clear_index(&tx)?;
    tx.commit()?;
    Ok(())
}

/// A shared allowance workers wait on: bytes of large files held at once, so
/// several side by side never add up to more than the largest alone, and
/// files extracted at once.
struct Room {
    size: u64,
    taken: Mutex<u64>,
    freed: Condvar,
}

struct Hold<'a>(&'a Room, u64);

impl Room {
    fn new(size: u64) -> Self {
        Self {
            size,
            taken: Mutex::new(0),
            freed: Condvar::new(),
        }
    }

    /// Wait until `wanted` fits; more than the whole room counts as all of it.
    fn hold(&self, wanted: u64) -> Hold<'_> {
        let wanted = wanted.min(self.size);
        let mut taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        while *taken > self.size - wanted {
            taken = self
                .freed
                .wait(taken)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *taken += wanted;
        Hold(self, wanted)
    }
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        *self.0.taken.lock().unwrap_or_else(PoisonError::into_inner) -= self.1;
        self.0.freed.notify_all();
    }
}

/// What the workers share.
struct Work<'a> {
    root: &'a IndexSourceRoot,
    paths: &'a [String],
    next: AtomicUsize,
    large: Room,
    extracting: Room,
    words: Room,
    resolver: &'a Resolver,
    ids: &'a HashMap<&'a str, i64>,
}

impl<'a> Work<'a> {
    fn run(&'a self, sender: &SyncSender<Outcome<'a>>) {
        loop {
            let start = self.next.fetch_add(CLAIM, Ordering::Relaxed);
            if start >= self.paths.len() {
                return;
            }
            let claim = &self.paths[start..(start + CLAIM).min(self.paths.len())];
            let mut claim = claim.iter().zip(start as i64 + 1..).peekable();
            while claim.peek().is_some() {
                if !self.read_some(&mut claim, sender) {
                    return;
                }
            }
        }
    }

    /// Read files up to the end of the claim or the first long word list,
    /// then hand them over once the root is known to have stayed in place.
    /// False when the build is over.
    fn read_some<'p>(
        &'a self,
        claim: &mut impl Iterator<Item = (&'p String, i64)>,
        sender: &SyncSender<Outcome<'a>>,
    ) -> bool {
        let mut outcomes = Vec::with_capacity(CLAIM);
        let verified = self.root.begin_reads().and_then(|mut reads| {
            for (path, id) in claim {
                // Extraction contains its own panics; this guards the rest
                // of the per-file path so one file can never take down
                // the host.
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.read_one(&mut reads, path, id)
                }))
                .unwrap_or(Outcome::ReadFailed);
                // Room taken here is only given back by the writer, so
                // it is handed over before this thread waits for more.
                let long = matches!(outcome, Outcome::Indexed(_, _, Some(_)));
                outcomes.push(outcome);
                if long {
                    break;
                }
            }
            reads.finish()
        });
        if let Err(error) = verified {
            let _ = sender.send(Outcome::ScanFailed(error));
            return false;
        }
        outcomes
            .into_iter()
            .all(|outcome| sender.send(outcome).is_ok())
    }

    fn read_one(&'a self, reads: &mut GuardedReads<'_>, path: &str, id: i64) -> Outcome<'a> {
        // Held until the file is extracted: its text and its masked copy live
        // that long, its word list is small beside them.
        let large = |size| (size > LARGE_FILE).then(|| self.large.hold(size));
        let (read, _held) = match reads.read_holding(path, large) {
            Ok(read) => read,
            Err(_) => return Outcome::ReadFailed,
        };
        let source = match read {
            GuardedRead::Source(source) => source,
            GuardedRead::Absent => return Outcome::Absent,
            GuardedRead::Denied => return Outcome::Denied,
            GuardedRead::Refused => return Outcome::Refused,
        };
        let _turn = self.extracting.hold(1);
        let extracted = extract::extract(path, &source.bytes, source.prefix_only);
        let mut record = FileRecord::new(path, &source, extracted);
        let resolve = |s: &_| {
            let mut targets: Vec<i64> = self
                .resolver
                .resolve_all(path, s)
                .into_iter()
                .filter_map(|t| self.ids.get(t.as_str()).copied())
                .collect();
            targets.sort_unstable();
            targets.dedup();
            targets
        };
        (self.resolver).settle_imports(path, &mut record.extracted.imports);
        record.targets = record.extracted.imports.iter().map(resolve).collect();
        let words = record.extracted.tokens.len();
        let room = (words > LONG_LIST).then(|| self.words.hold(words as u64));
        Outcome::Indexed(id, Box::new(record), room)
    }
}

struct ColdWriter<'c> {
    conn: &'c mut Connection,
    batch_files: usize,
    batch_time: Duration,
    started: Instant,
    vocab: Vocab,
    covers: Vec<CoverFile>,
    report: BuildReport,
    progress: Option<Arc<AtomicU64>>,
}

impl<'c> ColdWriter<'c> {
    fn new(conn: &'c mut Connection, options: &BuildOptions) -> Self {
        Self {
            conn,
            batch_files: options.batch_files.max(1),
            batch_time: options.batch_time,
            started: Instant::now(),
            vocab: Vocab::default(),
            covers: Vec::new(),
            report: BuildReport::default(),
            progress: options.progress.clone(),
        }
    }

    /// Drain the workers, committing bounded batches. A custody failure
    /// reported by any worker stops at once, before another batch commits;
    /// dropping the receiver stops the other workers.
    fn consume(&mut self, receiver: Receiver<Outcome<'_>>) -> Result<Option<io::Error>> {
        let mut batch = Vec::new();
        let mut rooms = Vec::new();
        let mut words = 0;
        let mut opened = Instant::now();
        loop {
            let hold = self.batch_time.max(self.started.elapsed() / 4);
            let wait = hold.saturating_sub(opened.elapsed());
            match receiver.recv_timeout(wait) {
                Ok(Outcome::Indexed(id, record, room)) => {
                    if batch.is_empty() {
                        opened = Instant::now();
                    }
                    words += record.extracted.tokens.len();
                    batch.push((id, record));
                    rooms.extend(room);
                }
                Ok(Outcome::Absent) => self.report.absent += 1,
                Ok(Outcome::Denied) => self.report.denied += 1,
                Ok(Outcome::Refused) => self.report.refused += 1,
                Ok(Outcome::ReadFailed) => self.report.read_failed += 1,
                Ok(Outcome::ScanFailed(error)) => return Ok(Some(error)),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            if !batch.is_empty()
                && (batch.len() >= self.batch_files.max(self.report.indexed / 4)
                    || words >= BATCH_WORDS
                    || opened.elapsed() >= hold)
            {
                self.flush(&mut batch)?;
                rooms.clear();
                words = 0;
                opened = Instant::now();
            }
        }
        if !batch.is_empty() {
            self.flush(&mut batch)?;
        }
        Ok(None)
    }

    fn flush(&mut self, batch: &mut Vec<(i64, Box<FileRecord>)>) -> Result<()> {
        let tx = self.conn.transaction()?;
        for (id, mut record) in batch.drain(..) {
            write_record(&tx, &mut self.vocab, id, &mut record)?;
            count(&mut self.report, record.extracted.flags);
            let mut targets: Vec<i64> = record.targets.iter().flatten().copied().collect();
            targets.sort_unstable();
            targets.dedup();
            self.covers.push(CoverFile {
                id,
                path: record.path,
                flags: record.extracted.flags,
                targets,
            });
        }
        self.vocab.publish(&tx)?;
        tx.commit()?;
        if let Some(progress) = &self.progress {
            progress.store(self.report.indexed as u64, Ordering::Release);
        }
        self.report.batches += 1;
        Ok(())
    }

    /// List the links, whose own paths are all there is to read of them.
    fn links(&mut self, links: &[String], first: i64) -> Result<()> {
        for (chunk, start) in links
            .chunks(FINISH_CHUNK)
            .zip((first..).step_by(FINISH_CHUNK))
        {
            let mut batch = (start..)
                .zip(chunk)
                .map(|(id, path)| (id, Box::new(FileRecord::link(path))))
                .collect();
            self.flush(&mut batch)?;
        }
        Ok(())
    }

    /// Publish postings, df, trigrams and covering tests in bounded
    /// transactions, then retire the cold watermark.
    fn finish(&mut self, complete: bool, manifest_digest: &[u8; 32]) -> Result<()> {
        write_postings_chunked(self.conn, &mut self.vocab.postings)?;
        write_grams_chunked(self.conn, &self.vocab.ids)?;
        let graph = MemoryGraph::new(&self.covers);
        for chunk in self.covers.chunks(FINISH_CHUNK) {
            let tx = self.conn.transaction()?;
            for file in chunk {
                write::insert_covers(&tx, &covers::covers_for(file, &graph)?)?;
            }
            tx.commit()?;
        }
        let tx = self.conn.transaction()?;
        let dangling: Vec<(i64, String, i64, bool, Option<String>)> = tx
            .prepare(
                "SELECT DISTINCT file, spelling, kind, reexport, reexport_names FROM imp
                 WHERE target_file IS NOT NULL AND target_file NOT IN (SELECT id FROM files)",
            )?
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        tx.execute(
            "DELETE FROM imp WHERE target_file IS NOT NULL AND target_file NOT IN (SELECT id FROM files)",
            [],
        )?;
        let mut has_remaining =
            tx.prepare_cached("SELECT 1 FROM imp WHERE file=?1 AND spelling=?2 LIMIT 1")?;
        let mut insert_null = tx.prepare_cached(
            "INSERT INTO imp(file, spelling, target_file, kind, reexport, reexport_names)
             VALUES (?1, ?2, NULL, ?3, ?4, ?5)",
        )?;
        for (file, spelling, kind, reexport, reexport_names) in dangling {
            if has_remaining
                .query_row(params![file, spelling], |_| Ok(()))
                .optional()?
                .is_none()
            {
                insert_null.execute(params![file, spelling, kind, reexport, reexport_names])?;
            }
        }
        drop(has_remaining);
        drop(insert_null);
        tx.execute(
            "UPDATE meta SET discovery_complete=?1, manifest_digest=?2 WHERE singleton=1",
            params![complete, &manifest_digest[..]],
        )?;
        history::record_rebuild(&tx, self.covers.len())?;
        write::all_posted(&tx)?;
        tx.commit()?;
        self.report.tokens = self.vocab.ids.len();
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }
}

fn count(report: &mut BuildReport, file_flags: u32) {
    report.indexed += 1;
    report.extract_failed += usize::from(file_flags & flags::EXTRACT_FAILED != 0);
    report.binary += usize::from(file_flags & flags::BINARY != 0);
    report.minified += usize::from(file_flags & flags::MINIFIED != 0);
}

fn write_record(
    tx: &Transaction<'_>,
    vocab: &mut Vocab,
    id: i64,
    record: &mut FileRecord,
) -> Result<()> {
    let mut pairs = Vec::with_capacity(record.extracted.tokens.len());
    for (token, tf) in &record.extracted.tokens {
        let Some(tok) = vocab.intern_listed(token) else {
            record.extracted.flags |= flags::TRUNCATED;
            continue;
        };
        pairs.push((tok, *tf));
        if let Some(buffer) = vocab.postings.get_mut((tok - 1) as usize) {
            varint::put(buffer, id as u64);
            varint::put(buffer, u64::from(*tf));
        }
    }
    pairs.sort_unstable();
    write::upsert_file(tx, Some(id), record)?;
    tx.prepare_cached("INSERT INTO file_tok(file, toks) VALUES (?1, ?2)")?
        .execute(params![id, varint::encode_pairs(&pairs)?])?;
    write::insert_symbols(tx, id, record, |name| Ok(vocab.intern(name)))?;
    write::replace_imports(tx, id, record)
}

/// The build's vocabulary. Ids are assigned as tokens are first seen; each
/// batch inserts its new rows sorted by token, which keeps the token indexes
/// densely packed.
#[derive(Default)]
struct Vocab {
    ids: HashMap<String, i64>,
    /// Per vocab id (index `id - 1`): unsorted varint `(file, tf)` pairs.
    postings: Vec<Vec<u8>>,
    fresh: Vec<(String, i64)>,
}

impl Vocab {
    /// The id of a word from a file's text, or `None` for a new one once the
    /// vocabulary is as large as a build may hold.
    fn intern_listed(&mut self, token: &str) -> Option<i64> {
        if self.ids.len() >= MAX_VOCABULARY {
            return self.ids.get(token).copied();
        }
        Some(self.intern(token))
    }

    fn intern(&mut self, token: &str) -> i64 {
        if let Some(id) = self.ids.get(token) {
            return *id;
        }
        let id = self.ids.len() as i64 + 1;
        self.ids.insert(token.to_owned(), id);
        self.postings.push(Vec::new());
        self.fresh.push((token.to_owned(), id));
        id
    }

    fn publish(&mut self, tx: &Transaction<'_>) -> Result<()> {
        self.fresh.sort_unstable();
        let mut insert =
            tx.prepare_cached("INSERT INTO vocab(id, tok, compact, df) VALUES (?1, ?2, ?3, 0)")?;
        for (token, id) in self.fresh.drain(..) {
            insert.execute(params![id, token, tokens::compact(&token)])?;
            write::index_new_token(tx, id, &token, false)?;
        }
        Ok(())
    }
}

fn write_postings_chunked(conn: &mut Connection, postings: &mut [Vec<u8>]) -> Result<()> {
    for (i, chunk) in postings.chunks_mut(FINISH_CHUNK).enumerate() {
        let tx = conn.transaction()?;
        let mut ins = tx.prepare_cached("INSERT INTO vocab_post(tok, postings) VALUES (?1, ?2)")?;
        let mut df = tx.prepare_cached("UPDATE vocab SET df=?2 WHERE id=?1")?;
        for (off, raw) in chunk.iter_mut().enumerate() {
            let (mut pairs, mut pos) = (Vec::new(), 0);
            while pos < raw.len() {
                let file = varint::get(raw, &mut pos)? as i64;
                let tf = u32::try_from(varint::get(raw, &mut pos)?).unwrap_or(u32::MAX);
                pairs.push((file, tf));
            }
            *raw = Vec::new();
            pairs.sort_unstable();
            pairs.dedup_by_key(|pair| pair.0);
            if !pairs.is_empty() {
                let tok = (i * FINISH_CHUNK + off) as i64 + 1;
                ins.execute(params![tok, varint::encode_pairs(&pairs)?])?;
                df.execute(params![tok, pairs.len() as i64])?;
            }
        }
        drop((ins, df));
        tx.commit()?;
    }
    Ok(())
}

fn write_grams_chunked(conn: &mut Connection, vocab: &HashMap<String, i64>) -> Result<()> {
    let mut grams: HashMap<u32, Vec<i64>> = HashMap::new();
    for (token, id) in vocab.iter().filter(|(t, _)| tokens::is_gram_token(t)) {
        for gram in tokens::trigrams(token) {
            grams.entry(gram).or_default().push(*id);
        }
    }
    // Key order fills the WITHOUT ROWID pages densely.
    let mut grams: Vec<_> = grams.into_iter().collect();
    grams.sort_unstable_by_key(|(gram, _)| *gram);
    for chunk in grams.chunks_mut(FINISH_CHUNK) {
        let tx = conn.transaction()?;
        let mut ins = tx.prepare_cached("INSERT INTO gram(g, toks) VALUES (?1, ?2)")?;
        for (gram, ids) in chunk.iter_mut() {
            ids.sort_unstable();
            ids.dedup();
            ins.execute(params![*gram, varint::encode_ids(ids)?])?;
            *ids = Vec::new();
        }
        drop(ins);
        tx.commit()?;
    }
    Ok(())
}

/// The in-memory file graph of one cold build.
struct MemoryGraph<'a> {
    files: HashMap<i64, &'a CoverFile>,
    paths: HashMap<&'a str, i64>,
}

impl<'a> MemoryGraph<'a> {
    fn new(files: &'a [CoverFile]) -> Self {
        Self {
            files: files.iter().map(|file| (file.id, file)).collect(),
            paths: files
                .iter()
                .map(|file| (file.path.as_str(), file.id))
                .collect(),
        }
    }
}

impl CoverGraph for MemoryGraph<'_> {
    fn file(&self, id: i64) -> Result<Option<CoverFile>> {
        Ok(self.files.get(&id).map(|file| (*file).clone()))
    }

    fn id_of(&self, path: &str) -> Result<Option<i64>> {
        Ok(self.paths.get(path).copied())
    }
}
