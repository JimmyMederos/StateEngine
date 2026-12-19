//! What an edit to a target could affect, in sections read from one
//! snapshot and never from the disk:
//!
//! * callers: files that import a defining file through `imp_target` and
//!   hold the target's name, then their own importers up to `depth`, then
//!   files that only hold the name;
//! * covering tests, from `covers_target`, keeping how each covers it;
//! * project-visible records that mention the target;
//! * recent changes to the target, from `changes` and `touches`.
//!
//! Past the soft deadline the sections gathered so far come back with
//! `deadline_reached` set; impact never fails for running out of time.
use super::{
    Answer, Section, SymbolRef, Target, TargetOf, dir_of, importers, name_postings,
    target::{FileRef, file_symbols, resolve_in, tightest_enclosing},
};
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::{covers::CoverHow, find_words, flags},
    store::{ReadSnapshot, Reader},
};
use crate::search::{Budget, DEFAULT_DEADLINE, FileRead, confirm::read_masked_lines};
use rusqlite::params;
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
    time::Duration,
};

pub const MAX_CALLERS: usize = 30;
pub const MAX_TESTS: usize = 20;
pub const MAX_RECORDS: usize = 10;
pub const MAX_CHANGES: usize = 5;
pub const DEFAULT_DEPTH: u32 = 2;
pub const MAX_DEPTH: u32 = 8;
/// Files the reverse import walk visits before it stops counting.
const MAX_WALK: usize = 10_000;
/// History rows read per defining file, newest first.
const MAX_SCANNED_CHANGES: usize = 64;
/// Defining files scanned for intra-file caller chains.
const MAX_INTRA_FILES: usize = 16;
/// Maximum intra-file caller hops walked inside one defining file.
const MAX_INTRA_DEPTH: usize = 4;
/// Maximum enclosing caller symbols accumulated per defining file.
const MAX_INTRA_SYMS: usize = 64;
/// Maximum masked code lines buffered per defining file for intra-file walk.
const MAX_INTRA_LINES: usize = 20_000;

#[derive(Clone, Debug)]
pub struct ImpactRequest {
    pub target: Target,
    /// Reverse import levels, 1 to [`MAX_DEPTH`]; zero means the default.
    pub depth: u32,
    pub deadline: Duration,
}

impl ImpactRequest {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            depth: DEFAULT_DEPTH,
            deadline: DEFAULT_DEADLINE,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerVia {
    /// Imports a defining file (and holds the name, for a symbol).
    Imports,
    /// Imports a caller, `depth` levels from the target.
    Dependent,
    /// Holds the name without importing a defining file.
    NameOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub path: String,
    pub depth: u32,
    pub via: CallerVia,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveringTest {
    pub path: String,
    pub how: Option<CoverHow>,
    /// Covered through a shared test helper's import.
    pub via_helper: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedRecord {
    pub record_id: String,
    pub kind: String,
    pub title: String,
    pub occurred_unix_ms: i64,
    pub accuracy: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentChange {
    pub at_unix_ms: i64,
    /// A `changes` kind, or a touch kind.
    pub kind: String,
    pub path: Option<String>,
    pub symbol: Option<String>,
    /// Set for index changes.
    pub generation: Option<i64>,
    /// Set for touches.
    pub actor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Impact {
    /// The defining files.
    pub files: Vec<FileRef>,
    pub symbols: Vec<SymbolRef>,
    /// The name has more definitions than `symbols` lists; see
    /// [`super::target::MAX_DEFINITIONS`].
    pub definitions_capped: bool,
    pub callers: Section<Caller>,
    pub tests: Section<CoveringTest>,
    pub records: Section<LinkedRecord>,
    /// Restricted records that mention the target, not listed here.
    pub restricted_records: usize,
    pub changes: Section<RecentChange>,
    pub deadline_reached: bool,
}

struct Postings {
    direct: HashSet<i64>,
    chain: HashSet<i64>,
    expanded: bool,
}

/// Gather the impact of editing the target from the index snapshot alone.
pub fn impact(reader: &Reader, request: &ImpactRequest) -> Result<Answer<Impact>> {
    impact_with_source(reader, None, request)
}

/// Gather the impact of editing the target, walking bounded intra-file caller
/// chains through `root` when available so private helpers surface their
/// external callers, dependents, and covering tests.
pub fn impact_with_source(
    reader: &Reader,
    root: Option<&IndexSourceRoot>,
    request: &ImpactRequest,
) -> Result<Answer<Impact>> {
    let budget = Budget::start(request.deadline);
    let snapshot = reader.snapshot()?;
    let target = match Answer::unresolved(resolve_in(&snapshot, &request.target)?) {
        Ok(target) => target,
        Err(answer) => return Ok(answer),
    };
    let depth = match request.depth {
        0 => DEFAULT_DEPTH,
        n => n.min(MAX_DEPTH),
    };
    let files: Vec<FileRef> = target.files().into_iter().cloned().collect();
    let mut out = Impact {
        symbols: target.symbols().to_vec(),
        definitions_capped: target.capped(),
        files,
        callers: Section::default(),
        tests: Section::default(),
        records: Section::default(),
        restricted_records: 0,
        changes: Section::default(),
        deadline_reached: false,
    };
    let direct = name_postings(&snapshot, &target)?;
    let (chain, expanded) = expand_intra_file(&snapshot, root, &target, &direct, &budget)?;
    let postings = Postings {
        direct,
        chain,
        expanded,
    };
    // Each section starts only while time remains.
    let on_time = |out: &mut Impact| {
        out.deadline_reached |= budget.expired();
        !out.deadline_reached
    };
    let (raw_callers, level1_callers) = if on_time(&mut out) {
        walk_callers(&snapshot, &target, &postings, depth, &budget, &mut out)?
    } else {
        out.callers.more_is_floor = true;
        (Vec::new(), Vec::new())
    };
    let mut test_ids = HashSet::new();
    if on_time(&mut out) {
        let tests = covering_tests(&snapshot, &target, &out.files, &level1_callers, &postings)?;
        test_ids.extend(tests.iter().map(|(id, _)| *id));
        out.tests = Section::capped(tests.into_iter().map(|(_, test)| test).collect(), MAX_TESTS);
    } else {
        out.tests.more_is_floor = true;
    }
    if !raw_callers.is_empty() {
        finalize_callers(&snapshot, raw_callers, &test_ids, &mut out)?;
    }
    if on_time(&mut out) {
        records(&snapshot, &target, &mut out)?;
    } else {
        out.records.more_is_floor = true;
    }
    if on_time(&mut out) {
        out.changes = recent_changes(&snapshot, &target)?;
    } else {
        out.changes.more_is_floor = true;
    }
    Ok(Answer::Found(out))
}

/// Walk bounded intra-file caller chains inside each defining file so a private
/// helper surfaces external callers of the same-file functions that call it.
fn expand_intra_file(
    snapshot: &ReadSnapshot<'_>,
    root: Option<&IndexSourceRoot>,
    target: &TargetOf,
    direct: &HashSet<i64>,
    budget: &Budget,
) -> Result<(HashSet<i64>, bool)> {
    let Some(root) = root else {
        return Ok((direct.clone(), false));
    };
    if target.symbols().is_empty() {
        return Ok((direct.clone(), false));
    }
    let mut by_file: HashMap<i64, (&str, Vec<&SymbolRef>)> = HashMap::new();
    for sym in target.symbols() {
        by_file
            .entry(sym.file.id)
            .or_insert_with(|| (sym.file.path.as_str(), Vec::new()))
            .1
            .push(sym);
    }
    let mut extra_names: HashSet<String> = HashSet::new();
    for (file_id, (path, seeds)) in by_file.into_iter().take(MAX_INTRA_FILES) {
        if budget.expired() {
            break;
        }
        let symbols = file_symbols(snapshot, file_id)?;
        if symbols.len() <= 1 {
            continue;
        }
        let mut lines: Vec<(u32, String)> = Vec::new();
        let read = read_masked_lines(root, path, false, |_, line_no, _, code, _| {
            if lines.len() < MAX_INTRA_LINES && !code.trim().is_empty() {
                lines.push((line_no, code.to_owned()));
            }
            false
        });
        if !matches!(read, FileRead::Done { .. }) || lines.is_empty() {
            continue;
        }
        let mut visited: HashSet<i64> = seeds.iter().map(|s| s.id).collect();
        let mut frontier: Vec<(i64, u32, String)> = seeds
            .iter()
            .map(|s| (s.id, s.line, s.name.clone()))
            .collect();
        for _ in 0..MAX_INTRA_DEPTH {
            let mut next = Vec::new();
            for (sym_id, sym_line, sym_name) in frontier {
                for (line_no, code) in &lines {
                    if *line_no == sym_line || find_words(code, &sym_name, true).is_empty() {
                        continue;
                    }
                    let Some(encl) = tightest_enclosing(&symbols, *line_no) else {
                        continue;
                    };
                    if encl.id == sym_id
                        || visited.len() >= MAX_INTRA_SYMS
                        || !visited.insert(encl.id)
                    {
                        continue;
                    }
                    extra_names.insert(encl.name.clone());
                    next.push((encl.id, encl.line, encl.name.clone()));
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
    }
    if extra_names.is_empty() {
        return Ok((direct.clone(), false));
    }
    let mut chain = direct.clone();
    for name in &extra_names {
        if let Some(token) = snapshot.token_id(&name.to_lowercase())? {
            chain.extend(snapshot.read_postings(token)?.into_iter().map(|(f, _)| f));
        }
    }
    Ok((chain, true))
}

type RawCaller = (u32, CallerVia, i64);

struct FoundTest {
    tier: u8,
    misses_name: bool,
    how_rank: i64,
    via_helper: bool,
    path: String,
    id: i64,
    how: Option<CoverHow>,
}

struct TestCollector<'a> {
    snapshot: &'a ReadSnapshot<'a>,
    symbol: bool,
    postings: &'a Postings,
    seen: HashSet<i64>,
    found: Vec<FoundTest>,
}

impl<'a> TestCollector<'a> {
    fn new(snapshot: &'a ReadSnapshot<'a>, symbol: bool, postings: &'a Postings) -> Self {
        Self {
            snapshot,
            symbol,
            postings,
            seen: HashSet::new(),
            found: Vec::new(),
        }
    }

    fn collect_covers(&mut self, target_ids: &[i64], tier: u8, require_name: bool) -> Result<()> {
        let mut select = self.snapshot.connection().prepare_cached(
            "SELECT c.test_file, f.path, c.how, c.via_helper FROM covers c
             JOIN files f ON f.id = c.test_file WHERE c.target_file=?1",
        )?;
        for &target_id in target_ids {
            for row in select.query_map([target_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            })? {
                let (id, path, how, via_helper) = row?;
                if self.seen.insert(id) {
                    let names = !require_name || self.postings.chain.contains(&id);
                    self.found.push(FoundTest {
                        tier,
                        misses_name: !names,
                        how_rank: how,
                        via_helper,
                        path,
                        id,
                        how: cover_how(how),
                    });
                }
            }
        }
        Ok(())
    }

    fn collect_reexports(&mut self, files: &[FileRef]) -> Result<()> {
        let test_flag = i64::from(flags::TEST);
        let mut test_meta = self
            .snapshot
            .connection()
            .prepare_cached("SELECT path, flags FROM files WHERE id=?1")?;
        for file in files {
            for importer in importers(self.snapshot, file.id)? {
                if self.seen.contains(&importer)
                    || (self.symbol && !self.postings.chain.contains(&importer))
                {
                    continue;
                }
                let (path, file_flags): (String, i64) =
                    test_meta.query_row([importer], |row| Ok((row.get(0)?, row.get(1)?)))?;
                if file_flags & test_flag != 0 && self.seen.insert(importer) {
                    let names = !self.symbol || self.postings.direct.contains(&importer);
                    self.found.push(FoundTest {
                        tier: 1,
                        misses_name: !names,
                        how_rank: CoverHow::Import as i64,
                        via_helper: false,
                        path,
                        id: importer,
                        how: Some(CoverHow::Import),
                    });
                }
            }
        }
        Ok(())
    }

    fn collect_dir_and_refs(&mut self, files: &[FileRef]) -> Result<()> {
        let test_flag = i64::from(flags::TEST);
        let defining_dirs: HashSet<&str> = files.iter().map(|f| dir_of(&f.path)).collect();
        let defining_ids: HashSet<i64> = files.iter().map(|f| f.id).collect();
        let mut all_tests = self
            .snapshot
            .connection()
            .prepare_cached("SELECT id, path FROM files WHERE flags & ?1 != 0")?;
        for row in all_tests.query_map([test_flag], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })? {
            let (id, path) = row?;
            if defining_ids.contains(&id) || self.seen.contains(&id) {
                continue;
            }
            let same_dir = defining_dirs.contains(dir_of(&path));
            if same_dir
                && ((self.symbol && self.postings.chain.contains(&id))
                    || (!self.symbol && path.ends_with("_test.go")))
            {
                self.seen.insert(id);
                let names = !self.symbol || self.postings.direct.contains(&id);
                self.found.push(FoundTest {
                    tier: 1,
                    misses_name: !names,
                    how_rank: CoverHow::Name as i64,
                    via_helper: false,
                    path,
                    id,
                    how: Some(CoverHow::Name),
                });
            } else if self.symbol && self.postings.direct.contains(&id) {
                self.seen.insert(id);
                self.found.push(FoundTest {
                    tier: 2,
                    misses_name: false,
                    how_rank: 99,
                    via_helper: false,
                    path,
                    id,
                    how: None,
                });
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Vec<(i64, CoveringTest)> {
        self.found.sort_by(|a, b| {
            (
                a.tier,
                a.misses_name,
                a.how_rank,
                a.via_helper,
                &a.path,
                a.id,
            )
                .cmp(&(
                    b.tier,
                    b.misses_name,
                    b.how_rank,
                    b.via_helper,
                    &b.path,
                    b.id,
                ))
        });
        self.found
            .into_iter()
            .map(|entry| {
                (
                    entry.id,
                    CoveringTest {
                        path: entry.path,
                        how: entry.how,
                        via_helper: entry.via_helper,
                    },
                )
            })
            .collect()
    }
}

/// Tests covering any defining file through `covers`, re-exported imports,
/// same-package tests, caller coverage (for expanded private helpers), or
/// direct symbol references. Returns `(test file id, test)`.
fn covering_tests(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    files: &[FileRef],
    level1_callers: &[i64],
    postings: &Postings,
) -> Result<Vec<(i64, CoveringTest)>> {
    let symbol = !target.symbols().is_empty();
    let mut collector = TestCollector::new(snapshot, symbol, postings);
    let file_ids: Vec<i64> = files.iter().map(|f| f.id).collect();
    collector.collect_covers(&file_ids, 0, symbol)?;
    collector.collect_reexports(files)?;
    collector.collect_dir_and_refs(files)?;
    if postings.expanded {
        collector.collect_covers(level1_callers, 1, true)?;
    }
    Ok(collector.finish())
}

/// The cover kind stored as `covers.how`.
pub(crate) fn cover_how(code: i64) -> Option<CoverHow> {
    [CoverHow::Import, CoverHow::Inline, CoverHow::Name]
        .into_iter()
        .find(|how| *how as i64 == code)
}

/// Walk callers by reverse import level, then name-only holders of a symbol.
/// Returns `(raw callers, level-1 import caller file ids)`.
fn walk_callers(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    postings: &Postings,
    depth: u32,
    budget: &Budget,
    out: &mut Impact,
) -> Result<(Vec<RawCaller>, Vec<i64>)> {
    let symbol = !target.symbols().is_empty();
    let mut seen: HashSet<i64> = out.files.iter().map(|file| file.id).collect();
    let mut frontier: Vec<i64> = out.files.iter().map(|file| file.id).collect();
    let mut found: Vec<RawCaller> = Vec::new();
    let mut level1 = Vec::new();
    for level in 1..=depth {
        let mut next = Vec::new();
        for file in std::mem::take(&mut frontier) {
            if budget.expired() {
                out.deadline_reached = true;
                break;
            }
            for importer in importers(snapshot, file)? {
                let names = !symbol || level > 1 || postings.chain.contains(&importer);
                if names && seen.insert(importer) {
                    next.push(importer);
                }
            }
        }
        let via = if level == 1 {
            CallerVia::Imports
        } else {
            CallerVia::Dependent
        };
        next.sort_unstable();
        if level == 1 {
            level1.extend_from_slice(&next);
        }
        found.extend(next.iter().map(|file| (level, via, *file)));
        if found.len() >= MAX_WALK || out.deadline_reached {
            out.callers.more_is_floor = true;
            break;
        }
        frontier = next;
    }
    // Past the deadline the walk left importers unvisited; they must not
    // be mistaken for files that only hold the name.
    if symbol && !out.deadline_reached {
        let mut name_only: Vec<i64> = postings
            .direct
            .iter()
            .copied()
            .filter(|file| !seen.contains(file))
            .collect();
        name_only.sort_unstable();
        found.extend(
            name_only
                .into_iter()
                .map(|file| (1, CallerVia::NameOnly, file)),
        );
    }
    Ok((found, level1))
}

/// Remove covering tests from callers and resolve display paths up to [`MAX_CALLERS`].
fn finalize_callers(
    snapshot: &ReadSnapshot<'_>,
    mut found: Vec<RawCaller>,
    tests: &HashSet<i64>,
    out: &mut Impact,
) -> Result<()> {
    found.retain(|(_, _, file)| !tests.contains(file));
    let more = found.len().saturating_sub(MAX_CALLERS);
    let mut path_of = snapshot
        .connection()
        .prepare_cached("SELECT path FROM files WHERE id=?1")?;
    let mut items = Vec::with_capacity(found.len().min(MAX_CALLERS));
    for (depth, via, file) in found.into_iter().take(MAX_CALLERS) {
        let path = path_of.query_row([file], |row| row.get(0))?;
        items.push(Caller { path, depth, via });
    }
    out.callers.items = items;
    out.callers.more = more;
    Ok(())
}

/// The `(target_kind, target_key)` pairs history and records use.
pub(crate) fn keys(target: &TargetOf) -> Vec<(&'static str, &[u8])> {
    let mut keys: Vec<(&'static str, &[u8])> = target
        .files()
        .into_iter()
        .map(|file| ("file", file.key.as_slice()))
        .collect();
    keys.extend(
        target
            .symbols()
            .iter()
            .map(|symbol| ("symbol", symbol.key.as_slice())),
    );
    keys
}

/// Project-visible records mentioning the target, newest first. Restricted
/// records are only counted: their audience is checked by the record store.
fn records(snapshot: &ReadSnapshot<'_>, target: &TargetOf, out: &mut Impact) -> Result<()> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT r.record_id, r.kind, r.title, r.occurred_unix_ms, m.accuracy, r.visibility
         FROM mentions m JOIN records r ON r.id = m.source_id
         WHERE m.target_kind=?1 AND m.target_key=?2 AND m.source_kind='record'",
    )?;
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for (kind, key) in keys(target) {
        let rows = select.query_map(params![kind, key], |row| {
            Ok((
                row.get::<_, String>(5)?,
                LinkedRecord {
                    record_id: row.get(0)?,
                    kind: row.get(1)?,
                    title: row.get(2)?,
                    occurred_unix_ms: row.get(3)?,
                    accuracy: row.get(4)?,
                },
            ))
        })?;
        for row in rows {
            let (visibility, record) = row?;
            if !seen.insert(record.record_id.clone()) {
                continue;
            }
            if visibility == "project" {
                found.push(record);
            } else {
                out.restricted_records += 1;
            }
        }
    }
    found.sort_by(|a, b| {
        b.occurred_unix_ms
            .cmp(&a.occurred_unix_ms)
            .then_with(|| a.record_id.cmp(&b.record_id))
    });
    out.records = Section::capped(found, MAX_RECORDS);
    Ok(())
}

/// Index changes to a defining file (file-level rows, and for a symbol its
/// own rows) and project-visible touches of the target, newest first. Each
/// source reads at most [`MAX_SCANNED_CHANGES`] rows; an indexed count
/// covers the rest, and where their relevance is unknown `more` is a floor.
/// Touches from restricted records are never read.
pub(crate) fn recent_changes(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
) -> Result<Section<RecentChange>> {
    let conn = snapshot.connection();
    let wanted: HashSet<&[u8]> = target
        .symbols()
        .iter()
        .map(|symbol| symbol.key.as_slice())
        .collect();
    let scan = MAX_SCANNED_CHANGES as i64;
    let mut changes = conn.prepare_cached(
        "SELECT c.generation, g.observed_unix_ms, c.kind, c.path, c.pointer_json, c.symbol_key,
           c.ordinal
         FROM changes c JOIN generations g ON g.generation = c.generation
         WHERE c.file_key=?1 ORDER BY c.generation DESC, c.ordinal DESC LIMIT ?2",
    )?;
    let mut count_changes =
        conn.prepare_cached("SELECT count(*) FROM changes WHERE file_key=?1")?;
    let (mut found, mut unread, mut floor) = (Vec::new(), 0usize, false);
    for file in target.files() {
        let rows = changes.query_map(params![file.key.as_slice(), scan], |row| {
            let change = RecentChange {
                generation: Some(row.get(0)?),
                at_unix_ms: row.get(1)?,
                kind: row.get(2)?,
                path: row.get(3)?,
                // The pointer's JSON until the page is cut; see below.
                symbol: row.get::<_, Option<String>>(4)?,
                actor: None,
            };
            Ok((
                change,
                row.get::<_, Option<Vec<u8>>>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?;
        let mut read = 0usize;
        for row in rows {
            let (change, symbol_key, ordinal) = row?;
            read += 1;
            let relevant =
                symbol_key.is_none_or(|key| wanted.is_empty() || wanted.contains(key.as_slice()));
            if relevant {
                found.push((change, ordinal));
            }
        }
        if read == MAX_SCANNED_CHANGES {
            let rest =
                count(&mut count_changes, params![file.key.as_slice()])?.saturating_sub(read);
            // A file target wants every row; a symbol's rows are unknown.
            if wanted.is_empty() {
                unread += rest;
            } else {
                floor |= rest > 0;
            }
        }
    }
    let mut touches = conn.prepare_cached(
        "SELECT at_unix_ms, touch_kind, actor FROM touches
         WHERE target_kind=?1 AND target_key=?2 AND restricted_record IS NULL
         ORDER BY at_unix_ms DESC LIMIT ?3",
    )?;
    let mut count_touches = conn.prepare_cached(
        "SELECT count(*) FROM touches
         WHERE target_kind=?1 AND target_key=?2 AND restricted_record IS NULL",
    )?;
    for (kind, key) in keys(target) {
        let rows = touches.query_map(params![kind, key, scan], |row| {
            let touch = RecentChange {
                at_unix_ms: row.get(0)?,
                kind: row.get(1)?,
                actor: row.get(2)?,
                path: None,
                symbol: None,
                generation: None,
            };
            Ok((touch, 0))
        })?;
        let before = found.len();
        for row in rows {
            found.push(row?);
        }
        if found.len() - before == MAX_SCANNED_CHANGES {
            unread +=
                count(&mut count_touches, params![kind, key])?.saturating_sub(MAX_SCANNED_CHANGES);
        }
    }
    found.sort_by_key(|(change, ordinal)| {
        (
            Reverse(change.at_unix_ms),
            Reverse(change.generation),
            *ordinal,
        )
    });
    let mut section = Section::capped(
        found.into_iter().map(|(change, _)| change).collect(),
        MAX_CHANGES,
    );
    section.more += unread;
    section.more_is_floor = floor;
    for change in &mut section.items {
        change.symbol = change.symbol.as_deref().and_then(pointer_name);
    }
    Ok(section)
}

fn count(
    select: &mut rusqlite::CachedStatement<'_>,
    params: impl rusqlite::Params,
) -> Result<usize> {
    let n: i64 = select.query_row(params, |row| row.get(0))?;
    Ok(usize::try_from(n).unwrap_or(0))
}

fn pointer_name(json: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(json)
        .ok()?
        .get("name")?
        .as_str()
        .map(str::to_owned)
}
