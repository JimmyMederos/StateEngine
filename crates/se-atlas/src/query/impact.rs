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
    Answer, Section, SymbolRef, Target, TargetOf, WalkBounds, WalkStop,
    covering::covering_tests,
    importers,
    intra::expand_intra_file,
    matched_scan_names, name_postings, symbol_importers,
    target::{FileRef, resolve_in},
};
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::covers::CoverHow,
    store::{ReadSnapshot, Reader},
};
use crate::search::{Budget, DEFAULT_DEADLINE};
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

#[derive(Clone, Debug)]
pub struct ImpactRequest {
    pub target: Target,
    /// Reverse import levels, 1 to [`MAX_DEPTH`]; zero means the default.
    pub depth: u32,
    pub deadline: Duration,
    pub include_name_only: bool,
}

impl ImpactRequest {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            depth: DEFAULT_DEPTH,
            deadline: DEFAULT_DEADLINE,
            include_name_only: true,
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
    /// Evidence gaps encountered while expanding impact (unreadable or partial
    /// defining files, or internal expansion limits).
    pub incomplete: ImpactIncomplete,
}

/// Honest accounting of evidence gaps that prevent claiming complete impact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImpactIncomplete {
    /// A defining file was absent, refused, or failed to read on disk.
    pub unreadable_source: bool,
    /// A defining file was only partially read (exceeded full-read limit).
    pub partial_source: bool,
    /// Caller-chain, re-export, or reverse-import expansion hit an internal cap.
    pub limit_reached: bool,
}

impl ImpactIncomplete {
    pub fn any(self) -> bool {
        self.unreadable_source || self.partial_source || self.limit_reached
    }
}

pub(crate) struct Postings {
    pub direct: HashSet<i64>,
    pub chain: HashSet<i64>,
    pub extra_names: Vec<String>,
    pub expanded: bool,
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
        incomplete: ImpactIncomplete::default(),
    };
    let direct = name_postings(&snapshot, &target)?;
    let expansion = expand_intra_file(&snapshot, root, &target, &direct, &budget)?;
    out.incomplete = expansion.incomplete;
    out.deadline_reached |= expansion.deadline_reached;
    if out.incomplete.any() || out.deadline_reached {
        out.callers.more_is_floor = true;
        out.tests.more_is_floor = true;
    }
    let postings = Postings {
        direct,
        chain: expansion.chain,
        extra_names: expansion.extra_names,
        expanded: expansion.expanded,
    };
    // Each section starts only while time remains.
    let on_time = |out: &mut Impact| {
        out.deadline_reached |= budget.expired();
        !out.deadline_reached
    };
    let (raw_callers, level1_callers) = if on_time(&mut out) {
        walk_callers(&snapshot, &target, &postings, request, &budget, &mut out)?
    } else {
        out.callers.more_is_floor = true;
        (Vec::new(), Vec::new())
    };
    let mut test_ids = HashSet::new();
    if on_time(&mut out) {
        let covered = covering_tests(
            &snapshot,
            root,
            &target,
            &out.files,
            &level1_callers,
            &postings,
            &budget,
        )?;
        out.deadline_reached |= covered.deadline_reached;
        out.incomplete.unreadable_source |= covered.incomplete.unreadable_source;
        out.incomplete.partial_source |= covered.incomplete.partial_source;
        out.incomplete.limit_reached |= covered.incomplete.limit_reached;
        let mut covered_items = covered.items;
        if !request.include_name_only {
            covered_items.retain(|(_, test)| !matches!(test.how, None | Some(CoverHow::Name)));
        }
        test_ids.extend(covered_items.iter().map(|(id, _)| *id));
        let mut section = Section::capped(
            covered_items.into_iter().map(|(_, test)| test).collect(),
            MAX_TESTS,
        );
        section.more_is_floor |=
            out.tests.more_is_floor || covered.deadline_reached || covered.incomplete.any();
        out.tests = section;
    } else {
        out.tests.more_is_floor = true;
    }
    if !raw_callers.is_empty() {
        finalize_callers(&snapshot, raw_callers, &test_ids, &mut out)?;
    }
    if on_time(&mut out) {
        records(&snapshot, &target, &budget, &mut out)?;
    } else {
        out.records.more_is_floor = true;
    }
    if on_time(&mut out) {
        out.changes =
            recent_changes_bounded(&snapshot, &target, Some(&budget), &mut out.deadline_reached)?;
    } else {
        out.changes.more_is_floor = true;
    }
    Ok(Answer::Found(out))
}

type RawCaller = (u32, CallerVia, i64);

/// The cover kind stored as `covers.how`.
pub(crate) fn cover_how(code: i64) -> Option<CoverHow> {
    [
        CoverHow::Import,
        CoverHow::Inline,
        CoverHow::Name,
        CoverHow::SamePackage,
    ]
    .into_iter()
    .find(|how| *how as i64 == code)
}

struct CallerWalk<'a> {
    snapshot: &'a ReadSnapshot<'a>,
    postings: &'a Postings,
    budget: &'a Budget,
    postings_cache: HashMap<String, HashSet<i64>>,
    seen: HashSet<i64>,
    found: Vec<RawCaller>,
    walk_capped: bool,
    reexport_truncated: bool,
}

impl<'a> CallerWalk<'a> {
    fn new(
        snapshot: &'a ReadSnapshot<'a>,
        symbol_name: Option<&str>,
        postings: &'a Postings,
        budget: &'a Budget,
        defining: &[FileRef],
    ) -> Self {
        let mut postings_cache = HashMap::new();
        if let Some(name) = symbol_name {
            postings_cache.insert(name.to_lowercase(), postings.direct.clone());
        }
        Self {
            snapshot,
            postings,
            budget,
            postings_cache,
            seen: defining.iter().map(|file| file.id).collect(),
            found: Vec::new(),
            walk_capped: false,
            reexport_truncated: false,
        }
    }

    fn note_stop(&mut self, stop: WalkStop, out: &mut Impact) {
        if stop.truncated {
            self.reexport_truncated = true;
            out.incomplete.limit_reached = true;
            out.callers.more_is_floor = true;
        }
        if stop.deadline_reached {
            out.deadline_reached = true;
            out.callers.more_is_floor = true;
        }
    }

    /// Push one importer into `next` without ever exceeding `MAX_WALK`.
    /// Returns `false` once the walk cap is reached.
    fn try_push(&mut self, importer: i64, next: &mut Vec<i64>, out: &mut Impact) -> bool {
        if self.seen.contains(&importer) {
            return true;
        }
        if self.found.len() + next.len() >= MAX_WALK {
            self.walk_capped = true;
            out.incomplete.limit_reached = true;
            out.callers.more_is_floor = true;
            return false;
        }
        if self.seen.insert(importer) {
            next.push(importer);
        }
        true
    }

    fn expand_symbol_file(
        &mut self,
        file: i64,
        sym_name: &str,
        next: &mut Vec<i64>,
        out: &mut Impact,
    ) -> Result<bool> {
        for name in
            std::iter::once(sym_name).chain(self.postings.extra_names.iter().map(String::as_str))
        {
            if self.budget.expired() {
                out.deadline_reached = true;
                return Ok(false);
            }
            let bounds = WalkBounds {
                budget: Some(self.budget),
                max_files: MAX_WALK,
                exclude: Some(&self.seen),
            };
            let (imps, stop) = symbol_importers(self.snapshot, file, name, bounds)?;
            self.note_stop(stop, out);
            for (importer, matches) in imps {
                if self.budget.expired() {
                    out.deadline_reached = true;
                    return Ok(false);
                }
                if self.seen.contains(&importer) {
                    continue;
                }
                let matched = matched_scan_names(
                    self.snapshot,
                    &mut self.postings_cache,
                    importer,
                    &matches,
                )?;
                if !matched.is_empty() && !self.try_push(importer, next, out) {
                    return Ok(false);
                }
            }
            if out.deadline_reached {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn expand_plain_file(
        &mut self,
        file: i64,
        next: &mut Vec<i64>,
        out: &mut Impact,
    ) -> Result<bool> {
        let bounds = WalkBounds {
            budget: Some(self.budget),
            max_files: MAX_WALK.saturating_sub(self.found.len() + next.len()),
            exclude: Some(&self.seen),
        };
        let (imps, stop) = importers(self.snapshot, file, bounds)?;
        self.note_stop(stop, out);
        for importer in imps {
            if !self.try_push(importer, next, out) {
                return Ok(false);
            }
        }
        Ok(!out.deadline_reached)
    }
}

/// Walk callers by reverse import level, then name-only holders of a symbol.
/// Returns `(raw callers, level-1 import caller file ids)`.
fn walk_callers(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    postings: &Postings,
    request: &ImpactRequest,
    budget: &Budget,
    out: &mut Impact,
) -> Result<(Vec<RawCaller>, Vec<i64>)> {
    let depth = match request.depth {
        0 => DEFAULT_DEPTH,
        n => n.min(MAX_DEPTH),
    };
    let symbol_name = target.symbols().first().map(|s| s.name.as_str());
    let mut walk = CallerWalk::new(snapshot, symbol_name, postings, budget, &out.files);
    let mut frontier: Vec<i64> = out.files.iter().map(|file| file.id).collect();
    let mut level1 = Vec::new();
    for level in 1..=depth {
        let mut next = Vec::new();
        for file in std::mem::take(&mut frontier) {
            if budget.expired() {
                out.deadline_reached = true;
                break;
            }
            let keep_going = match symbol_name.filter(|_| level == 1) {
                Some(sym_name) => walk.expand_symbol_file(file, sym_name, &mut next, out)?,
                None => walk.expand_plain_file(file, &mut next, out)?,
            };
            if !keep_going {
                break;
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
        walk.found
            .extend(next.iter().map(|file| (level, via, *file)));
        if walk.walk_capped || walk.found.len() >= MAX_WALK {
            walk.walk_capped = true;
            out.incomplete.limit_reached = true;
            out.callers.more_is_floor = true;
            break;
        }
        if out.deadline_reached {
            out.callers.more_is_floor = true;
            break;
        }
        frontier = next;
    }
    // Past the deadline or walk/re-export cap the walk left importers unvisited;
    // they must not be mistaken for files that only hold the name.
    if symbol_name.is_some()
        && request.include_name_only
        && !out.deadline_reached
        && !walk.walk_capped
        && !walk.reexport_truncated
    {
        let mut name_only: Vec<i64> = postings
            .direct
            .iter()
            .copied()
            .filter(|file| !walk.seen.contains(file))
            .collect();
        name_only.sort_unstable();
        walk.found.extend(
            name_only
                .into_iter()
                .map(|file| (1, CallerVia::NameOnly, file)),
        );
    }
    Ok((walk.found, level1))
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
fn records(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    budget: &Budget,
    out: &mut Impact,
) -> Result<()> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT r.record_id, r.kind, r.title, r.occurred_unix_ms, m.accuracy, r.visibility
         FROM mentions m JOIN records r ON r.id = m.source_id
         WHERE m.target_kind=?1 AND m.target_key=?2 AND m.source_kind='record'",
    )?;
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for (kind, key) in keys(target) {
        if budget.expired() {
            out.deadline_reached = true;
            out.records.more_is_floor = true;
            break;
        }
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
    let floor = out.records.more_is_floor;
    out.records = Section::capped(found, MAX_RECORDS);
    out.records.more_is_floor |= floor;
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
    let mut ignored = false;
    recent_changes_bounded(snapshot, target, None, &mut ignored)
}

fn recent_changes_bounded(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    budget: Option<&Budget>,
    deadline_reached: &mut bool,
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
        if budget.is_some_and(Budget::expired) {
            *deadline_reached = true;
            floor = true;
            break;
        }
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
    let (touch_unread, touch_floor) =
        collect_touches(conn, target, scan, budget, deadline_reached, &mut found)?;
    unread += touch_unread;
    floor |= touch_floor;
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

fn collect_touches(
    conn: &rusqlite::Connection,
    target: &TargetOf,
    scan: i64,
    budget: Option<&Budget>,
    deadline_reached: &mut bool,
    found: &mut Vec<(RecentChange, i64)>,
) -> Result<(usize, bool)> {
    let mut touches = conn.prepare_cached(
        "SELECT at_unix_ms, touch_kind, actor FROM touches
         WHERE target_kind=?1 AND target_key=?2 AND restricted_record IS NULL
         ORDER BY at_unix_ms DESC LIMIT ?3",
    )?;
    let mut count_touches = conn.prepare_cached(
        "SELECT count(*) FROM touches
         WHERE target_kind=?1 AND target_key=?2 AND restricted_record IS NULL",
    )?;
    let (mut unread, mut floor) = (0usize, false);
    for (kind, key) in keys(target) {
        if budget.is_some_and(Budget::expired) {
            *deadline_reached = true;
            floor = true;
            break;
        }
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
    Ok((unread, floor))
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
