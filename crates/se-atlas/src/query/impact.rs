//! What an edit to a target could affect, in sections read from one
//! snapshot and never from the disk:
//!
//! * callers: files whose resolved imports reach the target and whose code
//!   names it, then possible callers whose code names it with no import to
//!   verify it, then the importers of verified callers up to `depth`, and on
//!   request files that only mention the name;
//! * covering tests, from `covers_target`, keeping how each covers it;
//! * project-visible records that mention the target;
//! * recent changes to the target, from `changes` and `touches`.
//!
//! Past the soft deadline the sections gathered so far come back with
//! `deadline_reached` set; impact never fails for running out of time.
mod callers;
mod listing;
mod possible;

use super::{
    Answer, Section, SymbolRef, Target,
    covering::{CoveringQuery, covering_tests},
    impact_history::{recent_changes_bounded, records},
    intra::expand_intra_file,
    name_postings,
    target::{FileRef, resolve_in},
};
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::{covers::CoverHow, imports_unknown},
    store::Reader,
};
use crate::search::{Budget, DEFAULT_DEADLINE};
use callers::walk_callers;
use listing::finalize_callers;
pub(crate) use listing::{WalkedCallers, only_origin};
use std::{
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
pub(super) const MAX_WALK: usize = 10_000;

#[derive(Clone, Debug)]
pub struct ImpactRequest {
    pub target: Target,
    /// Reverse import levels, 1 to [`MAX_DEPTH`]; zero means the default.
    pub depth: u32,
    pub deadline: Duration,
    /// Also list files that hold the name without using it in code, and tests
    /// matched by filename alone.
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
    /// Its code names the symbol, but no import verifies which one it means.
    Possible,
    /// Holds the name, perhaps only in a comment or a string.
    NameOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub path: String,
    pub depth: u32,
    pub via: CallerVia,
    /// How this caller relates to the target symbol (`None` for whole-file targets
    /// where symbol usage was not checked).
    pub relation: Option<se_types::code::DependentRelation>,
    /// File path chain from the defining file to `path` (inclusive).
    pub chain: Vec<String>,
    /// The one defining file it reaches, when the target names several.
    pub definition: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveringTest {
    pub path: String,
    /// How the index links it; `None` when only the name does.
    pub how: Option<CoverHow>,
    /// Its code names the symbol, even when no link verifies which one.
    pub names_target: bool,
    /// Covered through a shared test helper's import.
    pub via_helper: bool,
    /// File path chain from the defining file to `path` (empty for inline tests).
    pub chain: Vec<String>,
    /// The one defining file it reaches, when the target names several.
    pub definition: Option<String>,
}

impl CoveringTest {
    /// Whether anything beyond a shared filename or a mention ties it to the
    /// target.
    pub fn reaches(&self) -> bool {
        self.names_target || !matches!(self.how, None | Some(CoverHow::Name))
    }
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
    /// Nothing proven was found, in a kind of file whose imports are not
    /// understood: unknown, not none.
    pub imports_unknown: bool,
}

impl ImpactIncomplete {
    pub fn any(self) -> bool {
        self.unreadable_source || self.partial_source || self.limit_reached || self.imports_unknown
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.unreadable_source |= other.unreadable_source;
        self.partial_source |= other.partial_source;
        self.limit_reached |= other.limit_reached;
        self.imports_unknown |= other.imports_unknown;
    }
}

pub(crate) struct Postings {
    pub direct: HashSet<i64>,
    pub chain: HashSet<i64>,
    pub extra_names_by_file: HashMap<i64, Vec<String>>,
}

impl Postings {
    pub fn extra_names_for(&self, file_id: i64) -> impl Iterator<Item = &str> {
        self.extra_names_by_file
            .get(&file_id)
            .into_iter()
            .flat_map(|names| names.iter().map(String::as_str))
    }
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
        extra_names_by_file: expansion.extra_names_by_file,
    };
    // Each section starts only while time remains.
    let on_time = |out: &mut Impact| {
        out.deadline_reached |= budget.expired();
        !out.deadline_reached
    };
    let walked = if on_time(&mut out) {
        walk_callers(
            &snapshot, root, &target, &postings, request, &budget, &mut out,
        )?
    } else {
        out.callers.more_is_floor = true;
        WalkedCallers::default()
    };
    let mut test_ids = HashSet::new();
    // Run even past the deadline: tests the walk already read are listed.
    out.deadline_reached |= budget.expired();
    let covered = covering_tests(&CoveringQuery {
        snapshot: &snapshot,
        root,
        target: &target,
        files: &out.files,
        walked: &walked,
        postings: &postings,
        budget: &budget,
    })?;
    out.deadline_reached |= covered.deadline_reached;
    out.incomplete.merge(covered.incomplete);
    let mut covered_items = covered.items;
    if !request.include_name_only {
        covered_items.retain(|(_, test)| test.reaches());
    }
    test_ids.extend(
        covered_items
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| !covered.inline_callers.contains(id)),
    );
    let mut section = Section::capped(
        covered_items.into_iter().map(|(_, test)| test).collect(),
        MAX_TESTS,
    );
    section.more_is_floor |=
        out.tests.more_is_floor || out.deadline_reached || out.incomplete.any();
    out.tests = section;
    finalize_callers(&snapshot, walked, &test_ids, &mut out)?;
    let proven = |caller: &Caller| matches!(caller.via, CallerVia::Imports | CallerVia::Dependent);
    if out.tests.items.is_empty()
        && !out.callers.items.iter().any(proven)
        && out.files.iter().any(|file| imports_unknown(&file.path))
    {
        out.incomplete.imports_unknown = true;
        out.callers.more_is_floor = true;
        out.tests.more_is_floor = true;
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

pub(crate) use super::covering::cover_how;
pub(crate) use super::impact_history::{keys, recent_changes};
