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
    covering::{CoveringQuery, covering_tests},
    go_pkg::{SiblingQuery, same_package_siblings},
    impact_history::{recent_changes_bounded, records},
    intra::expand_intra_file,
    match_qualifiers, matched_symbol_entries, name_postings,
    reexports::{SymbolMatch, direct_importers_of},
    refs::{decode_scan_names, scan_profile},
    symbol_importers_with_chains,
    target::{FileRef, resolve_in},
};
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::{
        covers::CoverHow,
        declared::{file_module_segments, norm_segment},
    },
    store::{ReadSnapshot, Reader},
};
use crate::search::{
    Budget, DEFAULT_DEADLINE, FileRead,
    ref_lines::{RefScanSpec, TargetProfile, scan_ref_file},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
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
    /// File path chain from the defining file to `path` (inclusive).
    pub chain: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveringTest {
    pub path: String,
    pub how: Option<CoverHow>,
    /// Covered through a shared test helper's import.
    pub via_helper: bool,
    /// File path chain from the defining file to `path` (empty for inline tests).
    pub chain: Vec<String>,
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
    let (raw_callers, verified_callers, caller_chains) =
        (walked.found, walked.verified, walked.chains);
    let mut test_ids = HashSet::new();
    if on_time(&mut out) {
        let covered = covering_tests(&CoveringQuery {
            snapshot: &snapshot,
            root,
            target: &target,
            files: &out.files,
            verified_callers: &verified_callers,
            caller_chains: &caller_chains,
            postings: &postings,
            budget: &budget,
        })?;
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
        finalize_callers(&snapshot, raw_callers, &caller_chains, &test_ids, &mut out)?;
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

struct CallerWalk<'a> {
    snapshot: &'a ReadSnapshot<'a>,
    root: Option<&'a IndexSourceRoot>,
    postings: &'a Postings,
    budget: &'a Budget,
    max_depth: u32,
    max_walk: usize,
    profile: TargetProfile,
    base_qualifiers: HashSet<String>,
    declarations: HashSet<(i64, u32)>,
    postings_cache: HashMap<String, HashSet<i64>>,
    path_cache: HashMap<i64, String>,
    defining: HashSet<i64>,
    best: HashMap<i64, (u32, CallerVia, Vec<i64>)>,
    settled: HashSet<i64>,
    rejected_direct: HashSet<i64>,
    queue: BTreeSet<(u32, i64)>,
    found: Vec<RawCaller>,
    verified: Vec<i64>,
    walk_capped: bool,
    reexport_truncated: bool,
}

impl<'a> CallerWalk<'a> {
    fn new(
        snapshot: &'a ReadSnapshot<'a>,
        root: Option<&'a IndexSourceRoot>,
        target: &TargetOf,
        postings: &'a Postings,
        budget: &'a Budget,
        max_depth: u32,
        defining: &[FileRef],
    ) -> Result<Self> {
        let symbol_name = target.symbols().first().map(|s| s.name.as_str());
        let mut postings_cache = HashMap::new();
        if let Some(name) = symbol_name {
            postings_cache.insert(name.to_lowercase(), postings.direct.clone());
        }
        let (profile, base_qualifiers) = scan_profile(snapshot, target)?;
        let declarations = target
            .symbols()
            .iter()
            .map(|sym| (sym.file.id, sym.line))
            .collect();
        let path_cache = defining.iter().map(|f| (f.id, f.path.clone())).collect();
        Ok(Self {
            snapshot,
            root,
            postings,
            budget,
            max_depth,
            max_walk: MAX_WALK,
            profile,
            base_qualifiers,
            declarations,
            postings_cache,
            path_cache,
            defining: defining.iter().map(|file| file.id).collect(),
            best: HashMap::new(),
            settled: HashSet::new(),
            rejected_direct: HashSet::new(),
            queue: BTreeSet::new(),
            found: Vec::new(),
            verified: Vec::new(),
            walk_capped: false,
            reexport_truncated: false,
        })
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

    fn resolve_path(&mut self, id: i64) -> Result<String> {
        if let Some(path) = self.path_cache.get(&id) {
            return Ok(path.clone());
        }
        let path: String = self
            .snapshot
            .connection()
            .prepare_cached("SELECT path FROM files WHERE id=?1")?
            .query_row([id], |row| row.get(0))?;
        Ok(self.path_cache.entry(id).or_insert(path).clone())
    }

    /// Record or improve the shortest known `[defining, ..., importer]` chain.
    fn relax(
        &mut self,
        importer: i64,
        hops: u32,
        via: CallerVia,
        chain: Vec<i64>,
        out: &mut Impact,
    ) -> bool {
        if hops == 0
            || hops > self.max_depth
            || self.defining.contains(&importer)
            || self.settled.contains(&importer)
        {
            return true;
        }
        if !self.best.contains_key(&importer) && self.best.len() >= self.max_walk {
            self.walk_capped = true;
            out.incomplete.limit_reached = true;
            out.callers.more_is_floor = true;
            return false;
        }
        let prev_hops = self.best.get(&importer).map(|(h, _, _)| *h);
        let better = match self.best.get(&importer) {
            None => true,
            Some((old_hops, old_via, old_chain)) => {
                hops < *old_hops
                    || (hops == *old_hops
                        && (via_rank(via) < via_rank(*old_via)
                            || (via == *old_via && chain < *old_chain)))
            }
        };
        if better {
            if let Some(old_hops) = prev_hops {
                self.queue.remove(&(old_hops, importer));
            }
            self.best.insert(importer, (hops, via, chain));
            self.queue.insert((hops, importer));
        }
        true
    }

    fn verify_symbol_importer(
        &mut self,
        check: &ImporterCheck<'_>,
        out: &mut Impact,
    ) -> Result<bool> {
        let Some(root) = self.root else {
            return Ok(true);
        };
        let path = self.resolve_path(check.importer)?;
        let extra = match_qualifiers(
            self.snapshot,
            check.matches.iter().copied(),
            check.rel_chain,
        )?;
        let expected: HashSet<String> = if check.is_primary {
            self.base_qualifiers.union(&extra).cloned().collect()
        } else {
            file_module_segments(check.def_path)
                .into_iter()
                .map(norm_segment)
                .chain(extra)
                .collect()
        };
        let names = decode_scan_names(check.matched, check.active_name, true);
        let spec = RefScanSpec {
            names: &names,
            profile: if check.is_primary {
                self.profile
            } else {
                TargetProfile::Callable(false)
            },
            declarations: &self.declarations,
            expected_qualifiers: &expected,
            kinds: &[],
        };
        let mut hit = false;
        let read = scan_ref_file(root, &path, check.importer, false, &spec, |_, _, _| {
            hit = true;
        });
        match read {
            FileRead::Done { partial, .. } => {
                if hit {
                    Ok(true)
                } else if partial {
                    out.incomplete.partial_source = true;
                    out.callers.more_is_floor = true;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            FileRead::Absent => Ok(false),
            FileRead::Refused | FileRead::Failed => {
                out.incomplete.unreadable_source = true;
                out.callers.more_is_floor = true;
                Ok(true)
            }
        }
    }

    fn expand_symbol_file(
        &mut self,
        def_id: i64,
        def_path: &str,
        sym_name: &str,
        out: &mut Impact,
    ) -> Result<bool> {
        self.rejected_direct
            .extend(direct_importers_of(self.snapshot, def_id)?);
        for name in std::iter::once(sym_name).chain(self.postings.extra_names_for(def_id)) {
            if self.budget.expired() {
                out.deadline_reached = true;
                return Ok(false);
            }
            let bounds = WalkBounds {
                budget: Some(self.budget),
                max_files: MAX_WALK,
                exclude: Some(&self.defining),
                max_hops: Some(self.max_depth as usize),
            };
            let (imps, stop) = symbol_importers_with_chains(self.snapshot, def_id, name, bounds)?;
            self.note_stop(stop, out);
            let is_primary = name == sym_name;
            for (importer, match_chains) in imps {
                if self.budget.expired() {
                    out.deadline_reached = true;
                    return Ok(false);
                }
                let within_depth = match_chains.values().any(|chain| {
                    let hops = chain.len().saturating_sub(1) as u32;
                    hops > 0 && hops <= self.max_depth
                });
                if !within_depth {
                    continue;
                }
                let entries = matched_symbol_entries(
                    self.snapshot,
                    &mut self.postings_cache,
                    importer,
                    &match_chains,
                )?;
                let mut by_chain: BTreeMap<&[i64], Vec<&SymbolMatch>> = BTreeMap::new();
                for (sym_match, chain) in entries {
                    let hops = chain.len().saturating_sub(1) as u32;
                    if hops > 0 && hops <= self.max_depth {
                        by_chain.entry(chain).or_default().push(sym_match);
                    }
                }
                if by_chain.is_empty() {
                    if is_primary {
                        self.rejected_direct.insert(importer);
                    }
                    continue;
                }
                let mut ordered: Vec<(&[i64], Vec<&SymbolMatch>)> = by_chain.into_iter().collect();
                ordered.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
                let mut verified = false;
                for (rel_chain, chain_matches) in ordered {
                    let mut matched: Vec<String> =
                        chain_matches.iter().map(|m| m.encoded_scan()).collect();
                    matched.sort_unstable();
                    matched.dedup();
                    let check = ImporterCheck {
                        importer,
                        def_path,
                        active_name: name,
                        is_primary,
                        matched: &matched,
                        matches: &chain_matches,
                        rel_chain,
                    };
                    if self.verify_symbol_importer(&check, out)? {
                        let hops = rel_chain.len().saturating_sub(1) as u32;
                        if !self.relax(importer, hops, CallerVia::Imports, rel_chain.to_vec(), out)
                        {
                            return Ok(false);
                        }
                        verified = true;
                        break;
                    }
                }
                if !verified && is_primary {
                    self.rejected_direct.insert(importer);
                }
            }
            if out.deadline_reached {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn expand_direct_importers(
        &mut self,
        file: i64,
        base_chain: &[i64],
        base_hops: u32,
        via: CallerVia,
        out: &mut Impact,
    ) -> Result<bool> {
        let next_hops = base_hops + 1;
        if next_hops > self.max_depth {
            return Ok(true);
        }
        let snapshot = self.snapshot;
        let mut select = snapshot
            .connection()
            .prepare_cached("SELECT DISTINCT file FROM imp WHERE target_file=?1 ORDER BY file")?;
        let rows = select.query_map([file], |row| row.get::<_, i64>(0))?;
        for row in rows {
            if self.budget.expired() {
                out.deadline_reached = true;
                return Ok(false);
            }
            let imp_id = row?;
            if imp_id == file || self.defining.contains(&imp_id) || self.settled.contains(&imp_id) {
                continue;
            }
            let mut chain = Vec::with_capacity(base_chain.len() + 1);
            chain.extend_from_slice(base_chain);
            chain.push(imp_id);
            if !self.relax(imp_id, next_hops, via, chain, out) {
                return Ok(false);
            }
        }
        Ok(!out.deadline_reached)
    }
}

impl CallerWalk<'_> {
    fn run_dijkstra(&mut self, out: &mut Impact) -> Result<()> {
        while let Some((dist, file)) = self.queue.pop_first() {
            if self.budget.expired() {
                out.deadline_reached = true;
                out.callers.more_is_floor = true;
                break;
            }
            if self.settled.contains(&file) {
                continue;
            }
            let Some((best_dist, via, chain)) = self.best.get(&file).cloned() else {
                continue;
            };
            if best_dist != dist {
                continue;
            }
            if self.settled.len() >= self.max_walk {
                self.walk_capped = true;
                out.incomplete.limit_reached = true;
                out.callers.more_is_floor = true;
                break;
            }
            self.settled.insert(file);
            self.found.push((dist, via, file));
            self.verified.push(file);
            if dist < self.max_depth
                && !self.walk_capped
                && !self.expand_direct_importers(file, &chain, dist, CallerVia::Dependent, out)?
            {
                out.callers.more_is_floor = true;
                if out.deadline_reached {
                    break;
                }
            }
        }
        Ok(())
    }

    fn finish_chains(&mut self, include_name_only: bool, out: &Impact) -> HashMap<i64, Vec<i64>> {
        let mut chains: HashMap<i64, Vec<i64>> = out
            .files
            .iter()
            .map(|file| (file.id, vec![file.id]))
            .collect();
        for (&file, (_, _, chain)) in &self.best {
            if self.settled.contains(&file) {
                chains.insert(file, chain.clone());
            }
        }
        if include_name_only
            && !out.deadline_reached
            && !self.walk_capped
            && !self.reexport_truncated
        {
            let first_def = out.files.first().map(|f| f.id);
            let mut name_only: Vec<i64> = self
                .postings
                .direct
                .iter()
                .copied()
                .filter(|file| {
                    !self.defining.contains(file)
                        && !self.settled.contains(file)
                        && !self.rejected_direct.contains(file)
                })
                .collect();
            name_only.sort_unstable();
            for file in name_only {
                if let Some(def) = first_def {
                    chains.entry(file).or_insert_with(|| vec![def, file]);
                }
                self.found.push((1, CallerVia::NameOnly, file));
            }
        }
        chains
    }
}

struct ImporterCheck<'a> {
    importer: i64,
    def_path: &'a str,
    active_name: &'a str,
    is_primary: bool,
    matched: &'a [String],
    matches: &'a [&'a SymbolMatch],
    rel_chain: &'a [i64],
}

fn via_rank(via: CallerVia) -> u8 {
    match via {
        CallerVia::Imports => 0,
        CallerVia::Dependent => 1,
        CallerVia::NameOnly => 2,
    }
}

#[derive(Default)]
struct WalkedCallers {
    found: Vec<RawCaller>,
    verified: Vec<i64>,
    chains: HashMap<i64, Vec<i64>>,
}

/// Walk callers by true shortest edge count (Dijkstra), strictly capped at `depth`,
/// then name-only holders of a symbol.
fn walk_callers(
    snapshot: &ReadSnapshot<'_>,
    root: Option<&IndexSourceRoot>,
    target: &TargetOf,
    postings: &Postings,
    request: &ImpactRequest,
    budget: &Budget,
    out: &mut Impact,
) -> Result<WalkedCallers> {
    let max_depth = match request.depth {
        0 => DEFAULT_DEPTH,
        n => n.min(MAX_DEPTH),
    };
    let symbol_name = target.symbols().first().map(|s| s.name.as_str());
    let mut walk = CallerWalk::new(
        snapshot, root, target, postings, budget, max_depth, &out.files,
    )?;
    let defining_list: Vec<(i64, String)> = out
        .files
        .iter()
        .map(|def| (def.id, def.path.clone()))
        .collect();
    for (def_id, def_path) in &defining_list {
        if budget.expired() {
            out.deadline_reached = true;
            out.callers.more_is_floor = true;
            break;
        }
        let keep_going = match symbol_name {
            Some(sym_name) => walk.expand_symbol_file(*def_id, def_path, sym_name, out)?,
            None => {
                walk.expand_direct_importers(*def_id, &[*def_id], 0, CallerVia::Imports, out)?
            }
        };
        if !keep_going {
            out.callers.more_is_floor = true;
            break;
        }
    }
    if !out.deadline_reached {
        let q = SiblingQuery {
            snapshot,
            root,
            files: &out.files,
            symbol_name,
            postings,
            seen: &walk.defining,
            budget,
        };
        for (def_id, sib_id) in
            same_package_siblings(&q, &mut out.incomplete, &mut out.deadline_reached)?
        {
            if !walk.relax(sib_id, 1, CallerVia::Imports, vec![def_id, sib_id], out) {
                break;
            }
        }
    }
    walk.run_dijkstra(out)?;
    let chains = walk.finish_chains(symbol_name.is_some() && request.include_name_only, out);
    Ok(WalkedCallers {
        found: walk.found,
        verified: walk.verified,
        chains,
    })
}

/// Remove covering tests from callers and resolve display paths up to [`MAX_CALLERS`].
fn finalize_callers(
    snapshot: &ReadSnapshot<'_>,
    mut found: Vec<RawCaller>,
    chains: &HashMap<i64, Vec<i64>>,
    tests: &HashSet<i64>,
    out: &mut Impact,
) -> Result<()> {
    found.retain(|(_, _, file)| !tests.contains(file));
    found.sort_by_key(|(depth, via, file)| {
        let group = u8::from(*via == CallerVia::NameOnly);
        (group, *depth, *file)
    });
    let more = found.len().saturating_sub(MAX_CALLERS);
    let mut path_cache: HashMap<i64, String> = HashMap::new();
    let mut path_of = snapshot
        .connection()
        .prepare_cached("SELECT path FROM files WHERE id=?1")?;
    let mut resolve = |id: i64| -> Result<String> {
        if let Some(p) = path_cache.get(&id) {
            return Ok(p.clone());
        }
        let p: String = path_of.query_row([id], |row| row.get(0))?;
        path_cache.insert(id, p.clone());
        Ok(p)
    };
    let mut items = Vec::with_capacity(found.len().min(MAX_CALLERS));
    for (depth, via, file) in found.into_iter().take(MAX_CALLERS) {
        let path = resolve(file)?;
        let chain = match chains.get(&file) {
            Some(ids) => ids
                .iter()
                .map(|&id| resolve(id))
                .collect::<Result<Vec<_>>>()?,
            None => Vec::new(),
        };
        items.push(Caller {
            path,
            depth,
            via,
            chain,
        });
    }
    out.callers.items = items;
    out.callers.more = more;
    Ok(())
}

pub(crate) use super::covering::cover_how;
pub(crate) use super::impact_history::{keys, recent_changes};
