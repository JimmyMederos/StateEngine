//! Bounded shortest-path caller walk and finalization for `query::impact`.
use crate::index::extract::SymbolKind;
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::declared::{file_module_segments, norm_segment},
    store::ReadSnapshot,
};
use crate::query::{
    TargetOf, WalkBounds, WalkStop,
    go_pkg::{SiblingMatch, SiblingQuery, same_package_siblings},
    impact::{
        CallerVia, DEFAULT_DEPTH, Impact, ImpactRequest, MAX_DEPTH, MAX_WALK, Postings,
        listing::{RawCaller, WalkedCallers},
        possible::{Possible, PossibleQuery, possible_users},
    },
    match_qualifiers, matched_symbol_entries,
    reexports::{SymbolMatch, collect_direct_importers},
    refs::{decode_scan_names, scan_profile},
    symbol_importers_with_chains,
    target::FileRef,
};
use crate::search::{
    Budget, FileRead,
    ref_lines::{RefScanSpec, TargetProfile, scan_ref_file},
};
use se_types::code::ReferenceKind;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Hops followed to a file that itself names the symbol: a re-export chain is
/// one symbol under several paths, so past depth 1 its length hides no user.
const SYMBOL_HOPS: u32 = 9;

/// How a verified importer's source uses the symbol.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// Only its import and re-export lines name it, so nothing that merely
    /// depends on the file is affected through it.
    Passes,
    Code,
}

struct CallerWalk<'a> {
    snapshot: &'a ReadSnapshot<'a>,
    root: Option<&'a IndexSourceRoot>,
    postings: &'a Postings,
    budget: &'a Budget,
    max_depth: u32,
    max_walk: usize,
    profile: TargetProfile,
    is_member: bool,
    base_qualifiers: HashSet<String>,
    declarations: HashSet<(i64, u32)>,
    postings_cache: HashMap<String, HashSet<i64>>,
    path_cache: HashMap<i64, String>,
    defining: HashSet<i64>,
    best: HashMap<i64, (u32, CallerVia, Vec<i64>)>,
    settled: HashSet<i64>,
    /// Importers of a defining file that do not import the symbol.
    rejected_direct: HashSet<i64>,
    /// Files whose imports bind the name to something else, or reach the
    /// symbol only past the depth asked for.
    excluded: HashSet<i64>,
    /// Files importing the symbol itself, by whether their code uses it.
    named: HashSet<i64>,
    direct_callers: HashSet<i64>,
    users: HashSet<i64>,
    passing: HashSet<i64>,
    /// The defining files each caller reaches.
    origins: HashMap<i64, BTreeSet<i64>>,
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
        let is_member = target
            .symbols()
            .iter()
            .any(|sym| sym.is_member() || sym.kind == Some(SymbolKind::Method));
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
            is_member,
            base_qualifiers,
            declarations,
            postings_cache,
            path_cache,
            defining: defining.iter().map(|file| file.id).collect(),
            best: HashMap::new(),
            settled: HashSet::new(),
            rejected_direct: HashSet::new(),
            excluded: HashSet::new(),
            named: HashSet::new(),
            direct_callers: HashSet::new(),
            users: HashSet::new(),
            passing: HashSet::new(),
            origins: HashMap::new(),
            queue: BTreeSet::new(),
            found: Vec::new(),
            verified: Vec::new(),
            walk_capped: false,
            reexport_truncated: false,
        })
    }

    /// The longest chain listed for a file naming the symbol itself.
    fn symbol_hops(&self) -> u32 {
        if self.max_depth == 1 { 1 } else { SYMBOL_HOPS }
    }

    /// The importer names the symbol but is no user of it at this depth.
    fn exclude(&mut self, importer: i64) {
        self.rejected_direct.insert(importer);
        self.excluded.insert(importer);
    }

    fn walk_bounds(&self, max_hops: usize) -> WalkBounds<'_> {
        WalkBounds {
            budget: Some(self.budget),
            max_files: self.max_walk,
            exclude: Some(&self.defining),
            max_hops: Some(max_hops),
        }
    }

    fn expired(&self, out: &mut Impact) -> bool {
        if self.budget.expired() {
            out.deadline_reached = true;
            return true;
        }
        false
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
        let limit = match via {
            CallerVia::Imports => self.symbol_hops().max(self.max_depth),
            CallerVia::Dependent | CallerVia::Possible | CallerVia::NameOnly => self.max_depth,
        };
        if hops == 0 || hops > limit || self.defining.contains(&importer) {
            return true;
        }
        let reached: Vec<i64> = match chain.iter().rev().nth(1).and_then(|f| self.origins.get(f)) {
            Some(origins) => origins.iter().copied().collect(),
            None => chain.first().copied().into_iter().collect(),
        };
        self.origins.entry(importer).or_default().extend(reached);
        if self.settled.contains(&importer) {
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
    ) -> Result<Option<Use>> {
        let Some(root) = self.root else {
            return Ok(Some(Use::Code));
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
        let mut used = None;
        let read = scan_ref_file(root, &path, check.importer, false, &spec, |_, _, kind| {
            if !matches!(kind, ReferenceKind::Import | ReferenceKind::Export) {
                used = Some(Use::Code);
            } else if used.is_none() {
                used = Some(Use::Passes);
            }
        });
        Ok(match read {
            FileRead::Done { partial: true, .. } if used != Some(Use::Code) => {
                out.incomplete.partial_source = true;
                out.callers.more_is_floor = true;
                Some(Use::Code)
            }
            FileRead::Done { .. } => used,
            FileRead::Absent => None,
            FileRead::Refused | FileRead::Failed => {
                out.incomplete.unreadable_source = true;
                out.callers.more_is_floor = true;
                Some(Use::Code)
            }
        })
    }

    fn expand_symbol_file(
        &mut self,
        def_id: i64,
        def_path: &str,
        sym_name: &str,
        out: &mut Impact,
    ) -> Result<bool> {
        let direct_bounds = WalkBounds {
            budget: Some(self.budget),
            max_files: self.max_walk,
            exclude: Some(&self.defining),
            max_hops: Some(1),
        };
        let direct_stop = collect_direct_importers(
            self.snapshot,
            def_id,
            direct_bounds,
            &mut self.rejected_direct,
        )?;
        self.note_stop(direct_stop, out);
        if out.deadline_reached {
            return Ok(false);
        }
        self.expand_name(def_id, def_path, sym_name, true, out)
    }

    /// Callers of the declarations in a defining file that call the symbol.
    fn expand_same_file_callers(
        &mut self,
        def_id: i64,
        def_path: &str,
        sym_name: &str,
        out: &mut Impact,
    ) -> Result<bool> {
        let postings = self.postings;
        for name in postings.extra_names_for(def_id) {
            if self.expired(out) {
                return Ok(false);
            }
            if name != sym_name && !self.expand_name(def_id, def_path, name, false, out)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Verified importers of one name declared in a defining file; the target
    /// itself when `is_primary`.
    fn expand_name(
        &mut self,
        def_id: i64,
        def_path: &str,
        name: &str,
        is_primary: bool,
        out: &mut Impact,
    ) -> Result<bool> {
        // The symbol's own chains are read whole even at depth 1, so a
        // file past it is known to use this symbol, not merely its name.
        let (reach, limit) = if is_primary {
            (SYMBOL_HOPS, self.symbol_hops())
        } else {
            (self.max_depth, self.max_depth)
        };
        let bounds = self.walk_bounds(reach as usize);
        let (imps, stop) = symbol_importers_with_chains(self.snapshot, def_id, name, bounds)?;
        self.note_stop(stop, out);
        for (importer, match_chains) in imps {
            if self.expired(out) {
                return Ok(false);
            }
            let within = |chain: &[i64]| {
                let hops = chain.len().saturating_sub(1) as u32;
                hops > 0 && hops <= limit
            };
            if !match_chains.values().any(|chain| within(chain)) {
                if is_primary {
                    self.exclude(importer);
                }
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
                if within(chain) {
                    by_chain.entry(chain).or_default().push(sym_match);
                }
            }
            if by_chain.is_empty() {
                if is_primary {
                    self.exclude(importer);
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
                if let Some(used) = self.verify_symbol_importer(&check, out)? {
                    if is_primary {
                        self.named.insert(importer);
                        if used == Use::Code {
                            self.direct_callers.insert(importer);
                        }
                    }
                    if used == Use::Code {
                        self.passing.remove(&importer);
                        self.users.insert(importer);
                    } else if !self.users.contains(&importer) {
                        self.passing.insert(importer);
                    }
                    let hops = rel_chain.len().saturating_sub(1) as u32;
                    if !self.relax(importer, hops, CallerVia::Imports, rel_chain.to_vec(), out) {
                        return Ok(false);
                    }
                    verified = true;
                    break;
                }
            }
            if !verified && is_primary {
                self.exclude(importer);
            }
        }
        if out.deadline_reached {
            return Ok(false);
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
            if self.expired(out) {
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
    /// Importers of each defining file, the symbol's own when there is one.
    fn expand_defining(
        &mut self,
        defining: &[(i64, String)],
        symbol_name: Option<&str>,
        out: &mut Impact,
    ) -> Result<()> {
        for (def_id, def_path) in defining {
            if self.budget.expired() {
                out.deadline_reached = true;
                out.callers.more_is_floor = true;
                break;
            }
            let keep_going = match symbol_name {
                Some(name) => self.expand_symbol_file(*def_id, def_path, name, out)?,
                None => {
                    self.expand_direct_importers(*def_id, &[*def_id], 0, CallerVia::Imports, out)?
                }
            };
            if !keep_going {
                out.callers.more_is_floor = true;
                break;
            }
        }
        Ok(())
    }

    /// Files beside a defining one in its Go package, which need no import.
    fn expand_siblings(&mut self, symbol_name: Option<&str>, out: &mut Impact) -> Result<()> {
        if out.deadline_reached {
            return Ok(());
        }
        let siblings = same_package_siblings(
            &SiblingQuery {
                snapshot: self.snapshot,
                root: self.root,
                files: &out.files,
                symbol_name,
                is_member: self.is_member,
                postings: self.postings,
                seen: &self.defining,
                budget: self.budget,
            },
            &mut out.incomplete,
            &mut out.deadline_reached,
        )?;
        for hit in siblings {
            match hit.kind {
                SiblingMatch::Direct => {
                    self.named.insert(hit.sibling_id);
                    self.direct_callers.insert(hit.sibling_id);
                    self.users.insert(hit.sibling_id);
                }
                SiblingMatch::Wrapper => {
                    self.users.insert(hit.sibling_id);
                }
                SiblingMatch::WholeFile => {}
            }
            let chain = vec![hit.def_id, hit.sibling_id];
            if !self.relax(hit.sibling_id, 1, CallerVia::Imports, chain, out) {
                break;
            }
        }
        Ok(())
    }

    fn run_dijkstra(&mut self, out: &mut Impact) -> Result<()> {
        while let Some((dist, file)) = self.queue.pop_first() {
            // Past the deadline the callers already found are still listed;
            // only their own dependents are left unread.
            if self.budget.expired() {
                out.deadline_reached = true;
                out.callers.more_is_floor = true;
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
            if self.passing.contains(&file) {
                continue;
            }
            self.verified.push(file);
            if dist < self.max_depth
                && !self.walk_capped
                && !out.deadline_reached
                && !self.expand_direct_importers(file, &chain, dist, CallerVia::Dependent, out)?
            {
                out.callers.more_is_floor = true;
            }
        }
        Ok(())
    }

    fn finish_chains(
        &mut self,
        possible: &Possible,
        mentions: bool,
        out: &Impact,
    ) -> HashMap<i64, Vec<i64>> {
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
        // One reached some other way too keeps that verified route.
        let mut unverified: Vec<(CallerVia, i64)> = possible
            .callers
            .iter()
            .filter(|file| !self.settled.contains(file))
            .map(|file| (CallerVia::Possible, *file))
            .collect();
        // A bare word is no mention of a field or an enum value.
        let mentions = mentions && !matches!(self.profile, TargetProfile::Member(_));
        if mentions && !out.deadline_reached && !self.walk_capped && !self.reexport_truncated {
            let listed: HashSet<i64> = possible.callers.iter().copied().collect();
            let mut rest: Vec<i64> = self
                .postings
                .direct
                .iter()
                .copied()
                .filter(|file| {
                    ![&self.defining, &self.settled, &self.rejected_direct]
                        .into_iter()
                        .chain([&listed, &possible.elsewhere])
                        .any(|placed| placed.contains(file))
                })
                .collect();
            rest.sort_unstable();
            unverified.extend(rest.into_iter().map(|file| (CallerVia::NameOnly, file)));
        }
        let first_def = out.files.first().map(|f| f.id);
        for (via, file) in unverified {
            if let Some(def) = first_def {
                chains.entry(file).or_insert_with(|| vec![def, file]);
            }
            self.found.push((1, via, file));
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
        CallerVia::Possible => 2,
        CallerVia::NameOnly => 3,
    }
}

/// Walk callers by true shortest edge count (Dijkstra), strictly capped at `depth`,
/// then name-only holders of a symbol.
pub(super) fn walk_callers(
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
    walk.expand_defining(&defining_list, symbol_name, out)?;
    walk.expand_siblings(symbol_name, out)?;
    // Files that name the symbol are read before the wider walk, so a slow one
    // never costs the answer a direct caller.
    let placed: HashSet<i64> = walk
        .defining
        .iter()
        .chain(walk.best.keys())
        .chain(&walk.excluded)
        .copied()
        .collect();
    let possible = possible_users(
        &PossibleQuery {
            snapshot,
            root,
            target,
            postings,
            placed: &placed,
            budget,
        },
        out,
    )?;
    if let Some(sym_name) = symbol_name {
        for (def_id, def_path) in &defining_list {
            if out.deadline_reached
                || !walk.expand_same_file_callers(*def_id, def_path, sym_name, out)?
            {
                out.callers.more_is_floor = true;
                break;
            }
        }
    }
    walk.run_dijkstra(out)?;
    let mentions = symbol_name.is_some() && request.include_name_only;
    let chains = walk.finish_chains(&possible, mentions, out);
    Ok(WalkedCallers {
        found: walk.found,
        verified: walk.verified,
        chains,
        named: walk.named,
        direct_callers: walk.direct_callers,
        possible_tests: possible.tests,
        possible_callers: possible.callers.into_iter().collect(),
        excluded: walk.excluded,
        elsewhere: possible.elsewhere,
        origins: walk.origins,
    })
}
