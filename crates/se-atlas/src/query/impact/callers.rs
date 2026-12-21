//! Bounded shortest-path caller walk and finalization for `query::impact`.
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::declared::{file_module_segments, norm_segment},
    store::ReadSnapshot,
};
use crate::query::{
    TargetOf, WalkBounds, WalkStop,
    go_pkg::{SiblingQuery, same_package_siblings},
    impact::{
        Caller, CallerVia, DEFAULT_DEPTH, Impact, ImpactRequest, MAX_CALLERS, MAX_DEPTH, MAX_WALK,
        Postings,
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
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub(super) type RawCaller = (u32, CallerVia, i64);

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
        for name in std::iter::once(sym_name).chain(self.postings.extra_names_for(def_id)) {
            if self.expired(out) {
                return Ok(false);
            }
            let (imps, stop) = symbol_importers_with_chains(
                self.snapshot,
                def_id,
                name,
                self.walk_bounds(self.max_depth as usize),
            )?;
            self.note_stop(stop, out);
            let is_primary = name == sym_name;
            for (importer, match_chains) in imps {
                if self.expired(out) {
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
pub(super) struct WalkedCallers {
    pub(super) found: Vec<RawCaller>,
    pub(super) verified: Vec<i64>,
    pub(super) chains: HashMap<i64, Vec<i64>>,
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
pub(super) fn finalize_callers(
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
