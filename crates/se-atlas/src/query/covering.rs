//! Covering-test discovery for `query::impact`.
//!
//! Combines verified `covers` edges (`Import`, `Inline`), selective re-export
//! importers, verified same-package Go tests (`SamePackage`), transitive
//! caller tests, filename-convention edges (`Name`, gated by
//! `include_name_only` on the wire), and name-only fallback matches (`how: None`).
mod go;

use super::{
    TargetOf, dir_of,
    go_pkg::{self, CallerTestQuery},
    impact::{CoveringTest, ImpactIncomplete, Postings},
    importers_with_chains, match_qualifiers, matched_symbol_entries,
    reexports::{SymbolMatch, direct_import_matches, symbol_match_present},
    refs::{decode_scan_names, scan_profile},
    symbol_importers_with_chains,
    target::{FileRef, file_symbols},
};
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::{SymbolKind, covers::CoverHow, flags},
    store::ReadSnapshot,
};
use crate::search::{
    Budget, FileRead,
    ref_lines::{RefScanSpec, TargetProfile, scan_ref_file},
};
use go::GoCoverCtx;
use std::collections::{HashMap, HashSet};

/// Cap on verified callers inspected for transitive covering tests.
const MAX_TRANSITIVE_TEST_CALLERS: usize = 256;

struct FoundTest {
    tier: u8,
    hop_len: usize,
    misses_name: bool,
    how_rank: i64,
    via_helper: bool,
    path: String,
    id: i64,
    how: Option<CoverHow>,
    chain: Vec<i64>,
}

struct TestCollector<'a> {
    snapshot: &'a ReadSnapshot<'a>,
    root: Option<&'a IndexSourceRoot>,
    symbol_name: Option<&'a str>,
    profile: TargetProfile,
    base_qualifiers: HashSet<String>,
    declarations: HashSet<(i64, u32)>,
    target_is_method: bool,
    postings: &'a Postings,
    budget: &'a Budget,
    postings_cache: HashMap<String, HashSet<i64>>,
    caller_syms_cache: HashMap<i64, Vec<String>>,
    go_pkg_cache: HashMap<i64, Option<(String, String)>>,
    seen: HashSet<i64>,
    rejected_go_tests: HashSet<i64>,
    rejected_name_only: HashSet<i64>,
    found: Vec<FoundTest>,
    deadline_reached: bool,
    incomplete: ImpactIncomplete,
}

impl<'a> TestCollector<'a> {
    fn new(
        snapshot: &'a ReadSnapshot<'a>,
        root: Option<&'a IndexSourceRoot>,
        target: &'a TargetOf,
        postings: &'a Postings,
        budget: &'a Budget,
    ) -> Result<Self> {
        let symbol_name = target.symbols().first().map(|s| s.name.as_str());
        let (profile, base_qualifiers) = scan_profile(snapshot, target)?;
        let declarations: HashSet<(i64, u32)> = target
            .symbols()
            .iter()
            .map(|s| (s.file.id, s.line))
            .collect();
        let target_is_method = target
            .symbols()
            .iter()
            .any(|s| s.kind == Some(SymbolKind::Method));
        let mut postings_cache = HashMap::new();
        if let Some(name) = symbol_name {
            postings_cache.insert(name.to_lowercase(), postings.direct.clone());
        }
        Ok(Self {
            snapshot,
            root,
            symbol_name,
            profile,
            base_qualifiers,
            declarations,
            target_is_method,
            postings,
            budget,
            postings_cache,
            caller_syms_cache: HashMap::new(),
            go_pkg_cache: HashMap::new(),
            seen: HashSet::new(),
            rejected_go_tests: HashSet::new(),
            rejected_name_only: HashSet::new(),
            found: Vec::new(),
            deadline_reached: false,
            incomplete: ImpactIncomplete::default(),
        })
    }

    fn expired(&mut self) -> bool {
        if self.budget.expired() {
            self.deadline_reached = true;
            return true;
        }
        false
    }

    fn helper_bridge(&self, test_id: i64, target_id: i64) -> Result<Option<i64>> {
        let mut select = self.snapshot.connection().prepare_cached(
            "SELECT h.file FROM imp t JOIN imp h ON h.file = t.target_file
             WHERE t.file=?1 AND h.target_file=?2 AND h.file != ?1 AND h.file != ?2
             LIMIT 1",
        )?;
        let mut rows = select.query(rusqlite::params![test_id, target_id])?;
        if let Some(row) = rows.next()? {
            return Ok(Some(row.get(0)?));
        }
        Ok(None)
    }

    fn extend_chain(
        &self,
        prefix: &[i64],
        target_id: i64,
        test_id: i64,
        via_helper: bool,
    ) -> Result<Vec<i64>> {
        let mut chain = if prefix.is_empty() {
            vec![target_id]
        } else {
            prefix.to_vec()
        };
        if via_helper
            && let Some(helper) = self.helper_bridge(test_id, target_id)?
            && !chain.contains(&helper)
        {
            chain.push(helper);
        }
        if chain.last() != Some(&test_id) {
            chain.push(test_id);
        }
        Ok(chain)
    }

    fn collect_covers(
        &mut self,
        target_ids: &[i64],
        caller_chains: Option<&HashMap<i64, Vec<i64>>>,
        tier: u8,
        require_name: bool,
        name_edges_only: bool,
        allow_inline: bool,
    ) -> Result<()> {
        let mut select = self.snapshot.connection().prepare_cached(
            "SELECT c.test_file, f.path, c.how, c.via_helper FROM covers c
             JOIN files f ON f.id = c.test_file WHERE c.target_file=?1",
        )?;
        for &target_id in target_ids {
            if self.expired() {
                break;
            }
            for row in select.query_map([target_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            })? {
                if self.expired() {
                    break;
                }
                let (id, path, how_code, via_helper) = row?;
                let how = cover_how(how_code);
                let is_name_edge = how == Some(CoverHow::Name);
                if is_name_edge != name_edges_only {
                    continue;
                }
                if !allow_inline && (how == Some(CoverHow::Inline) || id == target_id) {
                    continue;
                }
                if how == Some(CoverHow::Import) && path.ends_with("_test.go") {
                    if !self.verify_go_import_cover(
                        id,
                        &path,
                        target_id,
                        via_helper,
                        caller_chains.is_none(),
                    )? {
                        if caller_chains.is_none() {
                            self.rejected_go_tests.insert(id);
                            self.rejected_name_only.insert(id);
                        }
                        continue;
                    }
                } else if how == Some(CoverHow::Import)
                    && !via_helper
                    && caller_chains.is_none()
                    && let Some(sym) = self.symbol_name
                    && !self.verify_direct_import_cover(id, &path, target_id, sym)?
                {
                    self.rejected_name_only.insert(id);
                    continue;
                }
                if self.seen.insert(id) {
                    let chain = if how == Some(CoverHow::Inline) {
                        Vec::new()
                    } else {
                        let prefix = caller_chains
                            .and_then(|map| map.get(&target_id))
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        self.extend_chain(prefix, target_id, id, via_helper)?
                    };
                    let hop_len = chain.len().saturating_sub(1);
                    let names = !require_name || self.postings.chain.contains(&id);
                    self.found.push(FoundTest {
                        tier,
                        hop_len,
                        misses_name: !names,
                        how_rank: rank_of(how),
                        via_helper,
                        path,
                        id,
                        how,
                        chain,
                    });
                }
            }
        }
        Ok(())
    }

    fn verify_go_import_cover(
        &mut self,
        test_id: i64,
        test_path: &str,
        target_id: i64,
        via_helper: bool,
        is_direct_target: bool,
    ) -> Result<bool> {
        let mut check_files = vec![(test_id, test_path.to_owned())];
        if via_helper && let Some(helper_id) = self.helper_bridge(test_id, target_id)? {
            let helper_path: String = self
                .snapshot
                .connection()
                .prepare_cached("SELECT path FROM files WHERE id=?1")?
                .query_row([helper_id], |r| r.get(0))?;
            check_files.push((helper_id, helper_path));
        }
        if is_direct_target {
            let Some(sym) = self.symbol_name else {
                return Ok(true);
            };
            for (file_id, file_path) in check_files {
                if self.go_file_uses_target_symbol(file_id, &file_path, target_id, sym)? {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        let caller_syms: Vec<String> = match self.caller_syms_cache.entry(target_id) {
            std::collections::hash_map::Entry::Occupied(e) => e.get().clone(),
            std::collections::hash_map::Entry::Vacant(slot) => {
                let names: Vec<String> = file_symbols(self.snapshot, target_id)?
                    .into_iter()
                    .map(|s| s.name)
                    .collect();
                slot.insert(names).clone()
            }
        };
        if caller_syms.is_empty() && self.symbol_name.is_none() {
            return Ok(true);
        }
        for (file_id, file_path) in check_files {
            if self.go_file_uses_caller_symbol(file_id, &file_path, target_id, &caller_syms)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn verify_qualified_match_in_source(
        &mut self,
        test_id: i64,
        test_path: &str,
        target_id: i64,
        active_name: &str,
        m: &SymbolMatch,
    ) -> Result<bool> {
        let Some(root) = self.root else {
            return Ok(true);
        };
        let extra = match_qualifiers(self.snapshot, std::iter::once(m), &[target_id, test_id])?;
        let expected: HashSet<String> = self.base_qualifiers.union(&extra).cloned().collect();
        let encoded = [m.encoded_scan()];
        let names = decode_scan_names(&encoded, active_name, true);
        let spec = RefScanSpec {
            names: &names,
            profile: self.profile,
            declarations: &self.declarations,
            expected_qualifiers: &expected,
            kinds: &[],
        };
        let mut hit = false;
        match scan_ref_file(root, test_path, test_id, false, &spec, |_, _, _| {
            hit = true;
        }) {
            FileRead::Done { partial, .. } => {
                if hit {
                    Ok(true)
                } else if partial {
                    self.incomplete.partial_source = true;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            FileRead::Absent => Ok(false),
            FileRead::Refused | FileRead::Failed => {
                self.incomplete.unreadable_source = true;
                Ok(true)
            }
        }
    }

    fn verify_direct_import_cover(
        &mut self,
        test_id: i64,
        test_path: &str,
        target_id: i64,
        sym: &str,
    ) -> Result<bool> {
        let names: Vec<String> = std::iter::once(sym)
            .chain(self.postings.extra_names_for(target_id))
            .map(str::to_owned)
            .collect();
        for name in &names {
            let matches = direct_import_matches(self.snapshot, target_id, test_id, name)?;
            for m in &matches {
                if !symbol_match_present(self.snapshot, &mut self.postings_cache, test_id, m)? {
                    continue;
                }
                if !m.qualifier_only
                    || self
                        .verify_qualified_match_in_source(test_id, test_path, target_id, name, m)?
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn go_ctx(&mut self) -> GoCoverCtx<'_, 'a> {
        GoCoverCtx {
            snapshot: self.snapshot,
            root: self.root,
            symbol_name: self.symbol_name,
            target_is_method: self.target_is_method,
            postings: self.postings,
            budget: self.budget,
            postings_cache: &mut self.postings_cache,
            go_pkg_cache: &mut self.go_pkg_cache,
            rejected_go_tests: &self.rejected_go_tests,
            deadline_reached: &mut self.deadline_reached,
            incomplete: &mut self.incomplete,
        }
    }

    fn go_file_matches_names<'n>(
        &mut self,
        file_id: i64,
        file_path: &str,
        target_id: i64,
        names: impl Iterator<Item = &'n str>,
    ) -> Result<bool> {
        self.go_ctx()
            .matches_names(file_id, file_path, target_id, names)
    }

    fn go_file_uses_target_symbol(
        &mut self,
        file_id: i64,
        file_path: &str,
        target_id: i64,
        sym: &str,
    ) -> Result<bool> {
        if !self.postings.chain.contains(&file_id) && !self.postings.direct.contains(&file_id) {
            return Ok(false);
        }
        let names: Vec<String> = std::iter::once(sym)
            .chain(self.postings.extra_names_for(target_id))
            .map(str::to_owned)
            .collect();
        self.go_file_matches_names(
            file_id,
            file_path,
            target_id,
            names.iter().map(String::as_str),
        )
    }

    fn go_file_uses_caller_symbol(
        &mut self,
        file_id: i64,
        file_path: &str,
        target_id: i64,
        caller_syms: &[String],
    ) -> Result<bool> {
        let names = caller_syms
            .iter()
            .map(String::as_str)
            .chain(self.symbol_name);
        self.go_file_matches_names(file_id, file_path, target_id, names)
    }

    fn collect_reexports(&mut self, files: &[FileRef]) -> Result<()> {
        let test_flag = i64::from(flags::TEST);
        let mut test_meta = self
            .snapshot
            .connection()
            .prepare_cached("SELECT path, flags FROM files WHERE id=?1")?;
        for file in files {
            if self.expired() {
                break;
            }
            let candidates: Vec<(i64, bool, Vec<i64>)> = match self.symbol_name {
                None => {
                    let (imps, stop) = importers_with_chains(
                        self.snapshot,
                        file.id,
                        super::WalkBounds::new(Some(self.budget)),
                    )?;
                    self.incomplete.limit_reached |= stop.truncated;
                    self.deadline_reached |= stop.deadline_reached;
                    imps.into_iter()
                        .map(|(id, chain)| (id, true, chain))
                        .collect()
                }
                Some(sym_name) => {
                    let mut out = Vec::new();
                    for name in
                        std::iter::once(sym_name).chain(self.postings.extra_names_for(file.id))
                    {
                        if self.expired() {
                            break;
                        }
                        let (imps, stop) = symbol_importers_with_chains(
                            self.snapshot,
                            file.id,
                            name,
                            super::WalkBounds::new(Some(self.budget)),
                        )?;
                        self.incomplete.limit_reached |= stop.truncated;
                        self.deadline_reached |= stop.deadline_reached;
                        for (importer, match_chains) in imps {
                            if self.expired() {
                                break;
                            }
                            if self.seen.contains(&importer) {
                                continue;
                            }
                            let entries = matched_symbol_entries(
                                self.snapshot,
                                &mut self.postings_cache,
                                importer,
                                &match_chains,
                            )?;
                            if let Some(chain) = entries
                                .into_iter()
                                .map(|(_, chain)| chain)
                                .min_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)))
                            {
                                out.push((importer, name == sym_name, chain.to_vec()));
                            }
                        }
                    }
                    out
                }
            };
            for (importer, direct, chain) in candidates {
                if self.expired() {
                    break;
                }
                if self.seen.contains(&importer) || self.rejected_go_tests.contains(&importer) {
                    continue;
                }
                let (path, file_flags): (String, i64) =
                    test_meta.query_row([importer], |row| Ok((row.get(0)?, row.get(1)?)))?;
                if file_flags & test_flag != 0 && self.seen.insert(importer) {
                    let hop_len = chain.len().saturating_sub(1);
                    self.found.push(FoundTest {
                        tier: 1,
                        hop_len,
                        misses_name: !direct,
                        how_rank: rank_of(Some(CoverHow::Import)),
                        via_helper: false,
                        path,
                        id: importer,
                        how: Some(CoverHow::Import),
                        chain,
                    });
                }
            }
        }
        Ok(())
    }

    fn collect_go_same_package(&mut self, files: &[FileRef]) -> Result<()> {
        let defining_go: Vec<&FileRef> = files
            .iter()
            .filter(|f| f.path.ends_with(".go") && !f.path.ends_with("_test.go"))
            .collect();
        if defining_go.is_empty() {
            return Ok(());
        }
        let defining_dirs: HashSet<&str> = defining_go.iter().map(|f| dir_of(&f.path)).collect();
        let defining_ids: HashSet<i64> = files.iter().map(|f| f.id).collect();
        let candidates = go_pkg::tests_in_dirs(
            self.snapshot,
            &defining_dirs,
            &defining_ids,
            &self.seen,
            self.budget,
            &mut self.deadline_reached,
        )?;
        if candidates.is_empty() {
            return Ok(());
        }
        let hits = if let Some(root) = self.root {
            self.go_ctx()
                .same_package_source_hits(root, &defining_go, candidates)?
        } else {
            self.go_ctx()
                .same_package_snapshot_hits(&defining_go, candidates)?
        };
        for (def_id, id, path, direct_hit) in hits {
            if self.seen.insert(id) {
                self.found.push(FoundTest {
                    tier: 1,
                    hop_len: 1,
                    misses_name: !direct_hit,
                    how_rank: rank_of(Some(CoverHow::SamePackage)),
                    via_helper: false,
                    path,
                    id,
                    how: Some(CoverHow::SamePackage),
                    chain: vec![def_id, id],
                });
            }
        }
        Ok(())
    }

    fn collect_go_same_package_callers(
        &mut self,
        defining_files: &[FileRef],
        callers: &[i64],
        caller_chains: &HashMap<i64, Vec<i64>>,
    ) -> Result<()> {
        let hits = go_pkg::caller_tests(
            &CallerTestQuery {
                snapshot: self.snapshot,
                root: self.root,
                defining_files,
                symbol_name: self.symbol_name,
                callers,
                seen: &self.seen,
                budget: self.budget,
            },
            &mut self.incomplete,
            &mut self.deadline_reached,
        )?;
        for (caller_id, id, path) in hits {
            if self.seen.insert(id) {
                let prefix = caller_chains
                    .get(&caller_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let chain = self.extend_chain(prefix, caller_id, id, false)?;
                let hop_len = chain.len().saturating_sub(1);
                let direct_hit = self.postings.chain.contains(&id);
                self.found.push(FoundTest {
                    tier: 1,
                    hop_len,
                    misses_name: !direct_hit,
                    how_rank: rank_of(Some(CoverHow::SamePackage)),
                    via_helper: false,
                    path,
                    id,
                    how: Some(CoverHow::SamePackage),
                    chain,
                });
            }
        }
        Ok(())
    }

    fn collect_name_only_refs(&mut self, files: &[FileRef]) -> Result<()> {
        let Some(first_def) = files.first().map(|f| f.id) else {
            return Ok(());
        };
        if self.symbol_name.is_none() {
            return Ok(());
        }
        let test_flag = i64::from(flags::TEST);
        let defining_ids: HashSet<i64> = files.iter().map(|f| f.id).collect();
        let mut all_tests = self
            .snapshot
            .connection()
            .prepare_cached("SELECT id, path FROM files WHERE flags & ?1 != 0")?;
        for row in all_tests.query_map([test_flag], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })? {
            if self.expired() {
                break;
            }
            let (id, path) = row?;
            if defining_ids.contains(&id)
                || self.seen.contains(&id)
                || self.rejected_go_tests.contains(&id)
                || self.rejected_name_only.contains(&id)
            {
                continue;
            }
            if self.postings.direct.contains(&id) && self.seen.insert(id) {
                self.found.push(FoundTest {
                    tier: 2,
                    hop_len: 1,
                    misses_name: false,
                    how_rank: rank_of(None),
                    via_helper: false,
                    path,
                    id,
                    how: None,
                    chain: vec![first_def, id],
                });
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<(i64, CoveringTest)>> {
        self.found.sort_by(|a, b| {
            (
                a.tier,
                a.hop_len,
                a.misses_name,
                a.how_rank,
                a.via_helper,
                &a.path,
                a.id,
            )
                .cmp(&(
                    b.tier,
                    b.hop_len,
                    b.misses_name,
                    b.how_rank,
                    b.via_helper,
                    &b.path,
                    b.id,
                ))
        });
        let mut path_cache: HashMap<i64, String> = HashMap::new();
        let mut path_of = self
            .snapshot
            .connection()
            .prepare_cached("SELECT path FROM files WHERE id=?1")?;
        let mut out = Vec::with_capacity(self.found.len());
        for entry in self.found {
            let mut chain_paths = Vec::with_capacity(entry.chain.len());
            for file_id in entry.chain {
                let p = match path_cache.entry(file_id) {
                    std::collections::hash_map::Entry::Occupied(e) => e.get().clone(),
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        let resolved: String = path_of.query_row([file_id], |r| r.get(0))?;
                        slot.insert(resolved).clone()
                    }
                };
                chain_paths.push(p);
            }
            out.push((
                entry.id,
                CoveringTest {
                    path: entry.path,
                    how: entry.how,
                    via_helper: entry.via_helper,
                    chain: chain_paths,
                },
            ));
        }
        Ok(out)
    }
}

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

fn rank_of(how: Option<CoverHow>) -> i64 {
    match how {
        Some(CoverHow::Import) => 1,
        Some(CoverHow::Inline) => 2,
        Some(CoverHow::SamePackage) => 3,
        Some(CoverHow::Name) => 4,
        None => 99,
    }
}

pub(crate) struct CoveredTests {
    pub items: Vec<(i64, CoveringTest)>,
    pub incomplete: ImpactIncomplete,
    pub deadline_reached: bool,
}

pub(crate) struct CoveringQuery<'a> {
    pub snapshot: &'a ReadSnapshot<'a>,
    pub root: Option<&'a IndexSourceRoot>,
    pub target: &'a TargetOf,
    pub files: &'a [FileRef],
    pub verified_callers: &'a [i64],
    pub caller_chains: &'a HashMap<i64, Vec<i64>>,
    pub postings: &'a Postings,
    pub budget: &'a Budget,
}

pub(crate) fn covering_tests(query: &CoveringQuery<'_>) -> Result<CoveredTests> {
    let CoveringQuery {
        snapshot,
        root,
        target,
        files,
        verified_callers,
        caller_chains,
        postings,
        budget,
    } = *query;
    let symbol = !target.symbols().is_empty();
    let mut collector = TestCollector::new(snapshot, root, target, postings, budget)?;
    let file_ids: Vec<i64> = files.iter().map(|f| f.id).collect();
    let callers = if verified_callers.len() > MAX_TRANSITIVE_TEST_CALLERS {
        collector.incomplete.limit_reached = true;
        &verified_callers[..MAX_TRANSITIVE_TEST_CALLERS]
    } else {
        verified_callers
    };
    collector.collect_covers(&file_ids, None, 0, symbol, false, true)?;
    if !collector.deadline_reached {
        collector.collect_reexports(files)?;
    }
    if !collector.deadline_reached {
        collector.collect_go_same_package(files)?;
    }
    if !collector.deadline_reached && !callers.is_empty() {
        collector.collect_covers(callers, Some(caller_chains), 1, false, false, false)?;
    }
    if !collector.deadline_reached && !callers.is_empty() {
        collector.collect_go_same_package_callers(files, callers, caller_chains)?;
    }
    if !collector.deadline_reached {
        collector.collect_covers(&file_ids, None, 2, symbol, true, false)?;
    }
    if !collector.deadline_reached && !callers.is_empty() {
        collector.collect_covers(callers, Some(caller_chains), 2, false, true, false)?;
    }
    if !collector.deadline_reached {
        collector.collect_name_only_refs(files)?;
    }
    let deadline_reached = collector.deadline_reached;
    let incomplete = collector.incomplete;
    Ok(CoveredTests {
        items: collector.finish()?,
        incomplete,
        deadline_reached,
    })
}
