//! Covering-test discovery for `query::impact`.
//!
//! Combines verified `covers` edges (`Import`, `Inline`), selective re-export
//! importers, verified same-package Go tests (`SamePackage`), transitive
//! caller tests, filename-convention edges (`Name`, gated by
//! `include_name_only` on the wire), and name-only fallback matches (`how: None`).
mod found;
mod go;
mod last_look;

use super::{
    TargetOf,
    impact::{CoveringTest, ImpactIncomplete, Postings, WalkedCallers},
    importers_with_chains, match_qualifiers, matched_symbol_entries,
    reexports::{SymbolMatch, direct_import_matches, symbol_match_present},
    refs::{decode_scan_names, scan_profile},
    symbol_importers_with_chains,
    target::FileRef,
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
pub(crate) use found::cover_how;
use found::{FoundTest, Listing, rank_of};
use last_look::LastLook;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Cap on verified callers inspected for transitive covering tests.
const MAX_TRANSITIVE_TEST_CALLERS: usize = 256;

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
    /// The defining files each verified test reaches.
    origins: HashMap<i64, BTreeSet<i64>>,
    /// Tests that reach a defining file itself: what they also reach through
    /// a caller does not change which definition they test.
    direct: HashSet<i64>,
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
            .any(|s| s.is_member() || s.kind == Some(SymbolKind::Method));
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
            origins: HashMap::new(),
            direct: HashSet::new(),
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
        callers: Option<&WalkedCallers>,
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
                        callers.is_none(),
                    )? {
                        if callers.is_none() {
                            self.rejected_go_tests.insert(id);
                            self.rejected_name_only.insert(id);
                        }
                        continue;
                    }
                } else if how == Some(CoverHow::Import)
                    && !via_helper
                    && callers.is_none()
                    && let Some(sym) = self.symbol_name
                    && !self.verify_direct_import_cover(id, &path, target_id, sym)?
                {
                    self.rejected_name_only.insert(id);
                    continue;
                }
                if !is_name_edge && !self.direct.contains(&id) {
                    let reached = callers.and_then(|walked| walked.origins.get(&target_id));
                    let origins = self.origins.entry(id).or_default();
                    match reached {
                        Some(reached) => origins.extend(reached),
                        None => {
                            origins.insert(target_id);
                        }
                    }
                }
                if self.seen.insert(id) {
                    let chain = if how == Some(CoverHow::Inline) {
                        Vec::new()
                    } else {
                        let prefix = callers
                            .and_then(|walked| walked.chains.get(&target_id))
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
                            // Of several definitions a test may reach more than one.
                            let known = self.seen.contains(&importer);
                            if known && files.len() == 1 {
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
                                self.origins.entry(importer).or_default().insert(file.id);
                                if !known {
                                    out.push((importer, name == sym_name, chain.to_vec()));
                                }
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

    /// Tests whose own source names the target: those an import verifies, when
    /// nothing above listed them, then those only the name ties to it. Read
    /// already, so listed even past the deadline.
    fn collect_named(&mut self, files: &[FileRef], walked: &WalkedCallers) -> Result<()> {
        let Some(first_def) = files.first().map(|f| f.id) else {
            return Ok(());
        };
        let mut named: Vec<i64> = walked.named.iter().copied().collect();
        named.sort_unstable();
        let mut select = self
            .snapshot
            .connection()
            .prepare_cached("SELECT path, flags FROM files WHERE id=?1")?;
        for (id, verified) in named
            .into_iter()
            .map(|id| (id, true))
            .chain(walked.possible_tests.iter().map(|id| (*id, false)))
        {
            let (path, bits): (String, Option<u32>) =
                select.query_row([id], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let test = bits.unwrap_or(0) & flags::TEST != 0;
            if !test || self.rejected_go_tests.contains(&id) || !self.seen.insert(id) {
                continue;
            }
            let chain = match walked.chains.get(&id).filter(|_| verified) {
                Some(chain) => chain.clone(),
                None => vec![first_def, id],
            };
            if let Some(reached) = walked.origins.get(&id).filter(|_| verified) {
                self.origins.entry(id).or_default().extend(reached);
            }
            let how = verified.then_some(CoverHow::Import);
            self.found.push(FoundTest {
                tier: if verified { 1 } else { 2 },
                hop_len: chain.len().saturating_sub(1),
                misses_name: false,
                how_rank: rank_of(how),
                via_helper: false,
                path,
                id,
                how,
                chain,
            });
        }
        Ok(())
    }

    /// Tests that hold the name without their code using it.
    fn collect_mentions(&mut self, files: &[FileRef], walked: &WalkedCallers) -> Result<()> {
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
            if [&defining_ids, &self.seen, &self.rejected_go_tests]
                .into_iter()
                .chain([&self.rejected_name_only, &walked.elsewhere])
                .any(|placed| placed.contains(&id))
                || !self.postings.direct.contains(&id)
            {
                continue;
            }
            self.seen.insert(id);
            self.push_unlinked(id, path, vec![first_def, id]);
        }
        Ok(())
    }

    /// A test nothing in the index links to the target.
    fn push_unlinked(&mut self, id: i64, path: String, chain: Vec<i64>) {
        self.found.push(FoundTest {
            tier: 2,
            hop_len: chain.len().saturating_sub(1),
            misses_name: false,
            how_rank: rank_of(None),
            via_helper: false,
            path,
            id,
            how: None,
            chain,
        });
    }
}

pub(crate) struct CoveredTests {
    pub items: Vec<(i64, CoveringTest)>,
    /// Listed tests that are callers with inline tests, so stay callers too.
    pub inline_callers: HashSet<i64>,
    pub incomplete: ImpactIncomplete,
    pub deadline_reached: bool,
}

pub(crate) struct CoveringQuery<'a> {
    pub snapshot: &'a ReadSnapshot<'a>,
    pub root: Option<&'a IndexSourceRoot>,
    pub target: &'a TargetOf,
    pub files: &'a [FileRef],
    pub walked: &'a WalkedCallers,
    pub postings: &'a Postings,
    pub budget: &'a Budget,
}

pub(crate) fn covering_tests(query: &CoveringQuery<'_>) -> Result<CoveredTests> {
    let CoveringQuery {
        snapshot,
        root,
        target,
        files,
        walked,
        postings,
        budget,
    } = *query;
    let symbol = !target.symbols().is_empty();
    let mut collector = TestCollector::new(snapshot, root, target, postings, budget)?;
    let file_ids: Vec<i64> = files.iter().map(|f| f.id).collect();
    let verified_callers = walked.verified.as_slice();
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
    collector.direct.clone_from(&collector.seen);
    if !collector.deadline_reached && !callers.is_empty() {
        collector.collect_covers(callers, Some(walked), 1, false, false, false)?;
    }
    if !collector.deadline_reached && !callers.is_empty() {
        collector.collect_go_same_package_callers(files, callers, walked)?;
    }
    if !collector.deadline_reached {
        collector.collect_covers(&file_ids, None, 2, symbol, true, false)?;
    }
    if !collector.deadline_reached && !callers.is_empty() {
        collector.collect_covers(callers, Some(walked), 2, false, true, false)?;
    }
    collector.collect_named(files, walked)?;
    if !collector.deadline_reached {
        collector.collect_mentions(files, walked)?;
    }
    let mut seen_naming: HashSet<i64> = walked.possible_tests.iter().copied().collect();
    let mut inline_callers = HashSet::new();
    let linked = |test: &FoundTest| {
        !matches!(test.how, None | Some(CoverHow::Name)) || seen_naming.contains(&test.id)
    };
    if !collector.deadline_reached && !collector.found.iter().any(linked) {
        let mut look = LastLook {
            snapshot,
            root,
            target,
            files,
            walked,
            postings,
            budget,
            incomplete: ImpactIncomplete::default(),
            deadline_reached: false,
        };
        let sightings = look.tests()?;
        collector.incomplete.merge(look.incomplete);
        collector.deadline_reached |= look.deadline_reached;
        let callers: HashSet<i64> = walked.found.iter().map(|(_, _, file)| *file).collect();
        for sighting in sightings {
            if callers.contains(&sighting.id) {
                inline_callers.insert(sighting.id);
            }
            seen_naming.insert(sighting.id);
            collector.found.retain(|test| test.id != sighting.id);
            collector.push_unlinked(sighting.id, sighting.path, sighting.chain);
        }
    }
    let deadline_reached = collector.deadline_reached;
    let incomplete = collector.incomplete;
    let listing = Listing {
        snapshot,
        walked,
        naming: &seen_naming,
        defining: files,
        origins: collector.origins,
    };
    Ok(CoveredTests {
        items: listing.resolve(collector.found)?,
        inline_callers,
        incomplete,
        deadline_reached,
    })
}
