//! Covering-test discovery for `query::impact`.
//!
//! Combines verified `covers` edges (`Import`, `Inline`), selective re-export
//! importers, verified same-package Go tests (`SamePackage`: matching Go
//! `package` clause + masked code reference), filename-convention edges
//! (`Name`, gated by `include_name_only` on the wire), and name-only fallback
//! matches (`how: None`).
use super::{
    TargetOf, dir_of,
    impact::{CoveringTest, ImpactIncomplete, Postings, cover_how},
    importers, matched_scan_names, symbol_importers,
    target::FileRef,
};
use crate::index::{
    Result,
    custody::{GuardedRead, IndexSourceRoot},
    extract::{Grammar, covers::CoverHow, find_word, flags, lex},
    store::ReadSnapshot,
};
use crate::search::Budget;
use std::collections::{HashMap, HashSet};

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
    root: Option<&'a IndexSourceRoot>,
    symbol_name: Option<&'a str>,
    postings: &'a Postings,
    budget: &'a Budget,
    postings_cache: HashMap<String, HashSet<i64>>,
    seen: HashSet<i64>,
    found: Vec<FoundTest>,
    deadline_reached: bool,
    incomplete: ImpactIncomplete,
}

impl<'a> TestCollector<'a> {
    fn new(
        snapshot: &'a ReadSnapshot<'a>,
        root: Option<&'a IndexSourceRoot>,
        symbol_name: Option<&'a str>,
        postings: &'a Postings,
        budget: &'a Budget,
    ) -> Self {
        let mut postings_cache = HashMap::new();
        if let Some(name) = symbol_name {
            postings_cache.insert(name.to_lowercase(), postings.direct.clone());
        }
        Self {
            snapshot,
            root,
            symbol_name,
            postings,
            budget,
            postings_cache,
            seen: HashSet::new(),
            found: Vec::new(),
            deadline_reached: false,
            incomplete: ImpactIncomplete::default(),
        }
    }

    fn expired(&mut self) -> bool {
        if self.budget.expired() {
            self.deadline_reached = true;
            return true;
        }
        false
    }

    fn collect_covers(
        &mut self,
        target_ids: &[i64],
        tier: u8,
        require_name: bool,
        name_edges_only: bool,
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
                if self.seen.insert(id) {
                    let names = !require_name || self.postings.chain.contains(&id);
                    self.found.push(FoundTest {
                        tier,
                        misses_name: !names,
                        how_rank: rank_of(how),
                        via_helper,
                        path,
                        id,
                        how,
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
            if self.expired() {
                break;
            }
            let candidates: Vec<(i64, bool)> = match self.symbol_name {
                None => {
                    let (imps, stop) = importers(
                        self.snapshot,
                        file.id,
                        super::WalkBounds::new(Some(self.budget)),
                    )?;
                    self.incomplete.limit_reached |= stop.truncated;
                    self.deadline_reached |= stop.deadline_reached;
                    imps.into_iter().map(|id| (id, true)).collect()
                }
                Some(sym_name) => {
                    let mut out = Vec::new();
                    for name in std::iter::once(sym_name)
                        .chain(self.postings.extra_names.iter().map(String::as_str))
                    {
                        if self.expired() {
                            break;
                        }
                        let (imps, stop) = symbol_importers(
                            self.snapshot,
                            file.id,
                            name,
                            super::WalkBounds::new(Some(self.budget)),
                        )?;
                        self.incomplete.limit_reached |= stop.truncated;
                        self.deadline_reached |= stop.deadline_reached;
                        for (importer, matches) in imps {
                            if self.expired() {
                                break;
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
                            if !matched.is_empty() {
                                out.push((importer, name == sym_name));
                            }
                        }
                    }
                    out
                }
            };
            for (importer, direct) in candidates {
                if self.expired() {
                    break;
                }
                if self.seen.contains(&importer) {
                    continue;
                }
                let (path, file_flags): (String, i64) =
                    test_meta.query_row([importer], |row| Ok((row.get(0)?, row.get(1)?)))?;
                if file_flags & test_flag != 0 && self.seen.insert(importer) {
                    self.found.push(FoundTest {
                        tier: 1,
                        misses_name: !direct,
                        how_rank: rank_of(Some(CoverHow::Import)),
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
        let test_flag = i64::from(flags::TEST);
        let mut all_tests = self
            .snapshot
            .connection()
            .prepare_cached("SELECT id, path FROM files WHERE flags & ?1 != 0")?;
        let mut candidates = Vec::new();
        for row in all_tests.query_map([test_flag], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })? {
            if self.expired() {
                return Ok(());
            }
            let (id, path) = row?;
            if defining_ids.contains(&id) || self.seen.contains(&id) {
                continue;
            }
            if path.ends_with("_test.go") && defining_dirs.contains(dir_of(&path)) {
                candidates.push((id, path));
            }
        }
        if candidates.is_empty() {
            return Ok(());
        }
        let Some(root) = self.root else {
            self.incomplete.unreadable_source = true;
            return Ok(());
        };
        let mut dir_packages: HashMap<&str, HashSet<String>> = HashMap::new();
        for file in defining_go {
            if self.expired() {
                return Ok(());
            }
            if let Some(masked) = self.read_go_masked(root, &file.path)
                && let Some(pkg) = go_package_name(&masked)
            {
                dir_packages
                    .entry(dir_of(&file.path))
                    .or_default()
                    .insert(pkg.to_owned());
            }
        }
        for (id, path) in candidates {
            if self.expired() {
                return Ok(());
            }
            if self.symbol_name.is_some()
                && !self.postings.chain.contains(&id)
                && !self.postings.direct.contains(&id)
            {
                continue;
            }
            let Some(masked) = self.read_go_masked(root, &path) else {
                continue;
            };
            let Some(test_pkg) = go_package_name(&masked) else {
                continue;
            };
            let same_pkg = dir_packages
                .get(dir_of(&path))
                .is_some_and(|pkgs| pkgs.contains(test_pkg));
            if !same_pkg {
                continue;
            }
            let code_hit = match self.symbol_name {
                None => true,
                Some(sym) => std::iter::once(sym)
                    .chain(self.postings.extra_names.iter().map(String::as_str))
                    .any(|name| find_word(&masked, name).is_some()),
            };
            if code_hit && self.seen.insert(id) {
                let direct_hit = self
                    .symbol_name
                    .is_none_or(|sym| find_word(&masked, sym).is_some());
                self.found.push(FoundTest {
                    tier: 1,
                    misses_name: !direct_hit,
                    how_rank: rank_of(Some(CoverHow::SamePackage)),
                    via_helper: false,
                    path,
                    id,
                    how: Some(CoverHow::SamePackage),
                });
            }
        }
        Ok(())
    }

    fn read_go_masked(&mut self, root: &IndexSourceRoot, path: &str) -> Option<String> {
        match root.read_guarded_file(path) {
            Ok(GuardedRead::Source(file)) => {
                if file.prefix_only {
                    self.incomplete.partial_source = true;
                }
                let text = String::from_utf8_lossy(&file.bytes);
                Some(lex::mask_for(Grammar::Go, &text))
            }
            _ => {
                self.incomplete.unreadable_source = true;
                None
            }
        }
    }

    fn collect_name_only_refs(&mut self, files: &[FileRef]) -> Result<()> {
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
            if defining_ids.contains(&id) || self.seen.contains(&id) {
                continue;
            }
            if self.postings.direct.contains(&id) && self.seen.insert(id) {
                self.found.push(FoundTest {
                    tier: 2,
                    misses_name: false,
                    how_rank: rank_of(None),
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

fn rank_of(how: Option<CoverHow>) -> i64 {
    match how {
        Some(CoverHow::Import) => 1,
        Some(CoverHow::Inline) => 2,
        Some(CoverHow::SamePackage) => 3,
        Some(CoverHow::Name) => 4,
        None => 99,
    }
}

/// Extract the Go `package <name>` identifier from comment/string-masked Go source.
fn go_package_name(masked: &str) -> Option<&str> {
    let trimmed = masked.trim_start();
    let rest = trimmed.strip_prefix("package")?;
    let first = rest.as_bytes().first().copied()?;
    if !first.is_ascii_whitespace() {
        return None;
    }
    let after = rest.trim_start();
    let end = after
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(after.len());
    let name = &after[..end];
    (!name.is_empty()).then_some(name)
}

pub(crate) struct CoveredTests {
    pub items: Vec<(i64, CoveringTest)>,
    pub incomplete: ImpactIncomplete,
    pub deadline_reached: bool,
}

pub(crate) fn covering_tests(
    snapshot: &ReadSnapshot<'_>,
    root: Option<&IndexSourceRoot>,
    target: &TargetOf,
    files: &[FileRef],
    level1_callers: &[i64],
    postings: &Postings,
    budget: &Budget,
) -> Result<CoveredTests> {
    let symbol_name = target.symbols().first().map(|s| s.name.as_str());
    let symbol = symbol_name.is_some();
    let mut collector = TestCollector::new(snapshot, root, symbol_name, postings, budget);
    let file_ids: Vec<i64> = files.iter().map(|f| f.id).collect();
    // 1. Verified import / inline cover edges.
    collector.collect_covers(&file_ids, 0, symbol, false)?;
    // 2. Tests importing through verified re-export barrels.
    if !collector.deadline_reached {
        collector.collect_reexports(files)?;
    }
    // 3. Verified same-package Go tests (matching package clause + masked code).
    if !collector.deadline_reached {
        collector.collect_go_same_package(files)?;
    }
    // 4. Verified cover edges for expanded intra-file level-1 callers.
    if !collector.deadline_reached && postings.expanded {
        collector.collect_covers(level1_callers, 1, true, false)?;
    }
    // 5. Filename-based cover edges (gated behind include_name_only on the wire).
    if !collector.deadline_reached {
        collector.collect_covers(&file_ids, 2, symbol, true)?;
    }
    if !collector.deadline_reached && postings.expanded {
        collector.collect_covers(level1_callers, 2, true, true)?;
    }
    // 6. Remaining name-only posting matches (gated behind include_name_only).
    if !collector.deadline_reached {
        collector.collect_name_only_refs(files)?;
    }
    let deadline_reached = collector.deadline_reached;
    let incomplete = collector.incomplete;
    Ok(CoveredTests {
        items: collector.finish(),
        incomplete,
        deadline_reached,
    })
}
