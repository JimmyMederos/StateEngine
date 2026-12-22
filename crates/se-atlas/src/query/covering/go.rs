//! Go-specific covering-test verification for both source-backed and
//! snapshot-only `query::impact` queries.
use super::{
    TestCollector,
    found::{FoundTest, rank_of},
};
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::{covers::CoverHow, find_word},
    store::ReadSnapshot,
};
use crate::query::{
    cached_postings, dir_of,
    go_pkg::{self, CallerTestQuery, GoImportBinding},
    impact::{ImpactIncomplete, Postings, WalkedCallers},
    target::{FileRef, file_symbols},
};
use crate::search::Budget;
use std::collections::{HashMap, HashSet};

struct GoCoverCtx<'a, 's> {
    pub snapshot: &'a ReadSnapshot<'s>,
    pub root: Option<&'a IndexSourceRoot>,
    pub symbol_name: Option<&'a str>,
    pub target_is_method: bool,
    pub postings: &'a Postings,
    pub budget: &'a Budget,
    pub postings_cache: &'a mut HashMap<String, HashSet<i64>>,
    pub go_pkg_cache: &'a mut HashMap<i64, Option<(String, String)>>,
    pub rejected_go_tests: &'a HashSet<i64>,
    pub deadline_reached: &'a mut bool,
    pub incomplete: &'a mut ImpactIncomplete,
}

impl GoCoverCtx<'_, '_> {
    pub(super) fn target_go_pkg(&mut self, target_id: i64) -> Result<Option<(String, String)>> {
        if let Some(cached) = self.go_pkg_cache.get(&target_id) {
            return Ok(cached.clone());
        }
        let target_path: String = self
            .snapshot
            .connection()
            .prepare_cached("SELECT path FROM files WHERE id=?1")?
            .query_row([target_id], |r| r.get(0))?;
        let resolved = if !target_path.ends_with(".go") {
            None
        } else if let Some(root) = self.root {
            go_pkg::read_masked(root, &target_path, self.incomplete)
                .and_then(|masked| go_pkg::package_name(&masked).map(str::to_owned))
                .map(|pkg| (dir_of(&target_path).to_owned(), pkg))
        } else {
            go_pkg::snapshot_package_name(self.snapshot, target_id)?
                .map(|pkg| (dir_of(&target_path).to_owned(), pkg))
        };
        self.go_pkg_cache.insert(target_id, resolved.clone());
        Ok(resolved)
    }

    pub(super) fn snapshot_same_pkg_uses_name(&mut self, file_id: i64, name: &str) -> Result<bool> {
        let bare = format!(".!{name}");
        if cached_postings(self.snapshot, self.postings_cache, &bare)?.contains(&file_id) {
            return Ok(true);
        }
        Ok(self.target_is_method
            && cached_postings(self.snapshot, self.postings_cache, name)?.contains(&file_id))
    }

    pub(super) fn matches_names<'n>(
        &mut self,
        file_id: i64,
        file_path: &str,
        target_id: i64,
        names: impl Iterator<Item = &'n str>,
    ) -> Result<bool> {
        let Some(root) = self.root else {
            return self.snapshot_matches_names(file_id, file_path, target_id, names);
        };
        let Some((raw, masked)) = go_pkg::read_source(root, file_path, self.incomplete) else {
            return Ok(false);
        };
        let target_info = self.target_go_pkg(target_id)?;
        let target_pkg = target_info.as_ref().map(|(_, pkg)| pkg.as_str());
        let same_pkg = target_info.as_ref().is_some_and(|(dir, pkg)| {
            dir == dir_of(file_path) && go_pkg::package_name(&masked) == Some(pkg.as_str())
        });
        if same_pkg {
            return Ok(names
                .into_iter()
                .any(|name| find_word(&masked, name).is_some()));
        }
        let spellings = go_pkg::resolved_import_spellings(self.snapshot, file_id, target_id)?;
        let bindings = go_pkg::import_bindings(&raw, &masked, &spellings, target_pkg);
        Ok(names.into_iter().any(|name| {
            go_pkg::is_go_exported(name) && go_pkg::uses_qualified_symbol(&masked, &bindings, name)
        }))
    }

    fn snapshot_matches_names<'n>(
        &mut self,
        file_id: i64,
        file_path: &str,
        target_id: i64,
        names: impl Iterator<Item = &'n str>,
    ) -> Result<bool> {
        let target_info = self.target_go_pkg(target_id)?;
        let target_pkg = target_info.as_ref().map(|(_, pkg)| pkg.as_str());
        let file_pkg = go_pkg::snapshot_package_name(self.snapshot, file_id)?;
        let same_pkg = target_info.as_ref().is_some_and(|(dir, pkg)| {
            dir == dir_of(file_path) && file_pkg.as_deref() == Some(pkg.as_str())
        });
        if same_pkg {
            for name in names {
                if self.snapshot_same_pkg_uses_name(file_id, name)? {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        let bindings =
            go_pkg::snapshot_import_bindings(self.snapshot, file_id, target_id, target_pkg)?;
        if bindings.is_empty() {
            return Ok(false);
        }
        for name in names {
            if !go_pkg::is_go_exported(name) {
                continue;
            }
            for binding in &bindings {
                let matched = match binding {
                    GoImportBinding::Named(qual) => {
                        let tok = format!(".{qual}.{name}");
                        cached_postings(self.snapshot, self.postings_cache, &tok)?
                            .contains(&file_id)
                    }
                    GoImportBinding::Dot => {
                        let tok = format!(".!{name}");
                        cached_postings(self.snapshot, self.postings_cache, &tok)?
                            .contains(&file_id)
                    }
                    GoImportBinding::Blank => false,
                };
                if matched {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Snapshot-only same-package Go test discovery: returns `(def_id, test_id, path, direct_hit)`.
    pub(super) fn same_package_snapshot_hits(
        &mut self,
        defining_go: &[&FileRef],
        candidates: Vec<(i64, String)>,
    ) -> Result<Vec<(i64, i64, String, bool)>> {
        let mut dir_defs: HashMap<&str, Vec<(i64, String)>> = HashMap::new();
        for file in defining_go {
            if self.budget.expired() {
                *self.deadline_reached = true;
                return Ok(Vec::new());
            }
            if let Some(pkg) = go_pkg::snapshot_package_name(self.snapshot, file.id)? {
                dir_defs
                    .entry(dir_of(&file.path))
                    .or_default()
                    .push((file.id, pkg));
            } else {
                self.incomplete.unreadable_source = true;
            }
        }
        let mut out = Vec::new();
        for (id, path) in candidates {
            if self.budget.expired() {
                *self.deadline_reached = true;
                break;
            }
            if self.rejected_go_tests.contains(&id)
                || (self.symbol_name.is_some()
                    && !self.postings.chain.contains(&id)
                    && !self.postings.direct.contains(&id))
            {
                continue;
            }
            let Some(test_pkg) = go_pkg::snapshot_package_name(self.snapshot, id)? else {
                self.incomplete.unreadable_source = true;
                continue;
            };
            let Some(defs) = dir_defs.get(dir_of(&path)).cloned() else {
                continue;
            };
            let mut matched_def = None;
            for (def_id, def_pkg) in defs {
                if def_pkg != test_pkg {
                    continue;
                }
                let Some(sym) = self.symbol_name else {
                    matched_def = Some(def_id);
                    break;
                };
                let names: Vec<String> = std::iter::once(sym)
                    .chain(self.postings.extra_names_for(def_id))
                    .map(str::to_owned)
                    .collect();
                for name in &names {
                    if self.snapshot_same_pkg_uses_name(id, name)? {
                        matched_def = Some(def_id);
                        break;
                    }
                }
                if matched_def.is_some() {
                    break;
                }
            }
            if let Some(def_id) = matched_def {
                let direct_hit = match self.symbol_name {
                    None => true,
                    Some(sym) => self.snapshot_same_pkg_uses_name(id, sym)?,
                };
                out.push((def_id, id, path, direct_hit));
            }
        }
        Ok(out)
    }

    /// Source-backed same-package Go test discovery: returns `(def_id, test_id, path, direct_hit)`.
    pub(super) fn same_package_source_hits(
        &mut self,
        root: &IndexSourceRoot,
        defining_go: &[&FileRef],
        candidates: Vec<(i64, String)>,
    ) -> Result<Vec<(i64, i64, String, bool)>> {
        let mut dir_defs: HashMap<&str, Vec<(i64, String)>> = HashMap::new();
        for file in defining_go {
            if self.budget.expired() {
                *self.deadline_reached = true;
                return Ok(Vec::new());
            }
            if let Some(masked) = go_pkg::read_masked(root, &file.path, self.incomplete)
                && let Some(pkg) = go_pkg::package_name(&masked)
            {
                dir_defs
                    .entry(dir_of(&file.path))
                    .or_default()
                    .push((file.id, pkg.to_owned()));
            }
        }
        let mut out = Vec::new();
        for (id, path) in candidates {
            if self.budget.expired() {
                *self.deadline_reached = true;
                break;
            }
            if self.rejected_go_tests.contains(&id)
                || (self.symbol_name.is_some()
                    && !self.postings.chain.contains(&id)
                    && !self.postings.direct.contains(&id))
            {
                continue;
            }
            let Some((raw, masked)) = go_pkg::read_source(root, &path, self.incomplete) else {
                continue;
            };
            let Some(test_pkg) = go_pkg::package_name(&masked) else {
                continue;
            };
            let Some(defs) = dir_defs.get(dir_of(&path)) else {
                continue;
            };
            let test = go_pkg::GoTestSource {
                id,
                pkg: test_pkg,
                raw: &raw,
                masked: &masked,
            };
            if let Some(def_id) = self.match_go_same_dir_def(&test, defs)? {
                let direct_hit = self
                    .symbol_name
                    .is_none_or(|sym| find_word(&masked, sym).is_some());
                out.push((def_id, id, path, direct_hit));
            }
        }
        Ok(out)
    }

    fn match_go_same_dir_def(
        &self,
        test: &go_pkg::GoTestSource<'_>,
        defs: &[(i64, String)],
    ) -> Result<Option<i64>> {
        for (def_id, pkg) in defs {
            let names = self
                .symbol_name
                .into_iter()
                .chain(self.postings.extra_names_for(*def_id));
            if go_pkg::same_dir_test_matches(
                self.snapshot,
                test,
                *def_id,
                pkg,
                names,
                self.symbol_name.is_some(),
            )? {
                return Ok(Some(*def_id));
            }
        }
        Ok(None)
    }
}

impl<'a> TestCollector<'a> {
    pub(super) fn verify_go_import_cover(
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

    pub(super) fn collect_go_same_package(&mut self, files: &[FileRef]) -> Result<()> {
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
            self.origins.entry(id).or_default().insert(def_id);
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

    pub(super) fn collect_go_same_package_callers(
        &mut self,
        defining_files: &[FileRef],
        callers: &[i64],
        walked: &WalkedCallers,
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
            if let Some(reached) = walked.origins.get(&caller_id)
                && !self.direct.contains(&id)
            {
                self.origins.entry(id).or_default().extend(reached);
            }
            if self.seen.insert(id) {
                let prefix = walked
                    .chains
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
}
