//! Go-specific covering-test verification for both source-backed and
//! snapshot-only `query::impact` queries.
use crate::index::{Result, custody::IndexSourceRoot, extract::find_word, store::ReadSnapshot};
use crate::query::{
    cached_postings, dir_of,
    go_pkg::{self, GoImportBinding},
    impact::{ImpactIncomplete, Postings},
    target::FileRef,
};
use crate::search::Budget;
use std::collections::{HashMap, HashSet};

pub(super) struct GoCoverCtx<'a, 's> {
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
