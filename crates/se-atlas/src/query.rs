//! Code-navigation queries over the Atlas v5 index: target resolution,
//! outlines, references, impact, edit hooks, recent changes and an
//! orientation map.
//!
//! Every answer reads the store inside one [`Reader::snapshot`], so all of
//! its sections come from the same committed state. Only [`refs`] reads
//! source files, and only through [`IndexSourceRoot`] custody; [`hooks`]
//! never touches the disk at all.
//!
//! [`Reader::snapshot`]: crate::index::store::Reader::snapshot
//! [`IndexSourceRoot`]: crate::index::custody::IndexSourceRoot
#![forbid(unsafe_code)]

pub mod changes;
mod covering;
pub mod hooks;
pub mod impact;
mod intra;
pub mod map;
pub mod outline;
pub mod refs;
pub mod target;

pub use target::{FileRef, Resolved, SymbolRef, Target, resolve};

use crate::index::{
    Result,
    store::{ReadSnapshot, Reader},
};
use crate::search::Budget;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    time::Instant,
};

/// A query's answer about its target. `Refused` (the private-file policy)
/// and `NotFound` (nothing indexed answers to the name) are distinct facts,
/// and neither is an error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer<T> {
    Found(T),
    /// The target names a path the private-file policy never indexes.
    Refused {
        path: String,
    },
    /// Nothing indexed matches; up to three close spellings.
    NotFound {
        suggestions: Vec<String>,
    },
}

impl<T> Answer<T> {
    /// Carry a non-`Found` resolution over to another answer type.
    fn unresolved(resolved: Resolved) -> std::result::Result<TargetOf, Self> {
        match resolved {
            Resolved::File(file) => Ok(TargetOf::File(file)),
            Resolved::Symbols { symbols, capped } => Ok(TargetOf::Symbols { symbols, capped }),
            Resolved::Refused { path } => Err(Self::Refused { path }),
            Resolved::NotFound { suggestions } => Err(Self::NotFound { suggestions }),
        }
    }
}

/// A resolved target: a file, or every definition sharing a name.
#[derive(Clone, Debug)]
pub(crate) enum TargetOf {
    File(FileRef),
    Symbols {
        symbols: Vec<SymbolRef>,
        capped: bool,
    },
}

impl TargetOf {
    /// The files that define the target, in resolution order, deduplicated.
    pub fn files(&self) -> Vec<&FileRef> {
        match self {
            Self::File(file) => vec![file],
            Self::Symbols { symbols, .. } => {
                let mut seen = HashSet::new();
                symbols
                    .iter()
                    .map(|symbol| &symbol.file)
                    .filter(|file| seen.insert(file.id))
                    .collect()
            }
        }
    }

    pub fn symbols(&self) -> &[SymbolRef] {
        match self {
            Self::File(_) => &[],
            Self::Symbols { symbols, .. } => symbols,
        }
    }

    /// The name has more definitions than were resolved.
    pub fn capped(&self) -> bool {
        matches!(self, Self::Symbols { capped: true, .. })
    }
}

/// Up to a cap of items, and how many more matched past it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section<T> {
    pub items: Vec<T>,
    pub more: usize,
    /// A bound stopped the count, so `more` is a floor, not a total.
    pub more_is_floor: bool,
}

impl<T> Default for Section<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            more: 0,
            more_is_floor: false,
        }
    }
}

impl<T> Section<T> {
    fn capped(mut items: Vec<T>, cap: usize) -> Self {
        let more = items.len().saturating_sub(cap);
        items.truncate(cap);
        Self {
            items,
            more,
            more_is_floor: false,
        }
    }
}

/// Run `read` with the reader's statements interrupted, and its lock waits
/// cut short, at `deadline`; the reader defaults return afterwards, whatever
/// `read` returned.
pub fn within<T>(
    reader: &mut Reader,
    deadline: Instant,
    read: impl FnOnce(&Reader) -> Result<T>,
) -> Result<T> {
    reader.interrupt_at(Some(deadline))?;
    let result = read(reader);
    reader.interrupt_at(None)?;
    result
}

/// A page size: zero picks the default, anything else is capped.
pub(crate) fn page_limit(limit: usize, default: usize, max: usize) -> usize {
    match limit {
        0 => default,
        n => n.min(max),
    }
}

/// Files holding the target's name token, from the index alone. Empty when
/// the target is a file or its name was never indexed.
pub(crate) fn name_postings(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
) -> Result<HashSet<i64>> {
    let Some(symbol) = target.symbols().first() else {
        return Ok(HashSet::new());
    };
    let Some(token) = snapshot.token_id(&symbol.name.to_lowercase())? else {
        return Ok(HashSet::new());
    };
    Ok(snapshot
        .read_postings(token)?
        .into_iter()
        .map(|(file, _)| file)
        .collect())
}

/// Maximum re-export barrel hops followed from a defining file to its callers.
const MAX_REEXPORT_HOPS: usize = 8;
/// Maximum re-export barrels visited for one target file.
const MAX_REEXPORT_FILES: usize = 256;
/// Maximum `(barrel, binding)` states visited while following re-export aliases.
const MAX_REEXPORT_STATES: usize = 2_048;
/// Default cap on distinct importer files materialized by one traversal.
pub(crate) const MAX_IMPORTER_FILES: usize = 10_000;
/// Cap on aggregate `(file, SymbolMatch)` entries materialized by `symbol_importers`.
const MAX_SYMBOL_MATCHES: usize = 20_000;

/// Producer-side limits for reverse-import traversals.
#[derive(Clone, Copy)]
pub(crate) struct WalkBounds<'a> {
    pub(crate) budget: Option<&'a Budget>,
    pub(crate) max_files: usize,
    pub(crate) exclude: Option<&'a HashSet<i64>>,
}

impl<'a> WalkBounds<'a> {
    pub(crate) fn new(budget: Option<&'a Budget>) -> Self {
        Self {
            budget,
            max_files: MAX_IMPORTER_FILES,
            exclude: None,
        }
    }
}

/// Files holding `name` in `vocab` (exact case for synthetic `.`-prefixed
/// member tokens, lowercase for ordinary identifier tokens).
pub(crate) fn cached_postings<'c>(
    snapshot: &ReadSnapshot<'_>,
    cache: &'c mut HashMap<String, HashSet<i64>>,
    name: &str,
) -> Result<&'c HashSet<i64>> {
    let key = if name.starts_with('.') {
        name.to_owned()
    } else {
        name.to_lowercase()
    };
    if !cache.contains_key(&key) {
        let mut files = HashSet::new();
        if let Some(token) = snapshot.token_id(&key)? {
            files.extend(snapshot.read_postings(token)?.into_iter().map(|(f, _)| f));
        }
        cache.insert(key.clone(), files);
    }
    Ok(&cache[&key])
}

/// Stopping metadata for bounded re-export walks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WalkStop {
    pub truncated: bool,
    pub deadline_reached: bool,
}

impl WalkStop {
    pub fn merge(&mut self, other: Self) {
        self.truncated |= other.truncated;
        self.deadline_reached |= other.deadline_reached;
    }
}

/// How an importer file can reference a target symbol reached directly or
/// through re-export barrels.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SymbolMatch {
    /// Identifier spelling to look up and scan in the importer file.
    pub scan: String,
    /// Namespace identifier (e.g. `ns` from `export * as ns`) that must also
    /// appear in the importer file when accessed through a namespace barrel.
    pub required_namespace: Option<String>,
}

impl SymbolMatch {
    pub fn direct(name: impl Into<String>) -> Self {
        Self {
            scan: name.into(),
            required_namespace: None,
        }
    }

    pub fn namespaced(namespace: impl Into<String>, member: impl Into<String>) -> Self {
        Self {
            scan: member.into(),
            required_namespace: Some(namespace.into()),
        }
    }
}

/// Return the matching scan names from `matches` that `file` actually holds in
/// its token postings (requiring both namespace and member tokens for
/// namespace-bound re-exports).
pub(crate) fn matched_scan_names(
    snapshot: &ReadSnapshot<'_>,
    cache: &mut HashMap<String, HashSet<i64>>,
    file: i64,
    matches: &BTreeSet<SymbolMatch>,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for m in matches {
        if let Some(ns) = &m.required_namespace
            && !cached_postings(snapshot, cache, ns)?.contains(&file)
        {
            continue;
        }
        if cached_postings(snapshot, cache, &m.scan)?.contains(&file) {
            out.push(m.scan.clone());
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ExportedBinding {
    /// Exported directly under `name` (or as `"default"` when `is_default`).
    Direct { name: String, is_default: bool },
    /// Accessible as `namespace.member` via a namespace re-export (`export * as ns`).
    Namespaced { namespace: String, member: String },
}

impl ExportedBinding {
    /// Matches a consumer file may hold for this binding along an edge carrying `raw_names`.
    fn consumer_matches(
        &self,
        is_reexport: bool,
        is_dynamic: bool,
        raw_names: Option<&str>,
    ) -> Vec<SymbolMatch> {
        match self {
            Self::Direct {
                name,
                is_default: false,
            } => vec![SymbolMatch::direct(name.clone())],
            Self::Direct {
                name,
                is_default: true,
            } => {
                let spec =
                    crate::index::extract::reexport::ReexportSpec::decode(is_reexport, raw_names);
                let mut out: Vec<SymbolMatch> = spec
                    .import_defaults
                    .into_iter()
                    .map(SymbolMatch::direct)
                    .collect();
                out.extend(
                    spec.import_namespaces
                        .into_iter()
                        .map(|ns| SymbolMatch::direct(format!(".{ns}.default"))),
                );
                if is_dynamic || spec.dynamic_import {
                    out.push(SymbolMatch::direct(name.clone()));
                    out.push(SymbolMatch::direct("..default"));
                }
                out
            }
            Self::Namespaced { namespace, member } => {
                if member == ".default" {
                    vec![SymbolMatch::direct(format!(".{namespace}.default"))]
                } else {
                    vec![SymbolMatch::namespaced(namespace.clone(), member.clone())]
                }
            }
        }
    }
}

/// Files whose resolved imports reach `target` directly or across bounded
/// re-export barrels (`imp.reexport != 0` with `ImportKind::Import`), with
/// cycle protection and deadline checks.
pub(crate) fn importers(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    bounds: WalkBounds<'_>,
) -> Result<(Vec<i64>, WalkStop)> {
    let budget = bounds.budget;
    use crate::index::extract::ImportKind;
    let import_kind = ImportKind::Import as i64;
    let mut select = snapshot.connection().prepare_cached(
        "SELECT file, MAX(CASE WHEN reexport != 0 AND kind = ?2 THEN 1 ELSE 0 END)
         FROM imp WHERE target_file=?1 GROUP BY file ORDER BY file",
    )?;
    let mut all = BTreeSet::new();
    let mut visited_barrels = HashSet::from([target]);
    let mut frontier = vec![target];
    let mut stop = WalkStop::default();
    'hops: for hop in 0..=MAX_REEXPORT_HOPS {
        if budget.is_some_and(Budget::expired) {
            stop.deadline_reached = true;
            break;
        }
        let mut next = Vec::new();
        for current in frontier {
            if budget.is_some_and(Budget::expired) {
                stop.deadline_reached = true;
                break 'hops;
            }
            let rows = select.query_map(rusqlite::params![current, import_kind], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)? != 0))
            })?;
            for row in rows {
                if budget.is_some_and(Budget::expired) {
                    stop.deadline_reached = true;
                    break 'hops;
                }
                let (file, is_reexport) = row?;
                if file != target
                    && !bounds.exclude.is_some_and(|ex| ex.contains(&file))
                    && !all.contains(&file)
                {
                    if all.len() >= bounds.max_files {
                        stop.truncated = true;
                        break 'hops;
                    }
                    all.insert(file);
                }
                if is_reexport && !visited_barrels.contains(&file) {
                    if visited_barrels.len() >= MAX_REEXPORT_FILES || hop == MAX_REEXPORT_HOPS {
                        stop.truncated = true;
                    } else if visited_barrels.insert(file) {
                        next.push(file);
                    }
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    Ok((all.into_iter().collect(), stop))
}

/// Files that import `target` for `symbol`, traversing wildcard re-exports,
/// explicit `(source, alias)` bindings, default-export bindings, and namespace
/// bindings (`export * as ns`) across bounded hops with deadline checks.
pub(crate) fn symbol_importers(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    symbol: &str,
    bounds: WalkBounds<'_>,
) -> Result<(BTreeMap<i64, BTreeSet<SymbolMatch>>, WalkStop)> {
    let budget = bounds.budget;
    use crate::index::extract::ImportKind;
    let import_kind = ImportKind::Import as i64;
    let dynamic_kind = ImportKind::Dynamic as i64;
    let mut select = snapshot.connection().prepare_cached(
        "SELECT file, spelling, kind, reexport, reexport_names
         FROM imp WHERE target_file=?1 ORDER BY file",
    )?;
    let mut path_of = snapshot
        .connection()
        .prepare_cached("SELECT path FROM files WHERE id=?1")?;
    let initial = initial_bindings(snapshot, target, symbol)?;
    let mut all: BTreeMap<i64, BTreeSet<SymbolMatch>> = BTreeMap::new();
    let mut total_matches = 0usize;
    let mut visited_states: HashSet<(i64, ExportedBinding)> = initial
        .iter()
        .cloned()
        .map(|binding| (target, binding))
        .collect();
    let mut visited_barrels: HashSet<i64> = HashSet::from([target]);
    let mut frontier: Vec<(i64, ExportedBinding)> =
        initial.into_iter().map(|b| (target, b)).collect();
    let mut stop = WalkStop::default();
    'hops: for hop in 0..=MAX_REEXPORT_HOPS {
        if budget.is_some_and(Budget::expired) {
            stop.deadline_reached = true;
            break;
        }
        let mut next = Vec::new();
        for (current, state) in frontier {
            if budget.is_some_and(Budget::expired) {
                stop.deadline_reached = true;
                break 'hops;
            }
            let current_path: String = path_of.query_row([current], |row| row.get(0))?;
            let rows = select.query_map([current], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, bool>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            })?;
            for row in rows {
                if budget.is_some_and(Budget::expired) {
                    stop.deadline_reached = true;
                    break 'hops;
                }
                let (file, spelling, kind, is_reexport, raw_names) = row?;
                if file != target
                    && !bounds.exclude.is_some_and(|ex| ex.contains(&file))
                    && !record_symbol_matches(
                        &mut all,
                        &mut total_matches,
                        file,
                        state.consumer_matches(
                            is_reexport,
                            kind == dynamic_kind,
                            raw_names.as_deref(),
                        ),
                        bounds.max_files,
                    )
                {
                    stop.truncated = true;
                    break 'hops;
                }
                if !is_reexport || kind != import_kind {
                    continue;
                }
                for next_state in forwarded_bindings(
                    &current_path,
                    &spelling,
                    is_reexport,
                    raw_names.as_deref(),
                    &state,
                ) {
                    if visited_states.contains(&(file, next_state.clone())) {
                        continue;
                    }
                    if (!visited_barrels.contains(&file)
                        && visited_barrels.len() >= MAX_REEXPORT_FILES)
                        || visited_states.len() >= MAX_REEXPORT_STATES
                        || hop == MAX_REEXPORT_HOPS
                    {
                        stop.truncated = true;
                        continue;
                    }
                    visited_barrels.insert(file);
                    visited_states.insert((file, next_state.clone()));
                    next.push((file, next_state));
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    Ok((all, stop))
}

fn record_symbol_matches(
    all: &mut BTreeMap<i64, BTreeSet<SymbolMatch>>,
    total_matches: &mut usize,
    file: i64,
    matches: Vec<SymbolMatch>,
    max_files: usize,
) -> bool {
    matches
        .into_iter()
        .all(|sym_match| record_symbol_match(all, total_matches, file, sym_match, max_files))
}

fn record_symbol_match(
    all: &mut BTreeMap<i64, BTreeSet<SymbolMatch>>,
    total_matches: &mut usize,
    file: i64,
    sym_match: SymbolMatch,
    max_files: usize,
) -> bool {
    let at_file_cap = all.len() >= max_files;
    let entry = match all.entry(file) {
        std::collections::btree_map::Entry::Vacant(slot) => {
            if at_file_cap || *total_matches >= MAX_SYMBOL_MATCHES {
                return false;
            }
            slot.insert(BTreeSet::new())
        }
        std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
    };
    if !entry.contains(&sym_match) {
        if *total_matches >= MAX_SYMBOL_MATCHES {
            return false;
        }
        entry.insert(sym_match);
        *total_matches += 1;
    }
    true
}

fn initial_bindings(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    symbol: &str,
) -> Result<Vec<ExportedBinding>> {
    let (named, default): (i64, i64) = snapshot.connection().query_row(
        "SELECT COALESCE(MAX(s.exported & 1), 0), COALESCE(MAX(s.exported & 2), 0)
         FROM sym s JOIN vocab v ON v.id = s.name
         WHERE s.file = ?1 AND v.tok = ?2",
        rusqlite::params![target, symbol.to_lowercase()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let mut out = Vec::new();
    if named != 0 || default == 0 {
        out.push(ExportedBinding::Direct {
            name: symbol.to_owned(),
            is_default: symbol == "default",
        });
    }
    if default != 0 {
        let binding = ExportedBinding::Direct {
            name: symbol.to_owned(),
            is_default: true,
        };
        if !out.contains(&binding) {
            out.push(binding);
        }
    }
    Ok(out)
}

fn forwarded_bindings(
    current_path: &str,
    spelling: &str,
    is_reexport: bool,
    raw_names: Option<&str>,
    state: &ExportedBinding,
) -> Vec<ExportedBinding> {
    let spec = crate::index::extract::reexport::ReexportSpec::decode(is_reexport, raw_names);
    if !spec.has_reexport() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let rust_module = crate::index::extract::reexport::is_rust_module_reexport(
        current_path,
        spelling,
        &spec.bindings,
    );
    match state {
        ExportedBinding::Direct { name, is_default } => {
            if (spec.wildcard || rust_module) && !*is_default {
                out.push(ExportedBinding::Direct {
                    name: name.clone(),
                    is_default: false,
                });
            }
            for (src, alias) in &spec.bindings {
                if (!*is_default && src == name) || (*is_default && src == "default") {
                    if alias == "default" {
                        out.push(ExportedBinding::Direct {
                            name: name.clone(),
                            is_default: true,
                        });
                    } else {
                        out.push(ExportedBinding::Direct {
                            name: alias.clone(),
                            is_default: false,
                        });
                    }
                }
            }
            for ns in &spec.namespaces {
                out.push(ExportedBinding::Namespaced {
                    namespace: ns.clone(),
                    member: if *is_default {
                        ".default".to_owned()
                    } else {
                        name.clone()
                    },
                });
            }
        }
        ExportedBinding::Namespaced { namespace, member } => {
            if spec.wildcard || rust_module {
                out.push(ExportedBinding::Namespaced {
                    namespace: namespace.clone(),
                    member: member.clone(),
                });
            }
            for (src, alias) in &spec.bindings {
                if src == namespace {
                    out.push(ExportedBinding::Namespaced {
                        namespace: alias.clone(),
                        member: member.clone(),
                    });
                }
            }
            for ns in &spec.namespaces {
                let next_member = if member == ".default" {
                    format!(".{namespace}.default")
                } else {
                    member.clone()
                };
                out.push(ExportedBinding::Namespaced {
                    namespace: ns.clone(),
                    member: next_member,
                });
            }
        }
    }
    out
}

/// The directory part of a root-relative path, empty at the root.
pub(crate) fn dir_of(path: &str) -> &str {
    path.rfind('/').map_or("", |at| &path[..at])
}

/// A throwaway repository and store for this module's unit tests.
#[cfg(test)]
pub(crate) mod fixture {
    use crate::index::{
        custody::IndexSourceRoot,
        extract::imports::Resolver,
        store::{BuildOptions, Reader, Store, StoreIdentity},
    };
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::atomic::{AtomicU32, Ordering},
    };

    pub type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    pub struct Repo {
        dir: PathBuf,
        pub root: IndexSourceRoot,
        pub store: Store,
        db: PathBuf,
        resolver: Resolver,
    }

    impl Repo {
        pub fn build(files: &[(&str, &str)]) -> crate::index::Result<Self> {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "se-atlas-query-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("repo"))?;
            for (path, text) in files {
                write(&dir.join("repo"), path, text)?;
            }
            let root = IndexSourceRoot::open(&dir.join("repo"))?;
            let db = dir.join("atlas.db");
            let (mut store, _) = Store::open(&db, &StoreIdentity::default())?;
            store.cold_build(&root, &BuildOptions::default())?;
            let resolver = Resolver::from_root(&root, files.iter().map(|(path, _)| *path));
            Ok(Self {
                dir,
                root,
                store,
                db,
                resolver,
            })
        }

        pub fn reader(&self) -> crate::index::Result<Reader> {
            Reader::open(&self.db)
        }

        /// Write a file and index it as the watcher would.
        pub fn edit(&mut self, path: &str, text: &str) -> crate::index::Result<()> {
            write(&self.dir.join("repo"), path, text)?;
            self.store
                .index_path(&self.root, &mut self.resolver, path)?;
            Ok(())
        }

        /// Delete every source file, keeping the store.
        pub fn delete_sources(&self) -> std::io::Result<()> {
            fs::remove_dir_all(self.dir.join("repo"))
        }
    }

    fn write(root: &Path, path: &str, text: &str) -> std::io::Result<()> {
        let path = root.join(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, text)
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}
