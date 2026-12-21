//! Bounded reverse-import and re-export barrel traversals for `query`.
use super::cached_postings;
use crate::index::{
    Result,
    extract::{
        ImportKind,
        declared::{display_name, file_module_segments, norm_segment},
        reexport::{ReexportSpec, is_rust_module_reexport, rust_module_stem},
    },
    store::ReadSnapshot,
};
use crate::search::Budget;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, btree_map::Entry};

const MAX_REEXPORT_HOPS: usize = 8;
const MAX_REEXPORT_FILES: usize = 256;
const MAX_REEXPORT_STATES: usize = 2_048;
pub(crate) const MAX_IMPORTER_FILES: usize = 10_000;
const MAX_SYMBOL_MATCHES: usize = 20_000;

/// Producer-side limits for reverse-import traversals.
#[derive(Clone, Copy)]
pub(crate) struct WalkBounds<'a> {
    pub(crate) budget: Option<&'a Budget>,
    pub(crate) max_files: usize,
    pub(crate) exclude: Option<&'a HashSet<i64>>,
    /// Maximum hop count (edges from target); `None` uses `MAX_REEXPORT_HOPS + 1`.
    pub(crate) max_hops: Option<usize>,
}

impl<'a> WalkBounds<'a> {
    pub(crate) fn new(budget: Option<&'a Budget>) -> Self {
        Self {
            budget,
            max_files: MAX_IMPORTER_FILES,
            exclude: None,
            max_hops: None,
        }
    }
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
    /// Namespace or container identifier that must also appear in the importer file.
    pub required_namespace: Option<String>,
    /// True when `required_namespace` is a module namespace (`import * as ns`,
    /// `export * as ns`, `use m as ns`) that must directly qualify `scan`.
    pub qualifier_only: bool,
}

impl SymbolMatch {
    fn new(scan: impl Into<String>, ns: Option<String>, qualifier_only: bool) -> Self {
        Self {
            scan: scan.into(),
            required_namespace: ns,
            qualifier_only,
        }
    }

    pub fn direct(name: impl Into<String>) -> Self {
        Self::new(name, None, false)
    }

    pub fn namespaced(namespace: impl Into<String>, member: impl Into<String>) -> Self {
        Self::new(member, Some(namespace.into()), false)
    }

    pub fn namespace_member(namespace: impl Into<String>, member: impl Into<String>) -> Self {
        Self::new(member, Some(namespace.into()), true)
    }

    pub fn encoded_scan(&self) -> String {
        if self.qualifier_only
            && let Some(ns) = &self.required_namespace
            && !self.scan.starts_with('.')
        {
            return format!(":{ns}:{}", self.scan);
        }
        self.scan.clone()
    }
}

pub(crate) fn symbol_match_present(
    snapshot: &ReadSnapshot<'_>,
    cache: &mut HashMap<String, HashSet<i64>>,
    file: i64,
    m: &SymbolMatch,
) -> Result<bool> {
    if let Some(ns) = &m.required_namespace
        && !cached_postings(snapshot, cache, ns)?.contains(&file)
    {
        return Ok(false);
    }
    Ok(cached_postings(snapshot, cache, &m.scan)?.contains(&file))
}

/// Return the `(SymbolMatch, chain)` entries from `match_chains` whose required
/// tokens are present in `file`.
pub(crate) fn matched_symbol_entries<'a>(
    snapshot: &ReadSnapshot<'_>,
    cache: &mut HashMap<String, HashSet<i64>>,
    file: i64,
    match_chains: &'a BTreeMap<SymbolMatch, Vec<i64>>,
) -> Result<Vec<(&'a SymbolMatch, &'a [i64])>> {
    let mut out = Vec::new();
    for (m, chain) in match_chains {
        if symbol_match_present(snapshot, cache, file, m)? {
            out.push((m, chain.as_slice()));
        }
    }
    Ok(out)
}

/// Return the matching scan names from `matches` that `file` actually holds in
/// its token postings.
pub(crate) fn matched_scan_names(
    snapshot: &ReadSnapshot<'_>,
    cache: &mut HashMap<String, HashSet<i64>>,
    file: i64,
    matches: &BTreeSet<SymbolMatch>,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for m in matches {
        if symbol_match_present(snapshot, cache, file, m)? {
            out.push(m.encoded_scan());
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Normalized `::` qualifiers valid for one importer reached via `chain` and `matches`.
pub(crate) fn match_qualifiers<'a>(
    snapshot: &ReadSnapshot<'_>,
    matches: impl IntoIterator<Item = &'a SymbolMatch>,
    chain: &[i64],
) -> Result<HashSet<String>> {
    let mut quals = HashSet::new();
    for m in matches {
        if let Some(ns) = &m.required_namespace {
            quals.insert(norm_segment(ns));
        }
    }
    if chain.len() > 2 {
        let mut path_of = snapshot
            .connection()
            .prepare_cached("SELECT path FROM files WHERE id=?1")?;
        for &barrel_id in &chain[1..chain.len() - 1] {
            let path: String = path_of.query_row([barrel_id], |row| row.get(0))?;
            quals.extend(file_module_segments(&path).into_iter().map(norm_segment));
        }
    }
    Ok(quals)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ExportedBinding {
    Direct {
        name: String,
        is_default: bool,
    },
    Namespaced {
        namespace: String,
        member: String,
        nested: bool,
    },
    MemberOf {
        container: String,
        member: String,
    },
}

struct EdgeBindings<'a> {
    spec: ReexportSpec,
    rust_mod: Option<&'a str>,
    is_reexport: bool,
    rust_reexport_mod: bool,
}

impl<'a> EdgeBindings<'a> {
    fn decode(
        current_path: &'a str,
        spelling: &str,
        is_reexport: bool,
        raw_names: Option<&str>,
    ) -> Self {
        let spec = ReexportSpec::decode(is_reexport, raw_names);
        let rust_mod = rust_module_stem(current_path).filter(|stem| {
            let suffix = format!("::{stem}");
            let doubled = format!("::{stem}::{stem}");
            spelling.ends_with(&suffix) && !spelling.ends_with(&doubled)
        });
        let rust_reexport_mod =
            is_reexport && is_rust_module_reexport(current_path, spelling, &spec.bindings);
        Self {
            spec,
            rust_mod,
            is_reexport,
            rust_reexport_mod,
        }
    }

    fn local_names<'s>(&'s self, source: &'s str, include_ns_passthrough: bool) -> Vec<&'s str> {
        let (mut out, mut renamed, mut kept_direct, mut has_rust_mod) =
            (Vec::new(), false, false, false);
        let push_unique = |out: &mut Vec<&'s str>, name: &'s str| {
            if !out.contains(&name) {
                out.push(name);
            }
        };
        for (src, local) in &self.spec.import_aliases {
            if self.rust_mod == Some(src.as_str()) {
                has_rust_mod = true;
            } else if src == source {
                if local == source {
                    kept_direct = true;
                } else {
                    renamed = true;
                    push_unique(&mut out, local.as_str());
                }
            }
        }
        if kept_direct
            || (self.spec.import_wildcard && !renamed)
            || (include_ns_passthrough && (has_rust_mod || !self.spec.import_namespaces.is_empty()))
        {
            push_unique(&mut out, source);
        }
        if self.is_reexport {
            if self.spec.wildcard || self.rust_reexport_mod {
                push_unique(&mut out, source);
            }
            for (src, alias) in &self.spec.bindings {
                if src == source {
                    push_unique(&mut out, source);
                    if alias != "default" {
                        push_unique(&mut out, alias.as_str());
                    }
                }
            }
        }
        out
    }
}

impl EdgeBindings<'_> {
    fn consumer_matches(&self, state: &ExportedBinding, spelling: &str) -> Vec<SymbolMatch> {
        match state {
            ExportedBinding::Direct {
                name,
                is_default: false,
            } => {
                let mut out: Vec<SymbolMatch> = self
                    .local_names(name, false)
                    .into_iter()
                    .map(SymbolMatch::direct)
                    .collect();
                for (src, local) in &self.spec.import_aliases {
                    if self.rust_mod == Some(src.as_str()) {
                        out.push(SymbolMatch::namespace_member(local.clone(), name.clone()));
                    }
                }
                out.extend(
                    self.spec
                        .import_namespaces
                        .iter()
                        .map(|ns| SymbolMatch::namespace_member(ns.clone(), name.clone())),
                );
                out
            }
            ExportedBinding::Direct {
                is_default: true, ..
            } => {
                let mut out: Vec<SymbolMatch> = self
                    .spec
                    .import_defaults
                    .iter()
                    .cloned()
                    .map(SymbolMatch::direct)
                    .collect();
                out.extend(
                    self.spec
                        .import_namespaces
                        .iter()
                        .map(|ns| SymbolMatch::direct(format!(".{ns}.default"))),
                );
                if self.spec.dynamic_default {
                    out.push(SymbolMatch::direct(format!(".={spelling}")));
                }
                out
            }
            ExportedBinding::Namespaced {
                namespace,
                member,
                nested,
            } => self
                .local_names(namespace, true)
                .into_iter()
                .map(|local| {
                    if member == ".default" {
                        SymbolMatch::direct(format!(".{local}.default"))
                    } else if !*nested {
                        SymbolMatch::namespace_member(local.to_owned(), member.clone())
                    } else {
                        SymbolMatch::namespaced(local.to_owned(), member.clone())
                    }
                })
                .collect(),
            ExportedBinding::MemberOf { container, member } => self
                .local_names(container, true)
                .into_iter()
                .map(|local| SymbolMatch::namespaced(local.to_owned(), member.clone()))
                .collect(),
        }
    }

    fn forward(&self, state: &ExportedBinding) -> Vec<ExportedBinding> {
        if !self.spec.has_reexport() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let passthrough = self.spec.wildcard || self.rust_reexport_mod;
        match state {
            ExportedBinding::Direct { name, is_default } => {
                if passthrough && !*is_default {
                    out.push(ExportedBinding::Direct {
                        name: name.clone(),
                        is_default: false,
                    });
                }
                for (src, alias) in &self.spec.bindings {
                    if (!*is_default && src == name) || (*is_default && src == "default") {
                        let next_name = if alias == "default" { name } else { alias };
                        out.push(ExportedBinding::Direct {
                            name: next_name.clone(),
                            is_default: alias == "default",
                        });
                    }
                }
                let member = if *is_default {
                    ".default"
                } else {
                    name.as_str()
                };
                for ns in &self.spec.namespaces {
                    out.push(ExportedBinding::Namespaced {
                        namespace: ns.clone(),
                        member: member.to_owned(),
                        nested: false,
                    });
                }
            }
            ExportedBinding::Namespaced {
                namespace: owner,
                member,
                ..
            }
            | ExportedBinding::MemberOf {
                container: owner,
                member,
            } => {
                let ns_nested = match state {
                    ExportedBinding::Namespaced { nested, .. } => Some(*nested),
                    _ => None,
                };
                if passthrough {
                    out.push(state.clone());
                }
                for (src, alias) in &self.spec.bindings {
                    if src == owner {
                        out.push(match ns_nested {
                            Some(nested) => ExportedBinding::Namespaced {
                                namespace: alias.clone(),
                                member: member.clone(),
                                nested,
                            },
                            None => ExportedBinding::MemberOf {
                                container: alias.clone(),
                                member: member.clone(),
                            },
                        });
                    }
                }
                let next_member = if ns_nested.is_some() && member == ".default" {
                    format!(".{owner}.default")
                } else {
                    member.clone()
                };
                for ns in &self.spec.namespaces {
                    out.push(ExportedBinding::Namespaced {
                        namespace: ns.clone(),
                        member: next_member.clone(),
                        nested: true,
                    });
                }
            }
        }
        out
    }
}

/// Distinct files with a direct `imp` edge targeting `target`.
pub(crate) fn direct_importers_of(snapshot: &ReadSnapshot<'_>, target: i64) -> Result<Vec<i64>> {
    let mut select = snapshot
        .connection()
        .prepare_cached("SELECT DISTINCT file FROM imp WHERE target_file=?1")?;
    let rows = select.query_map([target], |row| row.get(0))?;
    rows.collect::<rusqlite::Result<Vec<i64>>>()
        .map_err(Into::into)
}

/// Return [`SymbolMatch`]es supplied directly by `imp` edges from `importer` to `target`.
pub(crate) fn direct_import_matches(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    importer: i64,
    symbol: &str,
) -> Result<Vec<SymbolMatch>> {
    let target_path: String = snapshot
        .connection()
        .prepare_cached("SELECT path FROM files WHERE id=?1")?
        .query_row([target], |row| row.get(0))?;
    let initial = initial_bindings(snapshot, target, symbol)?;
    let mut select = snapshot.connection().prepare_cached(
        "SELECT spelling, reexport, reexport_names FROM imp WHERE file=?1 AND target_file=?2",
    )?;
    let mut out = Vec::new();
    for row in select.query_map(rusqlite::params![importer, target], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, bool>(1)?,
            r.get::<_, Option<String>>(2)?,
        ))
    })? {
        let (spelling, is_reexport, raw_names) = row?;
        let edge = EdgeBindings::decode(&target_path, &spelling, is_reexport, raw_names.as_deref());
        for state in &initial {
            out.extend(edge.consumer_matches(state, &spelling));
        }
    }
    Ok(out)
}

pub(crate) type ImporterChains = Vec<(i64, Vec<i64>)>;
pub(crate) type SymbolImporterChains = BTreeMap<i64, BTreeMap<SymbolMatch, Vec<i64>>>;

/// Files whose resolved imports reach `target` directly or across bounded
/// re-export barrels (`imp.reexport != 0` with `ImportKind::Import`).
pub(crate) fn importers(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    bounds: WalkBounds<'_>,
) -> Result<(Vec<i64>, WalkStop)> {
    let (with_chains, stop) = importers_with_chains(snapshot, target, bounds)?;
    Ok((with_chains.into_iter().map(|(f, _)| f).collect(), stop))
}

/// Like [`importers`], also returning the shortest `[target, ..., file]` chain.
pub(crate) fn importers_with_chains(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    bounds: WalkBounds<'_>,
) -> Result<(ImporterChains, WalkStop)> {
    let budget = bounds.budget;
    let import_kind = ImportKind::Import as i64;
    let mut select = snapshot.connection().prepare_cached(
        "SELECT file, MAX(CASE WHEN reexport != 0 AND kind = ?2 THEN 1 ELSE 0 END)
         FROM imp WHERE target_file=?1 GROUP BY file ORDER BY file",
    )?;
    let mut all: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    let mut visited_barrels = HashSet::from([target]);
    let mut frontier = vec![(target, vec![target])];
    let mut stop = WalkStop::default();
    let hop_limit = bounds
        .max_hops
        .unwrap_or(MAX_REEXPORT_HOPS + 1)
        .min(MAX_REEXPORT_HOPS + 1);
    'hops: for hop in 0..hop_limit {
        if budget.is_some_and(Budget::expired) {
            stop.deadline_reached = true;
            break;
        }
        let mut next = Vec::new();
        for (current, chain) in frontier {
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
                if file == target || chain.contains(&file) {
                    continue;
                }
                let mut next_chain = Vec::with_capacity(chain.len() + 1);
                next_chain.extend_from_slice(&chain);
                next_chain.push(file);
                if !bounds.exclude.is_some_and(|ex| ex.contains(&file)) && !all.contains_key(&file)
                {
                    if all.len() >= bounds.max_files {
                        stop.truncated = true;
                        break 'hops;
                    }
                    all.insert(file, next_chain.clone());
                }
                if is_reexport && !visited_barrels.contains(&file) {
                    if visited_barrels.len() >= MAX_REEXPORT_FILES || hop == MAX_REEXPORT_HOPS {
                        stop.truncated = true;
                    } else if hop + 1 < hop_limit && visited_barrels.insert(file) {
                        next.push((file, next_chain));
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

/// Files that import `target` for `symbol`, traversing wildcard/explicit/default/
/// namespace re-exports and consumer aliases across bounded hops.
pub(crate) fn symbol_importers(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    symbol: &str,
    bounds: WalkBounds<'_>,
) -> Result<(BTreeMap<i64, BTreeSet<SymbolMatch>>, WalkStop)> {
    let (with_chains, stop) = symbol_importers_with_chains(snapshot, target, symbol, bounds)?;
    Ok((
        with_chains
            .into_iter()
            .map(|(file, match_chains)| (file, match_chains.into_keys().collect()))
            .collect(),
        stop,
    ))
}

/// Like [`symbol_importers`], returning the shortest `[target, ..., file]` chain
/// that actually supplies each [`SymbolMatch`].
pub(crate) fn symbol_importers_with_chains(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    symbol: &str,
    bounds: WalkBounds<'_>,
) -> Result<(SymbolImporterChains, WalkStop)> {
    let budget = bounds.budget;
    let import_kind = ImportKind::Import as i64;
    let mut select = snapshot.connection().prepare_cached(
        "SELECT file, spelling, kind, reexport, reexport_names
         FROM imp WHERE target_file=?1 ORDER BY file",
    )?;
    let mut path_of = snapshot
        .connection()
        .prepare_cached("SELECT path FROM files WHERE id=?1")?;
    let initial = initial_bindings(snapshot, target, symbol)?;
    let hop_limit = bounds
        .max_hops
        .unwrap_or(MAX_REEXPORT_HOPS + 1)
        .min(MAX_REEXPORT_HOPS + 1);
    let mut bfs = ReexportBfs {
        target,
        import_kind,
        bounds,
        hop_limit,
        all: BTreeMap::new(),
        total_matches: 0,
        visited_states: initial
            .iter()
            .cloned()
            .map(|binding| (target, binding))
            .collect(),
        visited_barrels: HashSet::from([target]),
        stop: WalkStop::default(),
    };
    let mut frontier: Vec<(i64, ExportedBinding, Vec<i64>)> = initial
        .into_iter()
        .map(|b| (target, b, vec![target]))
        .collect();
    'hops: for hop in 0..hop_limit {
        if budget.is_some_and(Budget::expired) {
            bfs.stop.deadline_reached = true;
            break;
        }
        let mut next = Vec::new();
        for (current, state, chain) in frontier {
            if budget.is_some_and(Budget::expired) {
                bfs.stop.deadline_reached = true;
                break 'hops;
            }
            let current_path: String = path_of.query_row([current], |row| row.get(0))?;
            let rows = select.query_map([current], |row| {
                Ok(ImportEdge {
                    file: row.get(0)?,
                    spelling: row.get(1)?,
                    kind: row.get(2)?,
                    is_reexport: row.get(3)?,
                    raw_names: row.get(4)?,
                })
            })?;
            for row in rows {
                if budget.is_some_and(Budget::expired) {
                    bfs.stop.deadline_reached = true;
                    break 'hops;
                }
                if !bfs.visit_edge(&current_path, &state, &chain, hop, row?, &mut next) {
                    break 'hops;
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    Ok((bfs.all, bfs.stop))
}

struct ImportEdge {
    file: i64,
    spelling: String,
    kind: i64,
    is_reexport: bool,
    raw_names: Option<String>,
}

struct ReexportBfs<'a> {
    target: i64,
    import_kind: i64,
    bounds: WalkBounds<'a>,
    hop_limit: usize,
    all: SymbolImporterChains,
    total_matches: usize,
    visited_barrels: HashSet<i64>,
    visited_states: HashSet<(i64, ExportedBinding)>,
    stop: WalkStop,
}

impl ReexportBfs<'_> {
    fn visit_edge(
        &mut self,
        current_path: &str,
        state: &ExportedBinding,
        chain: &[i64],
        hop: usize,
        edge: ImportEdge,
        next: &mut Vec<(i64, ExportedBinding, Vec<i64>)>,
    ) -> bool {
        if edge.file == self.target || chain.contains(&edge.file) {
            return true;
        }
        let mut edge_chain = Vec::with_capacity(chain.len() + 1);
        edge_chain.extend_from_slice(chain);
        edge_chain.push(edge.file);
        let decoded = EdgeBindings::decode(
            current_path,
            &edge.spelling,
            edge.is_reexport,
            edge.raw_names.as_deref(),
        );
        if !self
            .bounds
            .exclude
            .is_some_and(|ex| ex.contains(&edge.file))
        {
            let matches = decoded.consumer_matches(state, &edge.spelling);
            if !matches.is_empty()
                && !record_symbol_matches(
                    &mut self.all,
                    &mut self.total_matches,
                    edge.file,
                    matches,
                    &edge_chain,
                    self.bounds.max_files,
                )
            {
                self.stop.truncated = true;
                return false;
            }
        }
        if !edge.is_reexport || edge.kind != self.import_kind {
            return true;
        }
        self.enqueue(edge.file, hop, decoded.forward(state), &edge_chain, next);
        true
    }

    fn enqueue(
        &mut self,
        file: i64,
        hop: usize,
        forwarded: Vec<ExportedBinding>,
        edge_chain: &[i64],
        next: &mut Vec<(i64, ExportedBinding, Vec<i64>)>,
    ) {
        for next_state in forwarded {
            if self.visited_states.contains(&(file, next_state.clone())) {
                continue;
            }
            if (!self.visited_barrels.contains(&file)
                && self.visited_barrels.len() >= MAX_REEXPORT_FILES)
                || self.visited_states.len() >= MAX_REEXPORT_STATES
                || hop == MAX_REEXPORT_HOPS
            {
                self.stop.truncated = true;
                continue;
            }
            if hop + 1 >= self.hop_limit {
                continue;
            }
            self.visited_barrels.insert(file);
            self.visited_states.insert((file, next_state.clone()));
            next.push((file, next_state, edge_chain.to_vec()));
        }
    }
}

fn record_symbol_matches(
    all: &mut SymbolImporterChains,
    total_matches: &mut usize,
    file: i64,
    matches: Vec<SymbolMatch>,
    chain: &[i64],
    max_files: usize,
) -> bool {
    matches.into_iter().all(|sym_match| {
        let at_file_cap = all.len() >= max_files;
        let entry = match all.entry(file) {
            Entry::Vacant(slot) => {
                if at_file_cap || *total_matches >= MAX_SYMBOL_MATCHES {
                    return false;
                }
                slot.insert(BTreeMap::new())
            }
            Entry::Occupied(slot) => slot.into_mut(),
        };
        match entry.entry(sym_match) {
            Entry::Vacant(slot) => {
                if *total_matches >= MAX_SYMBOL_MATCHES {
                    return false;
                }
                slot.insert(chain.to_vec());
                *total_matches += 1;
            }
            Entry::Occupied(mut slot) => {
                let cur = slot.get();
                if chain.len() < cur.len() || (chain.len() == cur.len() && chain < cur.as_slice()) {
                    slot.insert(chain.to_vec());
                }
            }
        }
        true
    })
}

fn initial_bindings(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    symbol: &str,
) -> Result<Vec<ExportedBinding>> {
    let lower = symbol.to_lowercase();
    let (named, default): (i64, i64) = snapshot.connection().query_row(
        "SELECT COALESCE(MAX(s.exported & 1), 0), COALESCE(MAX(s.exported & 2), 0)
         FROM sym s JOIN vocab v ON v.id = s.name
         WHERE s.file = ?1 AND v.tok = ?2",
        rusqlite::params![target, lower],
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
    let mut parents = snapshot.connection().prepare_cached(
        "SELECT DISTINCT p.sig, pv.tok
         FROM sym s JOIN vocab v ON v.id = s.name
         JOIN sym p ON p.id = s.parent JOIN vocab pv ON pv.id = p.name
         WHERE s.file = ?1 AND v.tok = ?2",
    )?;
    for row in parents.query_map(rusqlite::params![target, lower], |row| {
        Ok((row.get::<_, Option<String>>(0)?, row.get::<_, String>(1)?))
    })? {
        let (sig, parent_lower) = row?;
        let container = display_name(sig.as_deref(), &parent_lower);
        if !container.is_empty() && container != symbol {
            let binding = ExportedBinding::MemberOf {
                container,
                member: symbol.to_owned(),
            };
            if !out.contains(&binding) {
                out.push(binding);
            }
        }
    }
    Ok(out)
}
