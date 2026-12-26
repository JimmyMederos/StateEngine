//! Bounded reverse-import and re-export barrel traversals for `query`.
mod bindings;

use super::go_pkg;
use crate::index::{Result, extract::ImportKind, store::ReadSnapshot};
use crate::search::Budget;
use bindings::{EdgeBindings, ExportedBinding, initial_bindings};
pub(crate) use bindings::{
    SymbolMatch, match_qualifiers, matched_scan_names, matched_symbol_entries, symbol_match_present,
};
use std::collections::{BTreeMap, BTreeSet, HashSet, btree_map::Entry};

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

/// Stream distinct files with a direct `imp` edge targeting `target` into `out`,
/// stopping on `bounds.budget` expiration or `bounds.max_files`.
pub(crate) fn collect_direct_importers(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    bounds: WalkBounds<'_>,
    out: &mut HashSet<i64>,
) -> Result<WalkStop> {
    let mut stop = WalkStop::default();
    if bounds.budget.is_some_and(Budget::expired) {
        stop.deadline_reached = true;
        return Ok(stop);
    }
    let mut select = snapshot
        .connection()
        .prepare_cached("SELECT DISTINCT file FROM imp WHERE target_file=?1 ORDER BY file")?;
    let rows = select.query_map([target], |row| row.get::<_, i64>(0))?;
    for row in rows {
        if bounds.budget.is_some_and(Budget::expired) {
            stop.deadline_reached = true;
            break;
        }
        let file = row?;
        if bounds.exclude.is_some_and(|ex| ex.contains(&file)) || out.contains(&file) {
            continue;
        }
        if out.len() >= bounds.max_files {
            stop.truncated = true;
            break;
        }
        out.insert(file);
    }
    Ok(stop)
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
    let target_go_pkg = if target_path.ends_with(".go") {
        go_pkg::snapshot_package_name(snapshot, target)?
    } else {
        None
    };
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
        let edge = EdgeBindings::decode(
            &target_path,
            target_go_pkg.as_deref(),
            &spelling,
            is_reexport,
            raw_names.as_deref(),
        );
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
        // One file's names wait side by side; its importers are read once.
        for waiting in frontier.chunk_by(|one, other| one.0 == other.0) {
            let Some(&(current, ..)) = waiting.first() else {
                continue;
            };
            let current_path: String = path_of.query_row([current], |row| row.get(0))?;
            let current_go_pkg = if current_path.ends_with(".go") {
                go_pkg::snapshot_package_name(snapshot, current)?
            } else {
                None
            };
            let rows = select.query_map([current], |row| {
                Ok(ImportEdge {
                    file: row.get(0)?,
                    spelling: row.get(1)?,
                    kind: row.get(2)?,
                    is_reexport: row.get(3)?,
                    raw_names: row.get(4)?,
                })
            })?;
            let mut edges = Vec::new();
            for row in rows {
                if budget.is_some_and(Budget::expired) {
                    bfs.stop.deadline_reached = true;
                    break 'hops;
                }
                let edge = row?;
                let decoded = EdgeBindings::decode(
                    &current_path,
                    current_go_pkg.as_deref(),
                    &edge.spelling,
                    edge.is_reexport,
                    edge.raw_names.as_deref(),
                );
                edges.push((edge, decoded));
            }
            for (_, state, chain) in waiting {
                for (edge, decoded) in &edges {
                    if budget.is_some_and(Budget::expired) {
                        bfs.stop.deadline_reached = true;
                        break 'hops;
                    }
                    if !bfs.visit_edge(state, chain, hop, (edge, decoded), &mut next) {
                        break 'hops;
                    }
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
        state: &ExportedBinding,
        chain: &[i64],
        hop: usize,
        (edge, decoded): (&ImportEdge, &EdgeBindings<'_>),
        next: &mut Vec<(i64, ExportedBinding, Vec<i64>)>,
    ) -> bool {
        if edge.file == self.target || chain.contains(&edge.file) {
            return true;
        }
        let mut edge_chain = Vec::with_capacity(chain.len() + 1);
        edge_chain.extend_from_slice(chain);
        edge_chain.push(edge.file);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::fixture::{Repo, TestResult};
    use std::time::Duration;

    #[test]
    fn collect_direct_importers_enforces_cap_and_deadline() -> TestResult {
        let repo = Repo::build(&[
            ("src/def.ts", "export function target() { return 1; }\n"),
            ("src/a.ts", "import { target } from './def';\ntarget();\n"),
            ("src/b.ts", "import { target } from './def';\ntarget();\n"),
            ("src/c.ts", "import { target } from './def';\ntarget();\n"),
        ])?;
        let reader = repo.reader()?;
        let snapshot = reader.snapshot()?;
        let def_id: i64 = snapshot.connection().query_row(
            "SELECT id FROM files WHERE path='src/def.ts'",
            [],
            |row| row.get(0),
        )?;

        let mut capped = HashSet::new();
        let stop = collect_direct_importers(
            &snapshot,
            def_id,
            WalkBounds {
                budget: None,
                max_files: 2,
                exclude: None,
                max_hops: Some(1),
            },
            &mut capped,
        )?;
        assert!(stop.truncated, "cap of 2 must mark truncated");
        assert!(!stop.deadline_reached);
        assert_eq!(capped.len(), 2);

        let expired = Budget::start(Duration::ZERO);
        let mut timed_out = HashSet::new();
        let stop = collect_direct_importers(
            &snapshot,
            def_id,
            WalkBounds {
                budget: Some(&expired),
                max_files: 10,
                exclude: None,
                max_hops: Some(1),
            },
            &mut timed_out,
        )?;
        assert!(stop.deadline_reached, "expired budget must short-circuit");
        assert!(timed_out.is_empty());
        Ok(())
    }
}
