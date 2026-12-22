//! The callers an impact answer lists: what the walk found, ranked and capped.
use crate::index::{Result, store::ReadSnapshot};
use crate::query::{
    impact::{Caller, CallerVia, Impact, MAX_CALLERS},
    target::FileRef,
};
use se_types::code::DependentRelation;
use std::collections::{BTreeSet, HashMap, HashSet};

pub(crate) type RawCaller = (u32, CallerVia, i64);

/// Possible callers listed ahead of transitive dependents; the rest follow
/// them, so a common name cannot crowd out what is known.
const POSSIBLE_FIRST: usize = 15;
#[derive(Default)]
pub(crate) struct WalkedCallers {
    pub(crate) found: Vec<RawCaller>,
    /// Verified callers whose own dependents and tests are reached.
    pub(crate) verified: Vec<i64>,
    pub(crate) chains: HashMap<i64, Vec<i64>>,
    /// Files whose imports verify that they name the symbol itself.
    pub(crate) named: HashSet<i64>,
    /// Files whose code directly references the primary target symbol itself.
    pub(crate) direct_callers: HashSet<i64>,
    /// Tests whose code names the symbol with no import to verify it.
    pub(crate) possible_tests: Vec<i64>,
    /// Callers whose code names the symbol with no import to verify it.
    pub(crate) possible_callers: HashSet<i64>,
    /// Files whose code uses the name for another definition of it.
    pub(crate) elsewhere: HashSet<i64>,
    /// Files whose imports bind the name to something else.
    pub(crate) excluded: HashSet<i64>,
    /// The defining files each caller reaches.
    pub(crate) origins: HashMap<i64, BTreeSet<i64>>,
}

/// The order callers are listed and, past the cap, kept in: files verified to
/// name the symbol, then possible users of it, then what only depends on
/// those, then bare mentions.
fn rank_callers(
    found: &mut [RawCaller],
    named: &HashSet<i64>,
    direct_callers: &HashSet<i64>,
    possible_users: &HashSet<i64>,
) {
    let mut possible = 0usize;
    let mut group = |via: CallerVia, file: i64| match via {
        _ if direct_callers.contains(&file) => 0u8,
        CallerVia::Imports if named.contains(&file) => 0u8,
        CallerVia::Imports | CallerVia::Dependent if possible_users.contains(&file) => 1,
        CallerVia::Possible => {
            possible += 1;
            if possible <= POSSIBLE_FIRST { 1 } else { 3 }
        }
        CallerVia::Imports | CallerVia::Dependent => 2,
        CallerVia::NameOnly => 4,
    };
    let groups: HashMap<i64, u8> = found
        .iter()
        .map(|(_, via, file)| (*file, group(*via, *file)))
        .collect();
    // Stable, so possible callers keep their order by path.
    found.sort_by_key(|(depth, via, file)| {
        let group = groups.get(file).copied().unwrap_or(u8::MAX);
        let id = if *via == CallerVia::Possible {
            0
        } else {
            *file
        };
        (group, *depth, id)
    });
}

/// The path of the one defining file `file` reaches, when the target names
/// several and exactly one is reached.
pub(crate) fn only_origin(
    origins: &HashMap<i64, BTreeSet<i64>>,
    file: i64,
    defining: &[FileRef],
) -> Option<String> {
    let reached = origins.get(&file).filter(|reached| reached.len() == 1)?;
    defining
        .iter()
        .find(|def| defining.len() > 1 && reached.contains(&def.id))
        .map(|def| def.path.clone())
}

/// Remove covering tests from callers and resolve display paths up to [`MAX_CALLERS`].
pub(super) fn finalize_callers(
    snapshot: &ReadSnapshot<'_>,
    walked: WalkedCallers,
    tests: &HashSet<i64>,
    out: &mut Impact,
) -> Result<()> {
    let WalkedCallers {
        mut found,
        chains,
        named,
        direct_callers,
        possible_callers,
        origins,
        ..
    } = walked;
    found.retain(|(_, _, file)| !tests.contains(file));
    rank_callers(&mut found, &named, &direct_callers, &possible_callers);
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
        let relation = if out.symbols.is_empty() {
            None
        } else if direct_callers.contains(&file) {
            Some(DependentRelation::Caller)
        } else {
            Some(match via {
                CallerVia::Possible | CallerVia::NameOnly => DependentRelation::PossibleCaller,
                CallerVia::Imports | CallerVia::Dependent if possible_callers.contains(&file) => {
                    DependentRelation::PossibleCaller
                }
                CallerVia::Imports | CallerVia::Dependent => DependentRelation::ImportOnly,
            })
        };
        items.push(Caller {
            path,
            depth,
            via,
            relation,
            chain,
            definition: only_origin(&origins, file, &out.files),
        });
    }
    out.callers.items = items;
    out.callers.more = more;
    Ok(())
}
