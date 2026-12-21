//! Bounded intra-file caller chain expansion for `query::impact`.
//!
//! Walks same-file callers of a symbol through source custody so private
//! helpers surface external callers of the enclosing functions that call them,
//! honestly reporting any unreadable source, partial read, limit, or deadline.
use super::{
    SymbolRef, TargetOf,
    impact::ImpactIncomplete,
    target::{file_symbols, tightest_enclosing},
};
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::find_words,
    store::{ReadSnapshot, Reader},
};
use crate::search::{Budget, FileRead, confirm::read_masked_lines};
use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};

/// Defining files scanned for intra-file caller chains.
const MAX_INTRA_FILES: usize = 16;
/// Maximum intra-file caller hops walked inside one defining file.
const MAX_INTRA_DEPTH: usize = 4;
/// Maximum enclosing caller symbols accumulated per defining file.
const MAX_INTRA_SYMS: usize = 64;
/// Maximum masked code lines buffered per defining file for intra-file walk.
const MAX_INTRA_LINES: usize = 20_000;

pub(crate) struct IntraExpansion {
    pub chain: HashSet<i64>,
    pub extra_names_by_file: HashMap<i64, Vec<String>>,
    pub incomplete: ImpactIncomplete,
    pub deadline_reached: bool,
}

struct WalkState<'a> {
    budget: &'a Budget,
    extra_names_by_file: HashMap<i64, Vec<String>>,
    incomplete: ImpactIncomplete,
    deadline_reached: bool,
}

pub(crate) fn expand_intra_file(
    snapshot: &ReadSnapshot<'_>,
    root: Option<&IndexSourceRoot>,
    target: &TargetOf,
    direct: &HashSet<i64>,
    budget: &Budget,
) -> Result<IntraExpansion> {
    let empty = |incomplete, deadline_reached| IntraExpansion {
        chain: direct.clone(),
        extra_names_by_file: HashMap::new(),
        incomplete,
        deadline_reached,
    };
    let Some(root) = root else {
        return Ok(empty(ImpactIncomplete::default(), false));
    };
    if target.symbols().is_empty() {
        return Ok(empty(ImpactIncomplete::default(), false));
    }
    let mut by_file: HashMap<i64, (&str, Vec<&SymbolRef>)> = HashMap::new();
    for sym in target.symbols() {
        by_file
            .entry(sym.file.id)
            .or_insert_with(|| (sym.file.path.as_str(), Vec::new()))
            .1
            .push(sym);
    }
    let mut state = WalkState {
        budget,
        extra_names_by_file: HashMap::new(),
        incomplete: ImpactIncomplete::default(),
        deadline_reached: false,
    };
    if by_file.len() > MAX_INTRA_FILES {
        state.incomplete.limit_reached = true;
    }
    for (file_id, (path, seeds)) in by_file.into_iter().take(MAX_INTRA_FILES) {
        if budget.expired() {
            state.deadline_reached = true;
            break;
        }
        walk_file_callers(snapshot, root, file_id, path, &seeds, &mut state)?;
        if state.deadline_reached {
            break;
        }
    }
    if state.extra_names_by_file.is_empty() {
        return Ok(empty(state.incomplete, state.deadline_reached));
    }
    let mut chain = direct.clone();
    let mut all_names: Vec<&str> = state
        .extra_names_by_file
        .values()
        .flat_map(|names| names.iter().map(String::as_str))
        .collect();
    all_names.sort_unstable();
    all_names.dedup();
    for name in all_names {
        if budget.expired() {
            state.deadline_reached = true;
            break;
        }
        if let Some(token) = snapshot.token_id(&name.to_lowercase())? {
            chain.extend(snapshot.read_postings(token)?.into_iter().map(|(f, _)| f));
        }
    }
    Ok(IntraExpansion {
        chain,
        extra_names_by_file: state.extra_names_by_file,
        incomplete: state.incomplete,
        deadline_reached: state.deadline_reached,
    })
}

fn walk_file_callers(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    file_id: i64,
    path: &str,
    seeds: &[&SymbolRef],
    state: &mut WalkState<'_>,
) -> Result<()> {
    let symbols = file_symbols(snapshot, file_id)?;
    if symbols.len() <= 1 {
        return Ok(());
    }
    let mut lines: Vec<(u32, String)> = Vec::new();
    let mut lines_capped = false;
    let read = read_masked_lines(root, path, false, |_, line_no, _, code, _| {
        if !code.trim().is_empty() {
            if lines.len() < MAX_INTRA_LINES {
                lines.push((line_no, code.to_owned()));
            } else {
                lines_capped = true;
            }
        }
        false
    });
    match read {
        FileRead::Done { partial, .. } => {
            if partial {
                state.incomplete.partial_source = true;
            }
            if lines_capped {
                state.incomplete.limit_reached = true;
            }
        }
        FileRead::Absent | FileRead::Refused | FileRead::Failed => {
            state.incomplete.unreadable_source = true;
            return Ok(());
        }
    }
    if lines.is_empty() {
        return Ok(());
    }
    let mut visited: HashSet<i64> = seeds.iter().map(|s| s.id).collect();
    let mut file_extras: HashSet<String> = HashSet::new();
    let mut frontier: Vec<(i64, u32, String)> = seeds
        .iter()
        .map(|s| (s.id, s.line, s.name.clone()))
        .collect();
    for hop in 0..=MAX_INTRA_DEPTH {
        if state.budget.expired() {
            state.deadline_reached = true;
            return Ok(());
        }
        let mut next = Vec::new();
        let mut hit_depth_probe = false;
        'frontier: for (sym_id, sym_line, sym_name) in frontier {
            if state.budget.expired() {
                state.deadline_reached = true;
                return Ok(());
            }
            for (idx, (line_no, code)) in lines.iter().enumerate() {
                if idx & 0xff == 0 && state.budget.expired() {
                    state.deadline_reached = true;
                    return Ok(());
                }
                if *line_no == sym_line || find_words(code, &sym_name, true).is_empty() {
                    continue;
                }
                let Some(encl) = tightest_enclosing(&symbols, *line_no) else {
                    continue;
                };
                if encl.id == sym_id || visited.contains(&encl.id) {
                    continue;
                }
                if hop == MAX_INTRA_DEPTH {
                    state.incomplete.limit_reached = true;
                    hit_depth_probe = true;
                    break 'frontier;
                }
                if visited.len() >= MAX_INTRA_SYMS {
                    state.incomplete.limit_reached = true;
                    continue;
                }
                visited.insert(encl.id);
                file_extras.insert(encl.name.clone());
                next.push((encl.id, encl.line, encl.name.clone()));
            }
        }
        if hit_depth_probe || next.is_empty() {
            break;
        }
        frontier = next;
    }
    if !file_extras.is_empty() {
        let mut sorted: Vec<String> = file_extras.into_iter().collect();
        sorted.sort_unstable();
        state.extra_names_by_file.insert(file_id, sorted);
    }
    Ok(())
}

/// Most same-file callers [`same_file_callers`] names.
pub const SAME_FILE_CALLERS: usize = 5;

/// Declarations in a symbol's own file whose code names it, one hop.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SameFileCallers {
    /// Enclosing declarations, in file order, at most [`SAME_FILE_CALLERS`].
    pub names: Vec<String>,
    /// False when the file was not read whole, was unreadable, or more
    /// callers exist than are named.
    pub complete: bool,
}

/// The declarations in `symbol`'s defining file that name it outside its
/// own span, for an edit-time hint. Reads that one file through custody
/// with comments and strings masked; never past `deadline`.
pub fn same_file_callers(
    reader: &Reader,
    root: &IndexSourceRoot,
    symbol: &SymbolRef,
    deadline: Instant,
) -> Result<SameFileCallers> {
    if Instant::now() >= deadline {
        return Ok(SameFileCallers::default());
    }
    let symbols = file_symbols(&reader.snapshot()?, symbol.file.id)?;
    let (mut names, mut seen, mut more) = (Vec::new(), HashSet::new(), false);
    let read = read_masked_lines(root, &symbol.file.path, false, |_, line, _, code, _| {
        let own = (symbol.line..=symbol.end_line).contains(&line);
        if own || find_words(code, &symbol.name, true).is_empty() {
            return false;
        }
        if let Some(caller) = tightest_enclosing(&symbols, line)
            && caller.id != symbol.id
            && seen.insert(caller.id)
        {
            if names.len() < SAME_FILE_CALLERS {
                names.push(caller.name.clone());
            } else {
                more = true;
            }
        }
        false
    });
    let whole = match read {
        FileRead::Done { partial, .. } => !partial,
        FileRead::Absent | FileRead::Refused | FileRead::Failed => {
            return Ok(SameFileCallers::default());
        }
    };
    Ok(SameFileCallers {
        names,
        complete: whole && !more && Instant::now() < deadline,
    })
}
