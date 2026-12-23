//! Possible users of a symbol for `query::impact`: files whose code names it
//! though no resolved import ties them to it.
//!
//! These are the same name-only candidates, read by the same scanner, that
//! `query::refs` lists after the verified ones. A mention in a comment or a
//! string is not a use, and a file bound to another definition of the name
//! uses that one.
use super::{Impact, Postings};
use crate::index::{
    Result,
    custody::{FULL_READ_LIMIT, IndexSourceRoot},
    extract::{flags, is_module_source, is_prose_or_data},
    store::ReadSnapshot,
};
use crate::query::{
    TargetOf,
    homonyms::bound_elsewhere,
    profile::{owner_holders, scan_profile},
    refs::decode_scan_names,
    threads::{FILE_READERS, in_order},
};
use crate::search::{
    Budget, FileRead,
    ref_lines::{RefScanSpec, scan_ref_file},
};
use std::collections::HashSet;

/// Unresolved files read for one answer; past it the answer says it is partial.
const MAX_FILES: usize = 600;
/// Bytes read from them.
const MAX_BYTES: u64 = 16 << 20;
/// Files read on one thread before another is worth starting.
const FILES_PER_THREAD: usize = 8;

pub(super) struct PossibleQuery<'a> {
    pub(super) snapshot: &'a ReadSnapshot<'a>,
    pub(super) root: Option<&'a IndexSourceRoot>,
    pub(super) target: &'a TargetOf,
    pub(super) postings: &'a Postings,
    /// Files already placed: verified, or known to reach something else.
    pub(super) placed: &'a HashSet<i64>,
    pub(super) budget: &'a Budget,
}

/// Possible users, split by whether the file is a test, each by path.
#[derive(Default)]
pub(super) struct Possible {
    pub(super) callers: Vec<i64>,
    pub(super) tests: Vec<i64>,
    /// Files that use the name for another definition of it.
    pub(super) elsewhere: HashSet<i64>,
}

pub(super) fn possible_users(query: &PossibleQuery<'_>, out: &mut Impact) -> Result<Possible> {
    let mut found = Possible::default();
    let (Some(root), Some(symbol)) = (query.root, query.target.symbols().first()) else {
        return Ok(found);
    };
    found.elsewhere = bound_elsewhere(
        query.snapshot,
        query.target,
        &query.postings.direct,
        query.budget,
    )?;
    let candidates = candidates(query, &found.elsewhere, out)?;
    let (profile, qualifiers) = scan_profile(query.snapshot, query.target)?;
    let own_name = [symbol.name.clone()];
    let names = decode_scan_names(&own_name, &symbol.name, true);
    let spec = RefScanSpec {
        names: &names,
        profile,
        declarations: &HashSet::new(),
        expected_qualifiers: &qualifiers,
        kinds: &[],
    };
    let within = within_limits(&candidates);
    if within.len() < candidates.len() {
        out.incomplete.limit_reached = true;
        out.callers.more_is_floor = true;
        out.tests.more_is_floor = true;
    }
    // Whether each file names it, or `None` past the deadline.
    let read = in_order(within, FILE_READERS, FILES_PER_THREAD, |candidate| {
        if query.budget.expired() {
            return None;
        }
        let mut names_it = false;
        let (path, id) = (&candidate.path, candidate.id);
        let state = scan_ref_file(root, path, id, true, &spec, |_, _, _| names_it = true);
        Some((state, names_it))
    });
    for (candidate, read) in within.iter().zip(read) {
        let Some((state, names_it)) = read.unwrap_or(Some((FileRead::Failed, false))) else {
            out.deadline_reached = true;
            out.callers.more_is_floor = true;
            out.tests.more_is_floor = true;
            continue;
        };
        match state {
            FileRead::Done { partial, .. } => {
                if partial && !names_it {
                    out.incomplete.partial_source = true;
                    out.callers.more_is_floor = true;
                    out.tests.more_is_floor |= candidate.is_test;
                }
            }
            FileRead::Absent => continue,
            FileRead::Refused | FileRead::Failed => {
                out.incomplete.unreadable_source = true;
                out.callers.more_is_floor = true;
                out.tests.more_is_floor |= candidate.is_test;
                continue;
            }
        }
        if names_it {
            let list = if candidate.is_test {
                &mut found.tests
            } else {
                &mut found.callers
            };
            list.push(candidate.id);
        }
    }
    Ok(found)
}

struct Candidate {
    path: String,
    id: i64,
    /// Bytes a read of it takes, as indexed.
    bytes: u64,
    is_test: bool,
}

/// The candidates one answer reads: the first ones, up to both limits.
fn within_limits(candidates: &[Candidate]) -> &[Candidate] {
    let mut bytes = 0u64;
    let most = candidates.iter().take(MAX_FILES).take_while(|candidate| {
        let room = bytes < MAX_BYTES;
        bytes = bytes.saturating_add(candidate.bytes);
        room
    });
    candidates.get(..most.count()).unwrap_or(candidates)
}

/// Files holding the name that nothing has placed yet, by path. Prose and data
/// files call no code.
fn candidates(
    query: &PossibleQuery<'_>,
    elsewhere: &HashSet<i64>,
    out: &mut Impact,
) -> Result<Vec<Candidate>> {
    let code_target = out.files.iter().any(|file| is_module_source(&file.path));
    // `x.id` alone says too little of whose `id` it is: only a file that also
    // names the type may use its member.
    let holders = owner_holders(query.snapshot, query.target)?;
    let mut select = query
        .snapshot
        .connection()
        .prepare_cached("SELECT path, flags, size FROM files WHERE id=?1")?;
    let mut list = Vec::new();
    for &id in &query.postings.direct {
        if query.placed.contains(&id) || elsewhere.contains(&id) {
            continue;
        }
        if holders
            .as_ref()
            .is_some_and(|holders| !holders.contains(&id))
        {
            out.callers.more_is_floor = true;
            continue;
        }
        let (path, bits, size) = select.query_row([id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<u32>>(1)?.unwrap_or(0),
                row.get::<_, Option<i64>>(2)?.unwrap_or(0),
            ))
        })?;
        if code_target && is_prose_or_data(&path) {
            continue;
        }
        list.push(Candidate {
            path,
            id,
            bytes: u64::try_from(size).unwrap_or(0).min(FULL_READ_LIMIT),
            is_test: bits & flags::TEST != 0,
        });
    }
    list.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(list)
}
