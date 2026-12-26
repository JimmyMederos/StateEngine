//! Call traces on the wire: the engine's functions and calls with their
//! evidence, cut to the byte budget from the far end inwards and counted.
use super::{answer, building, checked, nav, size, unknown};
use crate::service::{
    error::index_error,
    read::STARTING,
    root::{Dirty, Shared},
};
use se_atlas::query::{
    Answer as Found,
    trace::{self as engine, DEFAULT_DEADLINE, TraceRequest, Traced, Which},
};
use se_types::{
    Read, Result, SeError,
    code::{Answer, AtlasTarget, CoverageReason, IndexSummary, Trace, TraceQuery},
    terminal::line,
};
use std::collections::BTreeSet;

pub(crate) fn trace(
    shared: &Shared,
    index: &IndexSummary,
    dirty: &Dirty,
    query: &TraceQuery,
) -> Result<Answer<Read<Trace>>> {
    let Some(source) = shared.source() else {
        return Ok(unknown(index, STARTING));
    };
    let end = |target: &Option<AtlasTarget>| target.as_ref().map(nav::target).transpose();
    let request = TraceRequest {
        from: end(&query.from)?,
        to: end(&query.to)?,
        depth: u32::from(query.depth),
        deadline: DEFAULT_DEADLINE.max(query.budget.work),
    };
    let found = shared.with_reader(|reader| {
        engine::trace(reader, &source, &request).map_err(|e| index_error(&e))
    })?;
    let mut found = match found {
        Traced::Found(found) => *found,
        Traced::Unresolved(which, found) => {
            let asked = match which {
                Which::From => &query.from,
                Which::To => &query.to,
            };
            let Some(asked) = asked else {
                return Ok(unknown(index, "the call trace had no such end"));
            };
            // With two ends the refusal says which one it is about.
            if let Found::NotFound { suggestions } = &found
                && query.from.is_some()
                && query.to.is_some()
                && index.negative_complete()
            {
                let end = match which {
                    Which::From => "Atlas trace from",
                    Which::To => "Atlas trace to",
                };
                let hint = match suggestions.is_empty() {
                    true => String::new(),
                    false => format!("; did you mean: {}", line(&suggestions.join(", "))),
                };
                let wanted =
                    format!("an indexed path, path:line, path::name or exact symbol name{hint}");
                return Err(SeError::invalid(end, &wanted));
            }
            return match nav::unresolved(index, found, asked)? {
                Err(answer) => Ok(answer),
                Ok(()) => Ok(unknown(index, "the target resolved to nothing")),
            };
        }
        Traced::NotCode {
            name,
            kind,
            followed,
            ..
        } => {
            let what = kind.map_or("name", se_atlas::index::extract::SymbolKind::name);
            let why = match followed {
                true => "which nothing calls",
                false => "and Atlas cannot tell what calls into this kind of file",
            };
            return Err(SeError::invalid(
                "Atlas trace target",
                &format!(
                    "a function, method, class or file; {} is a {what}, {why} (se atlas refs lists its uses)",
                    line(&name)
                ),
            ));
        }
    };
    let mut index = index.clone();
    let pending = !dirty.paths.is_empty() || dirty.overflowed;
    let index_ready = !pending && !building(&index) && index.negative_complete();
    if let Some(read) = &mut found.told.own_read {
        *read &= index_ready;
    }
    let limited = note(&mut index, &found, pending);
    let most = usize::from(query.budget.max_results);
    let mut value = fit(&index, &found.told, most, query.budget.max_bytes as usize);
    let mut ends = value.from.iter().chain(&value.to);
    value.complete = !limited
        && index_ready
        && value.omitted_calls == 0
        && value.unclear_uses == 0
        && ends.all(|end| end.omitted == 0)
        && value.places.iter().all(|place| !place.unfollowed);
    checked(answer(&index, Read::Present { value }), query.budget)
}

/// Say in `index` what kept the trace from being whole, if anything did.
fn note(index: &mut IndexSummary, found: &engine::Trace, pending: bool) -> bool {
    let reads = found.reads;
    let own = &found.own;
    index.coverage.type_read.clone_from(&own.type_read);
    let said = &found.said;
    index.coverage.untied_lines = Some(said.left as u64).filter(|lines| *lines > 0);
    let certain = said.left > 0 && found.told.calls.iter().any(|call| call.certain);
    index.coverage.said_lines = certain.then_some((said.total as u64, said.cut));
    let mut limited = said.open > 0;
    for (met, reason) in [
        (
            found.deadline_reached || (said.cut && !said.names_cut),
            CoverageReason::TimeLimit,
        ),
        (reads.unreadable > 0, CoverageReason::ReadFailure),
        (reads.partly > 0, CoverageReason::SourceBytesLimit),
        (
            found.capped || reads.unread > 0 || said.names_cut,
            CoverageReason::ResultLimit,
        ),
        (pending || reads.moved > 0, CoverageReason::StaleSnapshot),
        (found.unfollowed.is_some(), CoverageReason::UnresolvedImport),
        (found.told.unparsed.is_some(), CoverageReason::ParseErrors),
    ] {
        if met {
            index.note(reason);
            limited = true;
        }
    }
    limited
}

/// Keep the calls nearest the function asked about: at most `most`, and as
/// many as `max_bytes` holds. Functions with nothing to list go before calls
/// do, down to [`QUIET`] of them. Ways are never cut; they are few and short.
fn fit(index: &IndexSummary, whole: &Trace, most: usize, max_bytes: usize) -> Trace {
    let tree = whole.ways.is_none();
    let mut kept = whole.calls.len().min(if tree { most } else { usize::MAX });
    let mut quiet = usize::MAX;
    loop {
        let value = keep(whole, kept, quiet);
        let fits = size(&answer(index, Read::Present { value: &value })) <= max_bytes;
        let ends = value.from.iter().chain(&value.to);
        match quiet {
            _ if fits => return value,
            usize::MAX => quiet = ends.map(|end| end.places.len()).sum::<usize>() / 2,
            now if now > QUIET => quiet = now / 2,
            _ if tree && kept > 0 => kept = kept * 3 / 4,
            0 => return value,
            now => quiet = now / 2,
        }
    }
}

/// Functions with nothing to list that are still named when calls are cut.
const QUIET: usize = 8;

/// The first `kept` calls of `whole`, the functions they name and `quiet` of
/// each end's that none does. One whose own calls went is not followed.
fn keep(whole: &Trace, kept: usize, quiet: usize) -> Trace {
    let (calls, dropped) = whole.calls.split_at(kept.min(whole.calls.len()));
    let mut named: BTreeSet<u32> = calls.iter().flat_map(|call| [call.from, call.to]).collect();
    let mut out = Trace {
        calls: calls.to_vec(),
        omitted_calls: dropped.len() as u64,
        ..whole.clone()
    };
    for call in dropped {
        let near = if whole.from.is_some() {
            call.from
        } else {
            call.to
        };
        if let Some(place) = out.places.get_mut(near as usize) {
            place.unfollowed = true;
        }
    }
    for end in out.from.iter_mut().chain(&mut out.to) {
        let (before, mut left) = (end.places.len(), quiet);
        end.places.retain(|at| {
            let stays = named.contains(at) || left > 0;
            left -= usize::from(stays && named.insert(*at));
            stays
        });
        end.omitted = (before - end.places.len()) as u32;
    }
    // What nothing names goes, and the rest are counted anew.
    let named: Vec<u32> = named.into_iter().collect();
    let anew = |at: &mut u32| *at = named.partition_point(|known| known < at) as u32;
    for call in &mut out.calls {
        anew(&mut call.from);
        anew(&mut call.to);
    }
    for end in out.from.iter_mut().chain(&mut out.to) {
        end.places.iter_mut().for_each(anew);
    }
    let places = named.iter().map(|at| out.places.get(*at as usize).cloned());
    out.places = places.flatten().collect();
    out
}
