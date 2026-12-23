//! Call traces on the wire: the engine's functions and calls with their
//! evidence, cut to the byte budget from the far end inwards and counted.
use super::{answer, checked, kind, nav, size, unknown};
use crate::service::{
    error::index_error,
    read::STARTING,
    root::{Dirty, Shared},
};
use se_atlas::query::{
    Answer as Found,
    trace::{
        self as engine, Call, DEFAULT_DEADLINE, End, Link, Looked, Place, Role, TraceRequest,
        Traced, Ways, Which,
    },
};
use se_types::{
    Read, Result, SeError,
    code::{
        Answer, AtlasTarget, CoverageReason, IndexSummary, RelativePath, Trace, TraceCall,
        TraceEnd, TraceGap, TraceLink, TraceLooked, TracePlace, TraceQuery, TraceRole, TraceWays,
    },
};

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
        deadline: DEFAULT_DEADLINE,
    };
    let found = shared.with_reader(|reader| {
        engine::trace(reader, &source, &request).map_err(|e| index_error(&e))
    })?;
    let found = match found {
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
                    false => format!("; did you mean: {}", suggestions.join(", ")),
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
                    "a function, method, class or file; {name} is a {what}, {why} (se atlas refs lists its uses)"
                ),
            ));
        }
    };
    let mut index = index.clone();
    let pending = !dirty.paths.is_empty() || dirty.overflowed;
    note(&mut index, &found, pending);
    let mut value = wire(&found)?;
    let most = usize::from(query.budget.max_results);
    fit(&index, &mut value, most, query.budget.max_bytes as usize);
    value.complete = value.omitted_calls == 0
        && value.unclear_uses == 0
        && !found.capped
        && !found.deadline_reached
        && !pending
        && found.unfollowed.is_none()
        && found.reads.unreadable + found.reads.unread + found.reads.partly + found.reads.moved
            == 0
        && value.places.iter().all(|place| !place.unfollowed);
    checked(answer(&index, Read::Present { value }), query.budget)
}

fn note(index: &mut IndexSummary, found: &engine::Trace, pending: bool) {
    let reads = found.reads;
    for (met, reason) in [
        (found.deadline_reached, CoverageReason::TimeLimit),
        (reads.unreadable > 0, CoverageReason::ReadFailure),
        (reads.partly > 0, CoverageReason::SourceBytesLimit),
        (
            found.capped || reads.unread > 0,
            CoverageReason::ResultLimit,
        ),
        (pending || reads.moved > 0, CoverageReason::StaleSnapshot),
        (found.unfollowed.is_some(), CoverageReason::UnresolvedImport),
    ] {
        if met {
            index.note(reason);
        }
    }
}

fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn wire(found: &engine::Trace) -> Result<Trace> {
    let end = |end: &Option<End>| {
        end.as_ref().map(|end| TraceEnd {
            name: end.shown.clone(),
            places: end.places.iter().copied().map(count).collect(),
            declarations: count(end.declarations),
        })
    };
    Ok(Trace {
        from: end(&found.from),
        to: end(&found.to),
        places: found.places.iter().map(place).collect::<Result<_>>()?,
        calls: found.calls.iter().map(call).collect(),
        ways: found.ways.as_ref().map(ways),
        depth: u8::try_from(found.depth).unwrap_or(u8::MAX),
        omitted_calls: 0,
        unclear_uses: found.unclear.uses as u64,
        outside_names: found.unclear.outside as u64,
        files_read: found.reads.read as u64,
        complete: false,
    })
}

fn place(place: &Place) -> Result<TracePlace> {
    Ok(TracePlace {
        path: RelativePath::new(&place.path)?,
        name: place.name.clone(),
        kind: place.kind.map(kind),
        lines: (place.line, place.end_line),
        role: place.role.as_ref().map(|role| match role {
            Role::Main => TraceRole::Main,
            Role::Test => TraceRole::Test,
            Role::Registered(mark) => TraceRole::Registered(mark.clone()),
            Role::Implements(name) => TraceRole::Implements(name.clone()),
            Role::Exported => TraceRole::Exported,
        }),
        level: place.level,
        unfollowed: place.unfollowed,
    })
}

fn call(call: &Call) -> TraceCall {
    TraceCall {
        from: count(call.from),
        to: count(call.to),
        line: call.line,
        text: call.text.clone(),
        link: match call.link {
            Link::Calls => TraceLink::Calls,
            Link::Renders => TraceLink::Renders,
            Link::Passes => TraceLink::Passes,
        },
        certain: call.certain,
        choices: count(call.choices),
        more: count(call.more),
    }
}

fn ways(ways: &Ways) -> TraceWays {
    let looked = |looked: &Looked| TraceLooked {
        depth: looked.depth,
        places: count(looked.places),
        whole: looked.whole,
    };
    match ways {
        Ways::Found(found) => {
            let list = |way: &Vec<usize>| way.iter().copied().map(count).collect();
            TraceWays::Found(found.iter().map(list).collect())
        }
        Ways::None {
            from,
            to,
            nearest,
            reversed,
        } => TraceWays::None(TraceGap {
            from: looked(from),
            to: looked(to),
            nearest: nearest.map(|(from, to)| (count(from), count(to))),
            reversed: reversed.iter().copied().map(count).collect(),
        }),
    }
}

/// Keep the calls nearest the function asked about: at most `most`, and as
/// many as `max_bytes` holds. Ways are never cut; they are few and short.
fn fit(index: &IndexSummary, value: &mut Trace, most: usize, max_bytes: usize) {
    if value.ways.is_some() {
        return;
    }
    let total = value.calls.len();
    let mut kept = total.min(most);
    loop {
        keep(value, kept);
        if kept == 0 || size(&answer(index, Read::Present { value: &*value })) <= max_bytes {
            break;
        }
        kept = kept * 3 / 4;
    }
    value.omitted_calls = (total - kept) as u64;
}

/// Drop every call after the first `kept`, then the places nothing names. A
/// place whose own calls went is no longer followed.
fn keep(value: &mut Trace, kept: usize) {
    let dropped = value.calls.split_off(kept.min(value.calls.len()));
    let downwards = value.from.is_some();
    for call in &dropped {
        let near = if downwards { call.from } else { call.to };
        if let Some(place) = value.places.get_mut(near as usize) {
            place.unfollowed = true;
        }
    }
    let mut named = vec![false; value.places.len()];
    let ends = value.from.iter().chain(&value.to);
    let used = ends
        .flat_map(|end| end.places.iter().copied())
        .chain(value.calls.iter().flat_map(|call| [call.from, call.to]));
    for place in used.collect::<Vec<_>>() {
        if let Some(named) = named.get_mut(place as usize) {
            *named = true;
        }
    }
    let mut moved = Vec::with_capacity(named.len());
    let mut next = 0;
    for named in &named {
        moved.push(next);
        next += u32::from(*named);
    }
    let mut at = 0;
    value.places.retain(|_| {
        at += 1;
        named.get(at - 1).copied().unwrap_or(false)
    });
    let to = |place: &mut u32| {
        if let Some(moved) = moved.get(*place as usize) {
            *place = *moved;
        }
    };
    for call in &mut value.calls {
        to(&mut call.from);
        to(&mut call.to);
    }
    for end in value.from.iter_mut().chain(&mut value.to) {
        end.places.iter_mut().for_each(to);
    }
}
