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
        TraceEnd, TraceGap, TraceLink, TraceLooked, TracePlace, TraceQuery, TraceRole,
        TraceUnparsed, TraceWays,
    },
    terminal::line,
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
        && found.unparsed.is_empty()
        && value
            .from
            .iter()
            .chain(&value.to)
            .all(|end| end.omitted == 0)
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
        (!found.unparsed.is_empty(), CoverageReason::ParseErrors),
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
            omitted: 0,
        })
    };
    let unparsed = found.unparsed.first().map(|first| {
        Ok::<_, SeError>(TraceUnparsed {
            files: found.unparsed.len() as u64,
            first: RelativePath::new(first)?,
        })
    });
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
        unparsed: unparsed.transpose()?,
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
/// many as `max_bytes` holds. Functions with nothing to list go before calls
/// do, down to [`QUIET`] of them. Ways are never cut; they are few and short.
fn fit(index: &IndexSummary, value: &mut Trace, most: usize, max_bytes: usize) {
    let total = value.calls.len();
    let tree = value.ways.is_none();
    let mut kept = if tree { total.min(most) } else { total };
    let mut quiet = usize::MAX;
    loop {
        keep(value, kept, quiet);
        if size(&answer(index, Read::Present { value: &*value })) <= max_bytes {
            break;
        }
        let idle = [&value.from, &value.to]
            .into_iter()
            .flatten()
            .map(|end| end.places.len())
            .sum::<usize>();
        match quiet {
            usize::MAX => quiet = idle / 2,
            quiet_now if quiet_now > QUIET => quiet = quiet_now / 2,
            _ if tree && kept > 0 => kept = kept * 3 / 4,
            1.. => quiet /= 2,
            0 => break,
        }
    }
    value.omitted_calls = (total - kept) as u64;
}

/// Functions with nothing to list that are still named when calls are cut.
const QUIET: usize = 8;

/// Drop every call after the first `kept`, all but `quiet` of each end's
/// functions no call names, then the places nothing names. A place whose own
/// calls went is no longer followed.
fn keep(value: &mut Trace, kept: usize, quiet: usize) {
    let dropped = value.calls.split_off(kept.min(value.calls.len()));
    let downwards = value.from.is_some();
    for call in &dropped {
        let near = if downwards { call.from } else { call.to };
        if let Some(place) = value.places.get_mut(near as usize) {
            place.unfollowed = true;
        }
    }
    let mut named = vec![false; value.places.len()];
    let mut name = |place: u32| {
        let slot = named.get_mut(place as usize);
        slot.is_some_and(|named| !std::mem::replace(named, true))
    };
    let calls = value.calls.iter();
    for place in calls.flat_map(|call| [call.from, call.to]) {
        name(place);
    }
    if let Some(TraceWays::None(TraceGap {
        nearest: Some((from, to)),
        ..
    })) = &value.ways
    {
        name(*from);
        name(*to);
    }
    for end in value.from.iter_mut().chain(&mut value.to) {
        let (before, mut left) = (end.places.len(), quiet);
        end.places.retain(|place| {
            let idle = name(*place);
            let stays = !idle || left > 0;
            left = left.saturating_sub(usize::from(idle));
            stays
        });
        end.omitted += count(before - end.places.len());
    }
    renumber(value);
}

/// Drop the places nothing names, and count the rest anew.
fn renumber(value: &mut Trace) {
    let mut named = vec![false; value.places.len()];
    numbers(value, |place| {
        if let Some(named) = named.get_mut(*place as usize) {
            *named = true;
        }
    });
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
    numbers(value, |place| {
        if let Some(moved) = moved.get(*place as usize) {
            *place = *moved;
        }
    });
}

/// Every number in the answer that stands for a place.
fn numbers(value: &mut Trace, mut each: impl FnMut(&mut u32)) {
    for call in &mut value.calls {
        each(&mut call.from);
        each(&mut call.to);
    }
    for end in value.from.iter_mut().chain(&mut value.to) {
        end.places.iter_mut().for_each(&mut each);
    }
    if let Some(TraceWays::None(gap)) = &mut value.ways
        && let Some((from, to)) = &mut gap.nearest
    {
        each(from);
        each(to);
    }
}
