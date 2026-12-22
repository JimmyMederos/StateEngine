//! What an impact answer carries beside its verified walk, and fitting both
//! into one byte budget: a history companion never crowds out a caller.
use crate::service::{Root, wire::size};
use se_atlas::{errors::AtlasResult, query::Resolved, render};
use se_core::ops::AtlasImpactOutput;
use se_types::{Read, code::*};
use std::collections::BTreeSet;

/// Companions one answer lists.
const MAX_COMPANIONS: usize = 8;
/// Defining files past which a name has no one place in history.
const MAX_DEFINING: usize = 4;

/// The companions of a target's defining files, or `None` when it names
/// nothing indexed or too many files.
pub(super) fn target(engine: &Root, target: &AtlasTarget) -> AtlasResult<Option<CoChanged>> {
    let files: BTreeSet<String> = match engine.resolve(target)? {
        Resolved::File(file) => BTreeSet::from([file.path]),
        Resolved::Symbols { symbols, capped } if !capped => {
            symbols.into_iter().map(|symbol| symbol.file.path).collect()
        }
        Resolved::Symbols { .. } | Resolved::Refused { .. } | Resolved::NotFound { .. } => {
            return Ok(None);
        }
    };
    if files.len() > MAX_DEFINING {
        return Ok(None);
    }
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    companions(engine, &files).map(Some)
}

/// Every companion of `files`, strongest first; [`fit`] keeps the few an
/// answer has room for and does not already list.
pub(super) fn companions(engine: &Root, files: &[&str]) -> AtlasResult<CoChanged> {
    let found = engine.companions(files)?;
    let mut listed = Vec::with_capacity(found.files.len());
    for companion in found.files {
        listed.push(CoChange {
            path: RelativePath::new(companion.path)?,
            commits: companion.commits,
        });
    }
    Ok(CoChanged {
        files: listed,
        history_commits: found.history,
        history_complete: found.complete,
    })
}

/// Fit a whole impact answer to its budget: `compact` bytes of rendered text
/// when given, else `max` bytes of JSON. Companions and touched symbols keep
/// to a share of it, then the walk's last rows go, then everything else.
pub(super) fn fit(found: &mut AtlasImpactOutput, compact: Option<usize>, max: usize) {
    if let Read::Present { value } = &found.answer.data
        && let Some(co_changed) = &mut found.co_changed
    {
        let rows = value.dependents.iter().chain(&value.tests);
        let listed: BTreeSet<&str> = rows.map(|row| row.pointer.path.as_str()).collect();
        co_changed
            .files
            .retain(|file| !listed.contains(file.path.as_str()));
        co_changed.files.truncate(MAX_COMPANIONS);
    }
    if let Some(max) = compact {
        let head = found.diff.as_ref().map(render::diff_scope);
        let beside = found.co_changed.as_ref();
        let beside = beside.map_or(0, |beside| render::co_changed(beside, max / 8).len());
        let room = max.saturating_sub(head.map_or(0, |head| head.len()) + beside);
        render::fit_impact(&mut found.answer, room);
        return;
    }
    if size(found) <= max {
        return;
    }
    if let Some(co_changed) = &mut found.co_changed {
        while size(co_changed) > max / 8 && co_changed.files.pop().is_some() {}
    }
    if let Some(scope) = &mut found.diff {
        while size(&scope.symbols) > max / 4 && scope.symbols.pop().is_some() {
            scope.more = true;
        }
    }
    trim(found, max);
}

/// Drop the last tests, dependents, then records, then what stands beside
/// them, and last the listed paths, until the whole JSON answer fits `max`
/// bytes. Each dropped row counts as omitted; a dropped path or symbol leaves
/// `more` set. The fewest dropped entries are found by bisection, so the
/// answer is measured a logarithmic number of times however many it holds.
fn trim(found: &mut AtlasImpactOutput, max: usize) {
    let Read::Present { value } = &found.answer.data else {
        return;
    };
    if size(found) <= max {
        return;
    }
    let rows = render::impact_rows(value);
    let trimmed = |count: usize| {
        let mut found = found.clone();
        if let Read::Present { value } = &mut found.answer.data {
            render::drop_impact_rows(value, count.min(rows));
            value.complete = false;
        }
        let mut left = count.saturating_sub(rows);
        if let Some(co_changed) = &mut found.co_changed {
            drop_last(&mut co_changed.files, &mut left);
        }
        if let Some(scope) = &mut found.diff {
            drop_last(&mut scope.edits, &mut left);
            let kept = left;
            drop_last(&mut scope.changed_tests, &mut left);
            drop_last(&mut scope.removed, &mut left);
            drop_last(&mut scope.symbols, &mut left);
            drop_last(&mut scope.paths, &mut left);
            scope.more |= left < kept;
        }
        found
    };
    let beside = found
        .co_changed
        .as_ref()
        .map_or(0, |beside| beside.files.len());
    let scope = found.diff.as_ref().map_or(0, |scope| {
        scope.edits.len()
            + scope.changed_tests.len()
            + scope.removed.len()
            + scope.symbols.len()
            + scope.paths.len()
    });
    let count = render::fewest_dropped(rows + beside + scope, |count| size(&trimmed(count)) <= max);
    *found = trimmed(count);
}

/// Drop up to `left` entries from the end, counting them off it.
fn drop_last<T>(items: &mut Vec<T>, left: &mut usize) {
    let dropped = items.len().min(*left);
    items.truncate(items.len() - dropped);
    *left -= dropped;
}
