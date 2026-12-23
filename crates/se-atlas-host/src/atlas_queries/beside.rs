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
/// when given, else `max` bytes of JSON. Either way companions go before any
/// row of the walk does.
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
        let (diff, beside) = (found.diff.as_ref(), found.co_changed.as_mut());
        render::fit_report(&mut found.answer, diff, beside, max);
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
        let all = uses(scope);
        let names = |count: usize| {
            let mut scope = scope.clone();
            drop_uses(&mut scope, count);
            scope
        };
        let count = render::fewest_dropped(all, |count| size(&names(count).names) <= max / 2);
        drop_uses(scope, count);
    }
    trim(found, max);
}

/// Drop the last companions and other agents' edits, then tests, dependents
/// and records, then the uses of changed names, then what the diff changed,
/// and last its paths, until the
/// whole JSON answer fits `max` bytes. Each dropped row counts as omitted; a
/// dropped path or symbol leaves `more` set. The fewest dropped entries are found by bisection, so the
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
        let mut left = count;
        if let Some(co_changed) = &mut found.co_changed {
            drop_last(&mut co_changed.files, &mut left);
        }
        if let Some(scope) = &mut found.diff {
            drop_last(&mut scope.edits, &mut left);
        }
        if let Read::Present { value } = &mut found.answer.data
            && left > 0
        {
            render::drop_impact_rows(value, left);
            value.complete = false;
            left = left.saturating_sub(rows);
        }
        if let Some(scope) = &mut found.diff {
            let kept = left;
            drop_last(&mut scope.changed_tests, &mut left);
            let dropped = uses(scope).min(left);
            drop_uses(scope, dropped);
            left -= dropped;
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
            + uses(scope)
            + scope.removed.len()
            + scope.symbols.len()
            + scope.paths.len()
    });
    let count = render::fewest_dropped(rows + beside + scope, |count| size(&trimmed(count)) <= max);
    *found = trimmed(count);
}

/// Every listed use of a changed name, and the name itself.
fn uses(scope: &DiffScope) -> usize {
    let names = scope.names.iter();
    names.map(|name| name.uses.len() + 1).sum()
}

/// Drop the last `count` of [`uses`]: the last name's uses, then the name.
/// Its totals still count a dropped use, and `more_names` a dropped name.
fn drop_uses(scope: &mut DiffScope, mut count: usize) {
    while count > 0
        && let Some(name) = scope.names.last_mut()
    {
        let dropped = name.uses.len().min(count);
        name.uses.truncate(name.uses.len() - dropped);
        count -= dropped;
        if count > 0 {
            scope.names.pop();
            scope.more_names = true;
            count -= 1;
        }
    }
}

/// Drop up to `left` entries from the end, counting them off it.
fn drop_last<T>(items: &mut Vec<T>, left: &mut usize) {
    let dropped = items.len().min(*left);
    items.truncate(items.len() - dropped);
    *left -= dropped;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::wire::answer;

    fn row(path: String) -> se_types::Result<Dependent> {
        Ok(Dependent {
            pointer: CodePointer {
                file: FileId([1; 16]),
                path: RelativePath::new(path)?,
                span: None,
                content_hash: None,
                freshness: SnapshotFreshness::Current,
            },
            symbol: None,
            hops: Vec::new(),
            file_hops: Vec::new(),
            definition: None,
            relation: None,
        })
    }

    fn whole() -> se_types::Result<AtlasImpactOutput> {
        let index = IndexSummary {
            project: "prj_01890000-0000-7000-8000-000000000001".parse()?,
            root: "aroot_01890000-0000-7000-8000-000000000002".parse()?,
            memory: None,
            worktree: None,
            epoch: None,
            generation: None,
            state: IndexState::Current,
            coverage: se_types::code::Coverage::default(),
        };
        let rows = |stem: &'static str| (0..6).map(move |n| row(format!("{stem}_{n}.rs")));
        let impact = Impact {
            dependents: rows("src/caller").collect::<se_types::Result<_>>()?,
            tests: rows("tests/check").collect::<se_types::Result<_>>()?,
            records: Vec::new(),
            omitted_frontier: 0,
            frontier_count_complete: true,
            next: None,
            complete: true,
        };
        let companion = |n: u32| {
            Ok(CoChange {
                path: RelativePath::new(format!("docs/{n}.md"))?,
                commits: 9,
            })
        };
        let edit = |n: u32| {
            Ok(RecentEditor {
                path: RelativePath::new(format!("src/{n}.rs"))?,
                agent: "ag_01890000-0000-7000-8000-000000000003".parse()?,
                name: "rhea".into(),
                observed_unix_ms: 1,
            })
        };
        Ok(AtlasImpactOutput {
            answer: answer(&index, Read::Present { value: impact }),
            diff: Some(DiffScope {
                base: "HEAD".into(),
                paths: vec![RelativePath::new("src/lib.rs")?],
                edits: (0..3).map(edit).collect::<se_types::Result<_>>()?,
                ..DiffScope::default()
            }),
            co_changed: Some(CoChanged {
                files: (0..8).map(companion).collect::<se_types::Result<_>>()?,
                history_commits: 20,
                history_complete: true,
            }),
        })
    }

    /// At every budget from the whole answer down to nothing left to drop.
    #[test]
    fn json_loses_companions_then_edits_before_any_row_of_the_walk() -> se_types::Result<()> {
        let whole = whole()?;
        let (mut only_beside, mut rows_too) = (0, 0);
        for max in (1024..=size(&whole)).rev() {
            let mut found = whole.clone();
            fit(&mut found, None, max);
            let Read::Present { value } = &found.answer.data else {
                return Err(se_types::SeError::invalid("test impact", "Present"));
            };
            let rows = render::impact_rows(value);
            let companions = found.co_changed.as_ref().map_or(0, |c| c.files.len());
            let scope = found.diff.as_ref();
            let edits = scope.map_or(0, |scope| scope.edits.len());
            assert_eq!(value.complete, rows == 12, "{max}: {found:?}");
            assert_eq!(value.omitted_frontier, 12 - rows as u64, "{max}");
            if rows < 12 {
                rows_too += 1;
                assert_eq!((companions, edits), (0, 0), "{max}: {found:?}");
            } else if edits < 3 {
                assert_eq!(companions, 0, "{max}: {found:?}");
            } else if companions < 8 {
                only_beside += 1;
            }
            assert!(size(&found) <= max, "{} of {max}", size(&found));
            assert_eq!(scope.map(|scope| scope.paths.len()), Some(1), "{max}");
        }
        assert!(only_beside > 0 && rows_too > 0);
        Ok(())
    }
}
