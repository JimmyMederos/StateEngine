//! What an agent that comes back should know first: the files the working tree
//! has changed since the last commit, the lines a half-done rename left behind,
//! and what else was edited meanwhile.
use super::{names, touched};
use crate::service::{LatestEdit, Root};
use se_atlas::{
    errors::AtlasResult,
    index::{extract::is_module_source, store::now_unix_ms},
    query::outlines::Outlines,
};
use se_core::ops::IMPACT_DIFF_PATHS;
use se_types::{AgentId, code::*};
use std::{
    collections::{BTreeSet, HashMap},
    time::{Duration, Instant},
};

/// Files of either kind, and leftover lines, listed at most.
const LISTED: usize = 6;
/// Changed files Git names, and edits the index does, read at most.
const READ: usize = 1024;
/// How long ago an edit still counts as recent.
const RECENT: Duration = Duration::from_secs(24 * 60 * 60);
/// How long to wait for the index to catch up with an edit just made.
const SETTLE: Duration = Duration::from_millis(60);

/// The open work of `viewer`'s checkout, empty when all of it is committed; an
/// error when Git cannot say by `deadline`, never an empty answer.
pub fn open_work(
    engine: &Root,
    viewer: Option<&AgentId>,
    deadline: Instant,
) -> AtlasResult<OpenWork> {
    let root = &engine.spec().source;
    let changed = se_repository::changed_paths(root, "HEAD", READ, deadline);
    let changed = changed
        .and_then(|found| found.ok_or_else(|| "not in time".into()))
        .map_err(|reason| se_core::scope::unreadable("uncommitted changes", &reason))?;
    let now = now_unix_ms();
    let recent = i64::try_from(RECENT.as_millis()).unwrap_or(i64::MAX);
    let since = now.saturating_sub(recent);
    let excluded = engine.excludes_paths(changed.paths.iter().map(String::as_str));
    let visible: Vec<&str> = changed
        .paths
        .iter()
        .zip(excluded)
        .filter_map(|(path, skip)| (!skip).then_some(path.as_str()))
        .collect();
    // The latest edited first; those the index saw no edit of come last.
    let ranked = |edits: &[LatestEdit]| {
        let order: HashMap<&str, usize> = (0..).zip(edits).map(|(at, e)| (&*e.path, at)).collect();
        let mut paths: Vec<&str> = visible.clone();
        paths.sort_by_key(|path| order.get(path).copied().unwrap_or(usize::MAX));
        paths
    };
    let listed: Vec<RelativePath> = ranked(&engine.latest_edits(since, READ)?)
        .into_iter()
        .filter_map(|path| RelativePath::new(path.to_owned()).ok())
        .take(IMPACT_DIFF_PATHS)
        .collect();
    let settled = deadline.min(Instant::now() + SETTLE);
    let live_read = touched::live(engine, &changed, &listed, settled)?;
    let live_incomplete = live_read.incomplete;
    // Asked again: the edits just waited for are the latest.
    let raw_edits = engine.latest_edits(since, READ)?;
    let edits_truncated = raw_edits.len() >= READ;
    let edit_excluded = engine.excludes_paths(raw_edits.iter().map(|edit| edit.path.as_str()));
    let edits: Vec<LatestEdit> = raw_edits
        .into_iter()
        .zip(edit_excluded)
        .filter_map(|(edit, skip)| (!skip).then_some(edit))
        .collect();
    let paths = ranked(&edits);
    let file = |path: &str, edit: Option<&LatestEdit>| EditedFile {
        path: path.to_owned(),
        by: edit
            .and_then(|edit| edit.author.agent())
            .map(|(agent, name)| {
                let own = viewer == Some(agent);
                if own { "you".into() } else { name.to_owned() }
            }),
        minutes_ago: edit.map(|edit| now.abs_diff(edit.at_unix_ms) / 60_000),
    };
    let uncommitted = paths.iter().take(LISTED);
    let uncommitted: Vec<EditedFile> = uncommitted
        .map(|path| file(path, edits.iter().find(|edit| edit.path == *path)))
        .collect();
    let open: BTreeSet<&str> = paths.iter().copied().collect();
    let beside = || edits.iter().filter(|edit| !open.contains(&*edit.path));
    let also_edited: Vec<EditedFile> = beside()
        .take(LISTED)
        .map(|edit| file(&edit.path, Some(edit)))
        .collect();
    let texts = touched::compared(&changed, &listed, &live_read.texts);
    let outlines = Outlines::read(&texts);
    let names = names::names(engine, &texts, &outlines, deadline)?;
    let left = names.found.iter().flat_map(|name| {
        let code = |one: &&NameUse| one.place == UsePlace::Code;
        name.uses.iter().filter(code).map(|one| LeftoverLine {
            name: name.name.clone(),
            now: match &name.change {
                NameChange::Renamed { to, .. } => Some(to.clone()),
                NameChange::Removed | NameChange::Moved { .. } => None,
            },
            path: one.path.as_str().to_owned(),
            line: one.line,
        })
    });
    let leftovers: Vec<LeftoverLine> = left.take(LISTED).collect();
    let lines: u64 = names.found.iter().map(|n| u64::from(n.code.lines)).sum();
    // A source file whose text the index does not have yet, or that has no
    // whole outline, may have lost names nobody looked for.
    let read: BTreeSet<&str> = texts.iter().map(|text| text.path).collect();
    let unread = |path: &str| is_module_source(path) && !read.contains(path);
    let compared = !listed.iter().any(|path| unread(path.as_str())) && outlines.cover(&texts);
    let known = !changed.more
        && !live_incomplete
        && compared
        && !edits_truncated
        && listed.len() == paths.len()
        && !names.more
        && names.found.iter().all(|name| name.complete);
    let rows = paths.len() + beside().count() - uncommitted.len() - also_edited.len();
    Ok(OpenWork {
        changed: (!changed.more).then_some(paths.len() as u64),
        more: known.then(|| rows as u64 + lines.saturating_sub(leftovers.len() as u64)),
        uncommitted,
        leftovers,
        also_edited,
    })
}
