//! The files of the tree itself, for a search made while the index does not
//! know them all: nothing is committed yet, a first build is still
//! publishing, or changes were lost. Discovery follows the same custody,
//! policy and ignore rules as indexing, and stops at the search's own
//! deadline.
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    walk::{self, WalkOptions},
};
use crate::search::{
    Budget, Scope,
    rank::Origin,
    scan::{Content, ScanFile},
};
use rusqlite::{Connection, OptionalExtension};
use std::collections::HashMap;

/// How far the index has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Progress {
    /// Nothing is committed and discovery has not finished.
    Cold,
    /// A first build is committing files; those still to come are not known.
    Publishing,
    /// Every file discovery found is in.
    Built,
    /// As built, but discovery could not list part of the tree.
    Partly,
}

pub(crate) fn progress(conn: &Connection) -> Result<Progress> {
    let meta: Option<(i64, Option<i64>)> = conn
        .prepare_cached(
            "SELECT discovery_complete, json_extract(state_json, '$.cold_posted_through')
             FROM meta WHERE singleton=1",
        )?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    let (discovered, watermark) = meta.unwrap_or((0, None));
    let any_file: bool = conn
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM files)")?
        .query_row([], |row| row.get(0))?;
    Ok(if discovered == 0 && !any_file {
        Progress::Cold
    } else if watermark.is_some() {
        Progress::Publishing
    } else if discovered == 0 {
        Progress::Partly
    } else {
        Progress::Built
    })
}

/// The files in `scope`, and whether the walk reached the end of the tree.
/// A file the index does not hold gets an id of its own below zero, and its
/// declarations are read from it.
pub(crate) fn tree(
    root: &IndexSourceRoot,
    walk: &WalkOptions,
    scope: &Scope,
    indexed: &HashMap<String, i64>,
    budget: &Budget,
) -> Result<(Vec<ScanFile>, bool)> {
    let mut options = walk.clone();
    options.deadline = [options.deadline, budget.until()]
        .into_iter()
        .flatten()
        .min();
    let discovery = walk::discover(root, &options)?;
    let found = discovery
        .files
        .into_iter()
        .map(|path| (path, Content::Text));
    let links = discovery
        .links
        .into_iter()
        .map(|path| (path, Content::Link));
    let files = (1i64..)
        .zip(found.chain(links))
        .filter(|(_, (path, _))| scope.may_admit(path))
        .map(|(at, (path, content))| {
            let known = indexed.get(&path).copied();
            ScanFile {
                id: known.unwrap_or(-at),
                origin: Origin::of(&path, 0),
                path,
                live: known.is_none(),
                content,
                size: 0,
            }
        })
        .collect();
    Ok((files, discovery.complete))
}
