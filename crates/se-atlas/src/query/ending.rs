//! Files found by the end of their path, `admission.rs` or
//! `http/admission.rs`, or by the folder they are in.
use super::target::normalize;
use crate::index::{Result, store::Reader};
use rusqlite::params;

/// Indexed paths that end in `ending` at a folder boundary, shortest first,
/// and whether there are more than `limit`.
pub fn paths_ending(reader: &Reader, ending: &str, limit: usize) -> Result<(Vec<String>, bool)> {
    let ending = normalize(ending);
    let ending = ending.trim_start_matches('/');
    if ending.is_empty() {
        return Ok((Vec::new(), false));
    }
    let snapshot = reader.snapshot()?;
    let mut select = snapshot.connection().prepare_cached(
        "SELECT path FROM files WHERE path = ?1 OR substr(path, -length(?2)) = ?2
         ORDER BY length(path), path LIMIT ?3",
    )?;
    let most = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
    let rows = select.query_map(params![ending, format!("/{ending}"), most], |row| {
        row.get(0)
    })?;
    Ok(first(rows.collect::<rusqlite::Result<_>>()?, limit))
}

/// Indexed paths inside `folder`, in order, and whether there are more than
/// `limit`.
pub fn paths_inside(reader: &Reader, folder: &str, limit: usize) -> Result<(Vec<String>, bool)> {
    let folder = normalize(folder);
    if folder.is_empty() {
        return Ok((Vec::new(), false));
    }
    let snapshot = reader.snapshot()?;
    // `0` is the character after `/`.
    let mut select = snapshot.connection().prepare_cached(
        "SELECT path FROM files WHERE path > ?1 AND path < ?2 ORDER BY path LIMIT ?3",
    )?;
    let most = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
    let bounds = params![format!("{folder}/"), format!("{folder}0"), most];
    let rows = select.query_map(bounds, |row| row.get(0))?;
    Ok(first(rows.collect::<rusqlite::Result<_>>()?, limit))
}

fn first(mut paths: Vec<String>, limit: usize) -> (Vec<String>, bool) {
    let more = paths.len() > limit;
    paths.truncate(limit);
    (paths, more)
}
