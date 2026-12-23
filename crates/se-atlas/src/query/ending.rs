//! Files found by the end of their path: `admission.rs` or `http/admission.rs`.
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
    let mut paths = rows.collect::<rusqlite::Result<Vec<String>>>()?;
    let more = paths.len() > limit;
    paths.truncate(limit);
    Ok((paths, more))
}
