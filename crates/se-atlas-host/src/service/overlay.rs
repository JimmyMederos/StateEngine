//! The query-time freshness check for `find`.
//!
//! Paths the watcher reported but the writer has not committed go into the
//! search itself, which reads their lines and declarations from the files
//! instead of the index. What the watcher has not reported yet is caught
//! here: the top [`MAX_STAT_FILES`] files of an answer are checked against
//! the index by size and modification time, and by content hash when the file
//! changed within the last two seconds, inside coarse timestamp granularity.
use crate::service::reconcile;
use rusqlite::{Connection, OptionalExtension};
use se_atlas::index::custody::{GuardedRead, IndexSourceRoot};

/// Answer files whose stats are checked against the index.
pub const MAX_STAT_FILES: usize = 25;
/// Changes this recent may share a timestamp with the indexed version.
const COARSE_MTIME_NS: i128 = 2_000_000_000;

/// Files among `paths` whose indexed version is no longer what is on disk.
pub(crate) fn stale_files(
    conn: &Connection,
    source: &IndexSourceRoot,
    paths: &[String],
    now_ns: i128,
) -> Vec<String> {
    let mut out = Vec::new();
    for path in paths.iter().take(MAX_STAT_FILES) {
        let indexed: Option<(i64, i64, Vec<u8>)> = conn
            .prepare_cached(
                "SELECT coalesce(size, -1), coalesce(mtime_ns, -1), hash FROM files WHERE path=?1",
            )
            .and_then(|mut select| {
                select
                    .query_row([path], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                    .optional()
            })
            .ok()
            .flatten();
        let Some((size, mtime, hash)) = indexed else {
            continue;
        };
        let stale = match reconcile::stat(source, path) {
            Ok(Some(facts)) if facts != (size, mtime) => true,
            Ok(Some(_)) if now_ns - i128::from(mtime) <= COARSE_MTIME_NS => {
                content_differs(source, path, &hash)
            }
            Ok(Some(_)) => false,
            // Gone, refused or unreadable: the indexed rows cannot be confirmed.
            Ok(None) | Err(_) => true,
        };
        if stale {
            out.push(path.clone());
        }
    }
    out
}

fn content_differs(source: &IndexSourceRoot, path: &str, hash: &[u8]) -> bool {
    match source.read_guarded_file(path) {
        Ok(GuardedRead::Source(file)) => blake3::hash(&file.bytes).as_bytes().as_slice() != hash,
        _ => true,
    }
}
