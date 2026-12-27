//! Find what changed while nothing was watching: compare each discovered
//! file's size and modification time, read through custody without reading
//! its bytes, against what the store last indexed. New, changed and vanished
//! paths come back; the writer re-indexes only those.
use se_atlas::index::{
    IndexError, Result,
    custody::{GuardedOpen, IndexSourceRoot},
    store::Store,
    walk::Discovery,
};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    thread,
};

/// The size and time read back for a link, which the store keeps without
/// either: only its name counts.
pub(crate) const LINK_FACTS: (i64, i64) = (-1, -1);
const MAX_STAT_WORKERS: usize = 8;
const STAT_CHUNK: usize = 64;

/// What a stat walk found against the store.
#[derive(Debug, Default)]
pub(crate) struct Delta {
    /// New or changed discovered files to read again, sorted.
    pub changed: Vec<String>,
    /// Indexed files discovery no longer lists (deleted, ignored or denied),
    /// to remove rather than read again, sorted.
    pub gone: Vec<String>,
    /// Discovered files whose stats could not be read (a sharing violation,
    /// no permission); each is retried later, and the root is partial.
    pub failed: Vec<String>,
}

/// Compare discovered files with what the store last indexed. One file that
/// cannot be examined is recorded, never fatal to the whole root.
pub(crate) fn changed(
    store: &Store,
    source: &IndexSourceRoot,
    discovered: &Discovery,
) -> Result<Delta> {
    let mut indexed: HashMap<String, (i64, i64)> = HashMap::new();
    {
        let mut select = store
            .connection()
            .prepare_cached("SELECT path, coalesce(size, -1), coalesce(mtime_ns, -1) FROM files")?;
        let rows = select.query_map([], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))))?;
        for row in rows {
            let (path, facts) = row?;
            indexed.insert(path, facts);
        }
    }
    let mut out = Delta::default();
    for path in &discovered.links {
        if indexed.remove(path) != Some(LINK_FACTS) {
            out.changed.push(path.clone());
        }
    }
    let work: Vec<(&str, Option<(i64, i64)>)> = discovered
        .files
        .iter()
        .map(|path| (path.as_str(), indexed.remove(path)))
        .collect();
    stat_all(source, &work, &mut out)?;
    out.changed.sort_unstable();
    out.failed.sort_unstable();
    out.gone.extend(indexed.into_keys());
    out.gone.sort_unstable();
    Ok(out)
}

/// Stat discovered files in bounded parallel chunks while preserving root custody checks.
fn stat_all(
    source: &IndexSourceRoot,
    work: &[(&str, Option<(i64, i64)>)],
    out: &mut Delta,
) -> Result<()> {
    let workers = if work.len() < STAT_CHUNK {
        1
    } else {
        thread::available_parallelism()
            .map_or(4, |n| n.get())
            .min(MAX_STAT_WORKERS)
            .min(work.len().div_ceil(STAT_CHUNK))
    };
    if workers <= 1 {
        return work
            .chunks(STAT_CHUNK)
            .try_for_each(|chunk| stat_chunk(source, chunk, &mut out.changed, &mut out.failed));
    }
    let next = AtomicUsize::new(0);
    let aborted = AtomicBool::new(false);
    let parts = thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| scope.spawn(|| run_worker(source, work, &next, &aborted)))
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err(IndexError::Io(std::io::Error::other("stat panic"))))
            })
            .collect::<Vec<_>>()
    });
    for part in parts {
        let (changed, failed) = part?;
        out.changed.extend(changed);
        out.failed.extend(failed);
    }
    Ok(())
}

fn run_worker(
    source: &IndexSourceRoot,
    work: &[(&str, Option<(i64, i64)>)],
    next: &AtomicUsize,
    aborted: &AtomicBool,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut changed = Vec::new();
    let mut failed = Vec::new();
    while !aborted.load(Ordering::Acquire) {
        let start = next.fetch_add(STAT_CHUNK, Ordering::Relaxed);
        if start >= work.len() {
            break;
        }
        let end = (start + STAT_CHUNK).min(work.len());
        if let Err(error) = stat_chunk(source, &work[start..end], &mut changed, &mut failed) {
            aborted.store(true, Ordering::Release);
            return Err(error);
        }
    }
    Ok((changed, failed))
}

fn stat_chunk(
    source: &IndexSourceRoot,
    chunk: &[(&str, Option<(i64, i64)>)],
    changed: &mut Vec<String>,
    failed: &mut Vec<String>,
) -> Result<()> {
    let mut local = Vec::new();
    let mut reads = source.begin_reads()?;
    let fast_ok = chunk.iter().all(|&(path, known)| {
        reads
            .open(path)
            .map_err(IndexError::from)
            .and_then(|opened| open_facts(source, path, opened))
            .is_ok_and(|facts| {
                if known.is_none() || facts != known {
                    local.push(path.to_owned());
                }
                true
            })
    });
    if fast_ok && reads.finish().is_ok() {
        changed.extend(local);
        return Ok(());
    }
    source.check()?;
    for &(path, known) in chunk {
        match stat(source, path) {
            Ok(facts) if known.is_some() && facts == known => {}
            Ok(_) => changed.push(path.to_owned()),
            Err(_) => {
                // A replaced root is not one unreadable file.
                source.check()?;
                failed.push(path.to_owned());
            }
        }
    }
    Ok(())
}

/// Indexed files below `directory`. A watcher that cannot tell a removed
/// directory from a removed file reports the name alone; its files go too.
pub(crate) fn under(store: &Store, directory: &str) -> Result<Vec<String>> {
    // '0' sorts right after '/', so this range is exactly `directory/...`.
    let mut select = store
        .connection()
        .prepare_cached("SELECT path FROM files WHERE path > ?1 || '/' AND path < ?1 || '0'")?;
    let rows = select.query_map([directory], |row| row.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Size and modification time as the store records them, `None` when the
/// name no longer denotes a readable regular file or a link.
pub(crate) fn stat(source: &IndexSourceRoot, path: &str) -> Result<Option<(i64, i64)>> {
    open_facts(source, path, source.open_guarded_file(path)?)
}

fn open_facts(
    source: &IndexSourceRoot,
    path: &str,
    opened: GuardedOpen<'_>,
) -> Result<Option<(i64, i64)>> {
    Ok(match opened {
        GuardedOpen::File(file) => {
            let revision = file.opened_revision();
            Some((
                i64::try_from(revision.size).unwrap_or(i64::MAX),
                i64::try_from(revision.mtime_unix_nanos).unwrap_or(i64::MAX),
            ))
        }
        GuardedOpen::Refused if source.is_link(path)? => Some(LINK_FACTS),
        GuardedOpen::Absent | GuardedOpen::Denied | GuardedOpen::Refused => None,
    })
}
