//! Compare discovered files' size and mtime through custody against the store.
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

pub(crate) const LINK_FACTS: (i64, i64) = (-1, -1);
const MAX_STAT_WORKERS: usize = 8;
const STAT_CHUNK: usize = 64;

#[derive(Debug, Default)]
pub(crate) struct Delta {
    pub changed: Vec<String>,
    pub gone: Vec<String>,
    pub failed: Vec<String>,
}

pub(crate) fn changed(
    store: &Store,
    source: &IndexSourceRoot,
    discovered: &Discovery,
) -> Result<Delta> {
    let mut indexed: HashMap<String, (i64, i64)> = store
        .connection()
        .prepare_cached("SELECT path, coalesce(size, -1), coalesce(mtime_ns, -1) FROM files")?
        .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = Delta::default();
    for path in &discovered.links {
        if indexed.remove(path) != Some(LINK_FACTS) {
            out.changed.push(path.clone());
        }
    }
    let work: Vec<_> = discovered
        .files
        .iter()
        .map(|p| (p.as_str(), indexed.remove(p)))
        .collect();
    stat_all(source, &work, &mut out)?;
    out.changed.sort_unstable();
    out.failed.sort_unstable();
    out.gone.extend(indexed.into_keys());
    out.gone.sort_unstable();
    Ok(out)
}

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
            .try_for_each(|c| stat_chunk(source, c, &mut out.changed, &mut out.failed));
    }
    let (next, aborted) = (AtomicUsize::new(0), AtomicBool::new(false));
    let parts = thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| scope.spawn(|| run_worker(source, work, &next, &aborted)))
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(IndexError::Io(std::io::Error::other("stat panic"))))
            })
            .collect::<Vec<_>>()
    });
    for part in parts {
        let (chg, fail) = part?;
        out.changed.extend(chg);
        out.failed.extend(fail);
    }
    Ok(())
}

fn run_worker(
    source: &IndexSourceRoot,
    work: &[(&str, Option<(i64, i64)>)],
    next: &AtomicUsize,
    aborted: &AtomicBool,
) -> Result<(Vec<String>, Vec<String>)> {
    let (mut chg, mut fail) = (Vec::new(), Vec::new());
    while !aborted.load(Ordering::Acquire) {
        let start = next.fetch_add(STAT_CHUNK, Ordering::Relaxed);
        if start >= work.len() {
            break;
        }
        let end = (start + STAT_CHUNK).min(work.len());
        if let Err(err) = stat_chunk(source, &work[start..end], &mut chg, &mut fail) {
            aborted.store(true, Ordering::Release);
            return Err(err);
        }
    }
    Ok((chg, fail))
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
            .and_then(|o| open_facts(source, path, o))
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
                source.check()?;
                failed.push(path.to_owned());
            }
        }
    }
    Ok(())
}

pub(crate) fn under(store: &Store, directory: &str) -> Result<Vec<String>> {
    let mut sel = store
        .connection()
        .prepare_cached("SELECT path FROM files WHERE path > ?1 || '/' AND path < ?1 || '0'")?;
    Ok(sel
        .query_map([directory], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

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
            let rev = file.opened_revision();
            Some((
                i64::try_from(rev.size).unwrap_or(i64::MAX),
                i64::try_from(rev.mtime_unix_nanos).unwrap_or(i64::MAX),
            ))
        }
        GuardedOpen::Refused if source.is_link(path)? => Some(LINK_FACTS),
        GuardedOpen::Absent | GuardedOpen::Denied | GuardedOpen::Refused => None,
    })
}
