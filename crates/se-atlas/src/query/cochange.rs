//! Files that recent commits changed together with a target. This is a habit
//! read from Git, never a dependency and never a covering test, so it stays
//! apart from every verified section.
use crate::index::{Result, store::Reader};
use rusqlite::{OptionalExtension, params};
use std::collections::{BTreeMap, HashSet};

/// Shared commits it takes to call two files companions.
pub const MIN_COMMITS: u32 = 2;
/// Seconds after which a shared commit counts half as much.
const HALF_LIFE: f64 = 90.0 * 86_400.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Companion {
    pub path: String,
    /// Commits that touched it and a target.
    pub commits: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Companions {
    /// Strongest first, with ties by path.
    pub files: Vec<Companion>,
    /// Commits the counts come from, merges and bulk changes left out.
    pub history: u32,
    /// Every commit in range has been read.
    pub complete: bool,
}

/// Indexed files at least [`MIN_COMMITS`] commits changed together with any of
/// `targets`, recent commits weighing more. The writer's bounds on commits
/// and files per commit bound this read too.
pub fn companions(reader: &Reader, targets: &[&str]) -> Result<Companions> {
    let snapshot = reader.snapshot()?;
    let conn = snapshot.connection();
    let complete: Option<bool> = conn
        .prepare_cached("SELECT complete FROM history_head WHERE singleton=1")?
        .query_row([], |row| row.get(0))
        .optional()?;
    let Some(complete) = complete else {
        return Ok(Companions::default());
    };
    let (history, newest): (u32, Option<i64>) = conn
        .prepare_cached(
            "SELECT count(*), max(unix_seconds) FROM history_commits c
             WHERE EXISTS(SELECT 1 FROM history_files f WHERE f.commit_id = c.id)",
        )?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    let mut touching = conn.prepare_cached(
        "SELECT c.id, c.unix_seconds FROM history_paths p
         JOIN history_files t ON t.path_id = p.id JOIN history_commits c ON c.id = t.commit_id
         WHERE p.path = ?1",
    )?;
    let mut commits: BTreeMap<i64, i64> = BTreeMap::new();
    for target in targets {
        for row in touching.query_map([target], |row| Ok((row.get(0)?, row.get(1)?)))? {
            let (id, at) = row?;
            commits.insert(id, at);
        }
    }
    let targets: HashSet<&str> = targets.iter().copied().collect();
    // Only indexed paths join, so a deleted or private file is never named.
    let mut beside = conn.prepare_cached(
        "SELECT f.path FROM history_files t JOIN history_paths p ON p.id = t.path_id
         JOIN files f ON f.path = p.path WHERE t.commit_id = ?1",
    )?;
    let mut found: BTreeMap<String, (u32, f64)> = BTreeMap::new();
    for (id, at) in commits {
        let age = newest.unwrap_or(at).saturating_sub(at).max(0) as f64;
        let weight = (-age / HALF_LIFE).exp2();
        for path in beside.query_map(params![id], |row| row.get::<_, String>(0))? {
            let path = path?;
            if !targets.contains(path.as_str()) {
                let (count, score) = found.entry(path).or_default();
                *count += 1;
                *score += weight;
            }
        }
    }
    let mut ranked: Vec<(f64, Companion)> = found
        .into_iter()
        .filter(|(_, (commits, _))| *commits >= MIN_COMMITS)
        .map(|(path, (commits, score))| (score, Companion { path, commits }))
        .collect();
    // Stable, so equal scores keep their order by path.
    ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
    Ok(Companions {
        files: ranked.into_iter().map(|(_, companion)| companion).collect(),
        history,
        complete,
    })
}
