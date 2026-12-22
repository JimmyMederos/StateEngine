//! Which files recent commits changed together, kept by the single writer.
//! The stored range always mirrors first parents from `HEAD`: a commit that
//! left it, by a rebase, a branch switch or age, takes its rows with it.
use super::Store;
use crate::index::{IndexError, Result, policy};
use rusqlite::{OptionalExtension, Transaction, params};
use se_types::code::RelativePath;
use std::collections::HashSet;

/// Commits kept, newest first from `HEAD`.
pub const MAX_COMMITS: usize = 1000;
/// Files one commit may touch and still count: past it the commit is a bulk
/// change that ties nothing together. With [`MAX_COMMITS`] it bounds every
/// read of these tables.
pub const MAX_COMMIT_FILES: usize = 40;

/// The files one commit touched; none for a merge or a bulk change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitTouch {
    pub oid: Vec<u8>,
    pub unix_seconds: i64,
    pub files: Vec<String>,
}

/// One pass over recent history, as the writer stores it.
#[derive(Clone, Copy, Debug)]
pub struct HistoryPass<'a> {
    /// The commits in range, newest first.
    pub window: &'a [Vec<u8>],
    /// `window` is the whole range, so commits outside it can go.
    pub whole: bool,
    pub read: &'a [CommitTouch],
    /// Every commit in range has been read.
    pub complete: bool,
}

/// Where the stored range starts and whether all of it was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryHead {
    pub oid: Vec<u8>,
    pub complete: bool,
}

impl Store {
    pub fn history_head(&self) -> Result<Option<HistoryHead>> {
        Ok(self
            .connection()
            .query_row(
                "SELECT oid, complete FROM history_head WHERE singleton=1",
                [],
                |row| {
                    Ok(HistoryHead {
                        oid: row.get(0)?,
                        complete: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// The commits already read.
    pub fn history_commits(&self) -> Result<HashSet<Vec<u8>>> {
        let mut select = self
            .connection()
            .prepare_cached("SELECT oid FROM history_commits")?;
        let rows = select.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Store one pass whole or not at all.
    pub fn record_history(&mut self, pass: HistoryPass<'_>) -> Result<()> {
        let Some(head) = pass.window.first() else {
            return Err(IndexError::Invalid("a history pass starts at a commit"));
        };
        let tx = self.connection_mut().transaction()?;
        if pass.whole {
            keep_only(&tx, pass.window)?;
        }
        for commit in pass.read {
            insert(&tx, commit)?;
        }
        // Only a range still being read can outgrow the bound.
        tx.execute(
            "DELETE FROM history_commits WHERE id IN (
               SELECT id FROM history_commits ORDER BY unix_seconds DESC, id LIMIT -1 OFFSET ?1)",
            [MAX_COMMITS as i64],
        )?;
        tx.execute(
            "DELETE FROM history_paths WHERE NOT EXISTS(
               SELECT 1 FROM history_files f WHERE f.path_id = history_paths.id)",
            [],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO history_head(singleton, oid, complete) VALUES (1, ?1, ?2)",
            params![head, pass.complete],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Forget all history: the folder has no Git commits.
    pub fn clear_history(&mut self) -> Result<()> {
        let tx = self.connection_mut().transaction()?;
        tx.execute_batch(
            "DELETE FROM history_files; DELETE FROM history_paths;
             DELETE FROM history_commits; DELETE FROM history_head;",
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn keep_only(tx: &Transaction<'_>, window: &[Vec<u8>]) -> Result<()> {
    let window: HashSet<&[u8]> = window.iter().map(Vec::as_slice).collect();
    let mut select = tx.prepare("SELECT id, oid FROM history_commits")?;
    let stored = select
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<Vec<(i64, Vec<u8>)>>>()?;
    let mut delete = tx.prepare("DELETE FROM history_commits WHERE id=?1")?;
    for (id, oid) in stored {
        if !window.contains(oid.as_slice()) {
            delete.execute([id])?;
        }
    }
    Ok(())
}

fn insert(tx: &Transaction<'_>, commit: &CommitTouch) -> Result<()> {
    let id: Option<i64> = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO history_commits(oid, unix_seconds) VALUES (?1, ?2) RETURNING id",
        )?
        .query_row(params![commit.oid, commit.unix_seconds], |row| row.get(0))
        .optional()?;
    let Some(id) = id.filter(|_| commit.files.len() <= MAX_COMMIT_FILES) else {
        return Ok(());
    };
    for path in &commit.files {
        // A private file's name is never stored, nor one no answer could name.
        if policy::file_denied(path) || RelativePath::new(path.as_str()).is_err() {
            continue;
        }
        tx.prepare_cached("INSERT OR IGNORE INTO history_paths(path) VALUES (?1)")?
            .execute([path])?;
        tx.prepare_cached(
            "INSERT OR IGNORE INTO history_files(commit_id, path_id)
             SELECT ?1, id FROM history_paths WHERE path=?2",
        )?
        .execute(params![id, path])?;
    }
    Ok(())
}
