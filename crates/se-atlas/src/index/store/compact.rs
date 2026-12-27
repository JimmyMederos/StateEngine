//! Lazy compaction: the single writer folds `post_delta` into `vocab_post`
//! and `vocab.df`, and `gram_delta` into `gram`, a bounded number of tokens
//! per transaction in id order.
use super::{Store, varint};
use crate::index::Result;
use rusqlite::{OptionalExtension, Transaction, params};
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
pub struct CompactPolicy {
    pub max_delta_rows: u64,
    pub idle_after: Duration,
    pub idle_rows: u64,
    pub tokens_per_transaction: usize,
    pub hot_df: i64,
    pub hot_min_deltas: usize,
}

impl Default for CompactPolicy {
    fn default() -> Self {
        Self {
            max_delta_rows: 16_384,
            idle_after: Duration::from_secs(2),
            idle_rows: 2_000,
            tokens_per_transaction: 500,
            hot_df: 500,
            hot_min_deltas: 8,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompactReport {
    pub tokens: usize,
    pub deferred: usize,
    pub grams: usize,
    pub transactions: usize,
}

impl Store {
    pub fn compaction_due(&self, policy: &CompactPolicy, idle: Duration) -> Result<bool> {
        let rows: i64 = self.connection().query_row(
            "SELECT coalesce(sum(d.n), 0) FROM
               (SELECT tok, count(*) AS n FROM post_delta GROUP BY tok) d
               LEFT JOIN vocab v ON v.id = d.tok
             WHERE coalesce(v.df, 0) <= ?1 OR d.n >= ?2",
            params![
                policy.hot_df,
                i64::try_from(policy.hot_min_deltas).unwrap_or(i64::MAX)
            ],
            |row| row.get(0),
        )?;
        let rows = rows.max(0) as u64;
        Ok(rows > policy.max_delta_rows || (idle >= policy.idle_after && rows > policy.idle_rows))
    }

    pub fn compact_deltas(&mut self, policy: &CompactPolicy, force: bool) -> Result<CompactReport> {
        let mut report = CompactReport::default();
        let per_tx = policy.tokens_per_transaction.max(1);
        fold_batches(
            self.connection_mut(),
            "SELECT DISTINCT tok FROM post_delta WHERE tok > ?1 ORDER BY tok LIMIT ?2",
            0,
            per_tx,
            &mut report.transactions,
            |tx, tok| {
                if fold_token(tx, tok, policy, force)? {
                    report.tokens += 1;
                } else {
                    report.deferred += 1;
                }
                Ok(())
            },
        )?;
        fold_batches(
            self.connection_mut(),
            "SELECT DISTINCT g FROM gram_delta WHERE g > ?1 ORDER BY g LIMIT ?2",
            i64::MIN,
            per_tx,
            &mut report.transactions,
            |tx, gram| {
                fold_gram(tx, gram)?;
                report.grams += 1;
                Ok(())
            },
        )?;
        Ok(report)
    }
}

fn fold_batches(
    conn: &mut rusqlite::Connection,
    sql: &str,
    mut cursor: i64,
    limit: usize,
    transactions: &mut usize,
    mut f: impl FnMut(&Transaction<'_>, i64) -> Result<()>,
) -> Result<()> {
    loop {
        let tx = conn.transaction()?;
        let keys: Vec<i64> = tx
            .prepare_cached(sql)?
            .query_map(params![cursor, limit as i64], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let Some(&last) = keys.last() else {
            return Ok(());
        };
        for key in keys {
            f(&tx, key)?;
        }
        tx.commit()?;
        *transactions += 1;
        cursor = last;
    }
}

fn fold_token(tx: &Transaction<'_>, tok: i64, policy: &CompactPolicy, force: bool) -> Result<bool> {
    let deltas = tx
        .prepare_cached("SELECT file, tf FROM post_delta WHERE tok=?1 ORDER BY file")?
        .query_map([tok], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let df: i64 = tx
        .prepare_cached("SELECT df FROM vocab WHERE id=?1")?
        .query_row([tok], |r| r.get(0))
        .optional()?
        .unwrap_or(0);
    if !force && df > policy.hot_df && deltas.len() < policy.hot_min_deltas {
        return Ok(false);
    }
    let merged = super::read::apply_deltas(super::read::base_postings(tx, tok)?, &deltas);
    if merged.is_empty() {
        tx.prepare_cached("DELETE FROM vocab_post WHERE tok=?1")?
            .execute([tok])?;
    } else {
        tx.prepare_cached("INSERT OR REPLACE INTO vocab_post(tok, postings) VALUES (?1, ?2)")?
            .execute(params![tok, varint::encode_pairs(&merged)?])?;
    }
    tx.prepare_cached("UPDATE vocab SET df=?2 WHERE id=?1")?
        .execute(params![tok, merged.len() as i64])?;
    tx.prepare_cached("DELETE FROM post_delta WHERE tok=?1")?
        .execute([tok])?;
    Ok(true)
}

fn fold_gram(tx: &Transaction<'_>, gram: i64) -> Result<()> {
    let mut ids = super::read::gram_base(tx, gram)?;
    let mut select = tx.prepare_cached("SELECT tok FROM gram_delta WHERE g=?1")?;
    for id in select.query_map([gram], |r| r.get::<_, i64>(0))? {
        ids.push(id?);
    }
    ids.sort_unstable();
    ids.dedup();
    tx.prepare_cached("INSERT OR REPLACE INTO gram(g, toks) VALUES (?1, ?2)")?
        .execute(params![gram, varint::encode_ids(&ids)?])?;
    tx.prepare_cached("DELETE FROM gram_delta WHERE g=?1")?
        .execute([gram])?;
    Ok(())
}
