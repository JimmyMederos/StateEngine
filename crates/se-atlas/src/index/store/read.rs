//! Read helpers that present base tables and pending deltas as one index.
//!
//! A posting list is the base `vocab_post` blob with `post_delta` applied
//! (tf 0 removes a file). While a cold build is still publishing, files
//! numbered above the build's watermark are found through `file_tok`, so a
//! reader sees every committed batch before the final postings land.
//!
//! Every multi-statement read runs inside one deferred read transaction, so
//! postings, deltas, the cold watermark and `file_tok` come from a single
//! SQLite snapshot even while the writer compacts or finishes a cold build.
use super::{current_database, open_connection, schema, still_current, varint, words::Words};
use crate::index::Result;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::{cell::OnceCell, path::Path, sync::Arc, time::Instant};

/// Opens retried when a rebuild reaps the epoch between pointer and open.
const OPEN_ATTEMPTS: usize = 3;

/// A read-only connection to the store's current epoch. It never opens a
/// write transaction. A rebuild after `open` leaves it on its old epoch, a
/// consistent but stale view, until it is reopened.
pub struct Reader {
    conn: Connection,
    words: Arc<Words>,
}

/// One consistent view of the store: every read through it sees the same
/// committed state.
pub struct ReadSnapshot<'r> {
    tx: Transaction<'r>,
    words: &'r Words,
    has_deltas: OnceCell<bool>,
    watermark: OnceCell<Option<i64>>,
}

impl Reader {
    /// Open the current epoch of the store named by `path`.
    pub fn open(path: &Path) -> Result<Self> {
        Self::sharing(path, Arc::default())
    }

    /// As [`Self::open`], holding words in memory together with every other
    /// reader given the same `words`.
    pub fn sharing(path: &Path, words: Arc<Words>) -> Result<Self> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let (files, epoch) = current_database(path)?;
            let opened = open_connection(&files.epoch_path(epoch), false).and_then(|conn| {
                schema::configure_reader(&conn)?;
                let _: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
                Ok(conn)
            });
            match opened {
                Ok(conn) => return Ok(Self { conn, words }),
                Err(_) if attempt < OPEN_ATTEMPTS && !still_current(&files, epoch)? => {}
                Err(error) => return Err(error),
            }
        }
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Release cached SQLite page memory on this reader connection.
    pub fn shrink_memory(&self) -> Result<()> {
        super::schema::shrink_memory(&self.conn)
    }

    /// Interrupt this connection's statements once `deadline` passes, so the
    /// failing statement reports `OperationInterrupted`, and cut a lock wait
    /// short of it, so a busy store reports `DatabaseBusy` in time; `None`
    /// restores the reader defaults.
    pub fn interrupt_at(&mut self, deadline: Option<Instant>) -> Result<()> {
        let wait = deadline.map_or(schema::READER_BUSY_TIMEOUT, |deadline| {
            let left = deadline.saturating_duration_since(Instant::now());
            left.min(schema::READER_BUSY_TIMEOUT)
        });
        self.conn.busy_timeout(wait)?;
        Ok(match deadline {
            Some(deadline) => self
                .conn
                .progress_handler(1000, Some(move || Instant::now() >= deadline)),
            None => self.conn.progress_handler(0, None::<fn() -> bool>),
        }?)
    }

    /// Begin a snapshot; it ends when dropped. Only one can be open at a time.
    pub fn snapshot(&self) -> Result<ReadSnapshot<'_>> {
        Ok(ReadSnapshot {
            tx: Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)?,
            words: &self.words,
            has_deltas: OnceCell::new(),
            watermark: OnceCell::new(),
        })
    }

    pub fn token_id(&self, token: &str) -> Result<Option<i64>> {
        token_id(&self.conn, token)
    }

    pub fn read_postings(&self, tok: i64) -> Result<Vec<(i64, u32)>> {
        self.snapshot()?.read_postings(tok)
    }

    pub fn effective_df(&self, tok: i64) -> Result<u64> {
        self.snapshot()?.effective_df(tok)
    }

    pub fn gram_tokens(&self, gram: u32) -> Result<Vec<i64>> {
        self.snapshot()?.gram_tokens(gram)
    }
}

impl ReadSnapshot<'_> {
    pub fn connection(&self) -> &Connection {
        &self.tx
    }

    pub fn token_id(&self, token: &str) -> Result<Option<i64>> {
        token_id(&self.tx, token)
    }

    /// The words containing each of `pieces`, at most `most` for each; `None`
    /// when `late` says so first.
    pub(crate) fn words_holding(
        &self,
        pieces: &[&str],
        most: usize,
        late: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<Vec<i64>>>> {
        self.words.holding(&self.tx, pieces, most, late)
    }

    fn snapshot_state(&self) -> Result<(bool, Option<i64>)> {
        let has_deltas = if let Some(&value) = self.has_deltas.get() {
            value
        } else {
            let value = self
                .tx
                .prepare_cached("SELECT EXISTS(SELECT 1 FROM post_delta)")?
                .query_row([], |row| row.get(0))?;
            let _ = self.has_deltas.set(value);
            value
        };
        let watermark = if let Some(&value) = self.watermark.get() {
            value
        } else {
            let value = cold_watermark(&self.tx)?;
            let _ = self.watermark.set(value);
            value
        };
        Ok((has_deltas, watermark))
    }

    pub fn read_postings(&self, tok: i64) -> Result<Vec<(i64, u32)>> {
        let (has_deltas, watermark) = self.snapshot_state()?;
        postings_at(&self.tx, tok, has_deltas, watermark)
    }

    /// Every file holding any of `toks`, sorted, each with their summed tf.
    pub(crate) fn files_of_any(&self, toks: &[i64]) -> Result<Vec<(i64, u32)>> {
        let (has_deltas, watermark) = self.snapshot_state()?;
        files_of_any_at(&self.tx, toks, has_deltas, watermark)
    }

    pub fn effective_df(&self, tok: i64) -> Result<u64> {
        let (has_deltas, watermark) = self.snapshot_state()?;
        effective_df_at(&self.tx, tok, has_deltas, watermark)
    }

    pub fn gram_tokens(&self, gram: u32) -> Result<Vec<i64>> {
        gram_tokens(&self.tx, i64::from(gram))
    }

    /// Return the first token in `file` within `[prefix, upper_bound)`, if any.
    pub(crate) fn file_token_with_prefix(
        &self,
        file: i64,
        prefix: &str,
        upper_bound: &str,
    ) -> Result<Option<String>> {
        let Some(blob) = self
            .tx
            .prepare_cached("SELECT toks FROM file_tok WHERE file=?1")?
            .query_row([file], |row| row.get::<_, Vec<u8>>(0))
            .optional()?
        else {
            return Ok(None);
        };
        let pairs = varint::decode_pairs(&blob)?;
        if pairs.is_empty() {
            return Ok(None);
        }
        let mut select = self
            .tx
            .prepare_cached("SELECT id, tok FROM vocab WHERE tok >= ?1 AND tok < ?2")?;
        for row in select.query_map(rusqlite::params![prefix, upper_bound], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })? {
            let (tok_id, tok) = row?;
            if pairs.binary_search_by_key(&tok_id, |(id, _)| *id).is_ok() {
                return Ok(Some(tok));
            }
        }
        Ok(None)
    }
}

pub fn token_id(conn: &Connection, token: &str) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached("SELECT id FROM vocab WHERE tok=?1")?
        .query_row([token], |row| row.get(0))
        .optional()?)
}

/// Every `(file, tf)` holding the token, sorted by file. Several statements:
/// call it inside a transaction (as [`ReadSnapshot`] does) for one snapshot.
pub fn read_postings(conn: &Connection, tok: i64) -> Result<Vec<(i64, u32)>> {
    postings_at(conn, tok, true, cold_watermark(conn)?)
}

fn postings_at(
    conn: &Connection,
    tok: i64,
    has_deltas: bool,
    watermark: Option<i64>,
) -> Result<Vec<(i64, u32)>> {
    let base = base_postings(conn, tok)?;
    let mut merged = if has_deltas {
        apply_deltas(base, &deltas(conn, tok)?)
    } else {
        base
    };
    if let Some(after) = watermark {
        merged.retain(|(file, _)| *file <= after);
        merged.extend(unposted(conn, tok, after)?);
        merged.sort_unstable_by_key(|(file, _)| *file);
    }
    Ok(merged)
}

/// As [`read_postings`] for many tokens at once: what is the same for all of
/// them is read once.
fn files_of_any_at(
    conn: &Connection,
    toks: &[i64],
    has_deltas: bool,
    watermark: Option<i64>,
) -> Result<Vec<(i64, u32)>> {
    // File ids are small and dense, so tf is summed in a slot per file.
    let mut tf_of: Vec<u32> = Vec::new();
    for &tok in toks {
        let postings = postings_at(conn, tok, has_deltas, watermark)?;
        for (file, tf) in postings {
            let Ok(file) = usize::try_from(file) else {
                continue;
            };
            if tf_of.len() <= file {
                tf_of.resize(file + 1, 0);
            }
            tf_of[file] = tf_of[file].saturating_add(tf);
        }
    }
    let held = tf_of.into_iter().zip(0i64..).filter(|(tf, _)| *tf > 0);
    Ok(held.map(|(tf, file)| (file, tf)).collect())
}

/// Live document frequency: `vocab.df` adjusted by pending deltas.
pub fn effective_df(conn: &Connection, tok: i64) -> Result<u64> {
    effective_df_at(conn, tok, true, cold_watermark(conn)?)
}

fn effective_df_at(
    conn: &Connection,
    tok: i64,
    has_deltas: bool,
    watermark: Option<i64>,
) -> Result<u64> {
    let pending = has_deltas
        && conn
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM post_delta WHERE tok=?1)")?
            .query_row([tok], |row| row.get(0))?;
    if !pending && watermark.is_none() {
        let df: Option<i64> = conn
            .prepare_cached("SELECT df FROM vocab WHERE id=?1")?
            .query_row([tok], |row| row.get(0))
            .optional()?;
        return Ok(df.unwrap_or(0).max(0) as u64);
    }
    Ok(postings_at(conn, tok, has_deltas, watermark)?.len() as u64)
}

/// Vocab ids of identifier tokens containing the trigram.
pub fn gram_tokens(conn: &Connection, gram: i64) -> Result<Vec<i64>> {
    let mut ids = gram_base(conn, gram)?;
    let mut select = conn.prepare_cached("SELECT tok FROM gram_delta WHERE g=?1")?;
    for id in select.query_map([gram], |row| row.get::<_, i64>(0))? {
        ids.push(id?);
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

pub(crate) fn base_postings(conn: &Connection, tok: i64) -> Result<Vec<(i64, u32)>> {
    let blob: Option<Vec<u8>> = conn
        .prepare_cached("SELECT postings FROM vocab_post WHERE tok=?1")?
        .query_row([tok], |row| row.get(0))
        .optional()?;
    blob.map_or(Ok(Vec::new()), |blob| varint::decode_pairs(&blob))
}

pub(crate) fn gram_base(conn: &Connection, gram: i64) -> Result<Vec<i64>> {
    let blob: Option<Option<Vec<u8>>> = conn
        .prepare_cached("SELECT toks FROM gram WHERE g=?1")?
        .query_row([gram], |row| row.get(0))
        .optional()?;
    blob.flatten()
        .map_or(Ok(Vec::new()), |blob| varint::decode_ids(&blob))
}

fn deltas(conn: &Connection, tok: i64) -> Result<Vec<(i64, i64)>> {
    let mut select =
        conn.prepare_cached("SELECT file, tf FROM post_delta WHERE tok=?1 ORDER BY file")?;
    let rows = select.query_map([tok], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Apply file-sorted deltas to file-sorted base postings.
pub(crate) fn apply_deltas(base: Vec<(i64, u32)>, deltas: &[(i64, i64)]) -> Vec<(i64, u32)> {
    if deltas.is_empty() {
        return base;
    }
    let mut out = Vec::with_capacity(base.len() + deltas.len());
    let mut pending = deltas.iter().peekable();
    let tf = |value: i64| u32::try_from(value).unwrap_or(u32::MAX);
    for (file, base_tf) in base {
        while let Some((delta_file, delta_tf)) = pending.next_if(|(f, _)| *f < file) {
            if *delta_tf > 0 {
                out.push((*delta_file, tf(*delta_tf)));
            }
        }
        match pending.next_if(|(f, _)| *f == file) {
            Some((_, delta_tf)) if *delta_tf > 0 => out.push((file, tf(*delta_tf))),
            Some(_) => {}
            None => out.push((file, base_tf)),
        }
    }
    out.extend(
        pending
            .filter(|(_, delta_tf)| *delta_tf > 0)
            .map(|(file, delta_tf)| (*file, tf(*delta_tf))),
    );
    out
}

/// The cold build's watermark while one is publishing.
fn cold_watermark(conn: &Connection) -> Result<Option<i64>> {
    let state: String = conn
        .prepare_cached("SELECT state_json FROM meta WHERE singleton=1")?
        .query_row([], |row| row.get(0))?;
    let parsed: serde_json::Value = serde_json::from_str(&state)
        .map_err(|_| crate::index::IndexError::Corrupt("meta.state_json is not JSON"))?;
    Ok(parsed
        .get("cold_posted_through")
        .and_then(serde_json::Value::as_i64))
}

fn unposted(conn: &Connection, tok: i64, after: i64) -> Result<Vec<(i64, u32)>> {
    let mut select =
        conn.prepare_cached("SELECT file, toks FROM file_tok WHERE file > ?1 ORDER BY file")?;
    let mut rows = select.query([after])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let file: i64 = row.get(0)?;
        let blob = row
            .get_ref(1)?
            .as_blob()
            .map_err(|_| crate::index::IndexError::Corrupt("file_tok is not a blob"))?;
        let pairs = varint::decode_pairs(blob)?;
        if let Ok(at) = pairs.binary_search_by_key(&tok, |(id, _)| *id) {
            out.push((file, pairs[at].1));
        }
    }
    Ok(out)
}
