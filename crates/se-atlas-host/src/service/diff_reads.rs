//! Reads that relate a working-tree diff to the index: whether it has caught
//! up with an edit, who else edited a file, and what Git history says.
use crate::service::{
    RecentEdit, authorship,
    error::{index_error, sqlite},
    root::Root,
};
use rusqlite::{Connection, OptionalExtension, params};
use se_atlas::{
    index::{
        custody::{GuardedRead, IndexSourceRoot},
        store::Reader,
    },
    query::{
        SymbolRef,
        blocks::{Home, homes},
        cochange::{Companions, companions},
        leftovers::{Leftovers, OldImports, leftovers},
        names::{NameDelta, Texts, changed_names},
        outlines::Outlines,
    },
};
use se_types::{AgentId, Result, code::AuthorHint};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

/// How often a wait for the writer looks again.
const SETTLE_POLL: Duration = Duration::from_millis(15);

impl Root {
    /// The live text of `path`, read whole through custody, once the index
    /// describes exactly that text. `None` when it is not indexed, cannot be
    /// read whole, or the writer has not caught up with it by `deadline`.
    pub(crate) fn settled_text(&self, path: &str, deadline: Instant) -> Result<Option<Vec<u8>>> {
        let Some(source) = self.shared.source() else {
            return Ok(None);
        };
        loop {
            let live = match source.read_guarded_file(path) {
                Ok(GuardedRead::Source(live)) if !live.prefix_only => Some(live.bytes),
                Ok(_) => return Ok(None),
                // It changed while it was read, so the next read is the newer text.
                Err(_) => None,
            };
            let indexed = self.indexed_hash(path)?;
            if let Some(live) = live {
                let hash = blake3::hash(&live);
                if indexed.is_none() || indexed.as_deref() == Some(hash.as_bytes().as_slice()) {
                    return Ok(indexed.map(|_| live));
                }
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(SETTLE_POLL);
        }
    }

    /// Wait until no reported edit is unindexed, or `deadline`.
    pub(crate) fn settle(&self, deadline: Instant) -> Result<()> {
        while !self.shared.dirty()?.is_empty() && Instant::now() < deadline {
            std::thread::sleep(SETTLE_POLL);
        }
        Ok(())
    }

    fn indexed_hash(&self, path: &str) -> Result<Option<Vec<u8>>> {
        self.shared.with_reader(|reader| {
            reader
                .connection()
                .prepare_cached("SELECT hash FROM files WHERE path = ?1 AND hash IS NOT NULL")
                .and_then(|mut select| select.query_row([path], |row| row.get(0)).optional())
                .map_err(|e| sqlite(&e))
        })
    }

    /// What a diff did to the names its files declare, and whether some of
    /// them were not compared.
    pub(crate) fn changed_names(
        &self,
        texts: &[Texts<'_>],
        outlines: &Outlines<'_>,
    ) -> Result<(Vec<NameDelta>, bool)> {
        self.shared.with_reader(|reader| {
            changed_names(reader, texts, outlines).map_err(|e| index_error(&e))
        })
    }

    /// What still says a name the diff took from its file, by `deadline`.
    pub(crate) fn leftovers(
        &self,
        delta: &NameDelta,
        old: &mut OldImports,
        deadline: Instant,
    ) -> Result<Leftovers> {
        self.read_leftovers(|reader, source| leftovers(reader, source, delta, old, deadline))
    }

    /// Which of `symbols` each block that reopens a type belongs to.
    pub(crate) fn block_homes(&self, symbols: &[SymbolRef], capped: bool) -> Result<Vec<Home>> {
        self.shared
            .with_reader(|reader| homes(reader, symbols, capped).map_err(|e| index_error(&e)))
    }

    fn read_leftovers<T: Default>(
        &self,
        read: impl FnOnce(&Reader, &IndexSourceRoot) -> se_atlas::index::Result<T>,
    ) -> Result<T> {
        let Some(source) = self.shared.source() else {
            // Nothing was read, which `complete` false says.
            return Ok(T::default());
        };
        self.shared
            .with_reader(|reader| read(reader, &source).map_err(|e| index_error(&e)))
    }

    /// The innermost function or type in `path` that holds `line`.
    pub(crate) fn enclosing(&self, path: &str, line: u32) -> Result<Option<String>> {
        self.shared.with_reader(|reader| {
            let snapshot = reader.snapshot().map_err(|e| index_error(&e))?;
            super::wire::find::enclosing_name(snapshot.connection(), path, line)
        })
    }

    /// The files edited since `since` (Unix milliseconds), latest first, each
    /// with its latest edit, at most `limit`.
    pub(crate) fn latest_edits(&self, since: i64, limit: usize) -> Result<Vec<LatestEdit>> {
        self.shared
            .with_reader(|reader| latest(reader.connection(), since, limit).map_err(|e| sqlite(&e)))
    }

    /// Files that recent commits changed together with `targets`.
    pub(crate) fn companions(&self, targets: &[&str]) -> Result<Companions> {
        self.shared
            .with_reader(|reader| companions(reader, targets).map_err(|e| index_error(&e)))
    }

    /// The newest witnessed edits of `paths` since `since` (Unix
    /// milliseconds) by anyone but `except`, at most `limit`.
    pub(crate) fn recent_edits(
        &self,
        paths: &BTreeSet<&str>,
        since: i64,
        except: Option<&AgentId>,
        limit: usize,
    ) -> Result<Vec<(String, RecentEdit)>> {
        self.shared.with_reader(|reader| {
            let mut found = Vec::new();
            for path in paths {
                let edits = authorship::recent(reader.connection(), path, since, except)
                    .map_err(|e| sqlite(&e))?;
                found.extend(edits.into_iter().map(|edit| ((*path).to_owned(), edit)));
            }
            found.sort_by(|(a_path, a), (b_path, b)| {
                (b.at_unix_ms, a_path).cmp(&(a.at_unix_ms, b_path))
            });
            found.truncate(limit);
            Ok(found)
        })
    }
}

/// The latest edit of every file changed since `since` (Unix milliseconds),
/// newest first, whoever made it. A rebuild or a checkout edits no one file.
fn latest(conn: &Connection, since: i64, limit: usize) -> rusqlite::Result<Vec<LatestEdit>> {
    let mut select = conn.prepare_cached(
        "SELECT c.path, max(c.generation), g.observed_unix_ms, a.hint_json
         FROM changes c JOIN generations g ON g.generation = c.generation
         LEFT JOIN authors a ON a.generation = c.generation AND a.ordinal = 0
         WHERE c.path IS NOT NULL AND c.bulk_json IS NULL AND g.observed_unix_ms >= ?1
         GROUP BY c.path ORDER BY max(c.generation) DESC LIMIT ?2",
    )?;
    let rows = select.query_map(
        params![since, i64::try_from(limit).unwrap_or(i64::MAX)],
        |row| {
            let author = row
                .get::<_, Option<String>>(3)?
                .map_or(AuthorHint::Unknown, |json| authorship::parse(&json));
            Ok(LatestEdit {
                path: row.get(0)?,
                at_unix_ms: row.get(2)?,
                author,
            })
        },
    )?;
    rows.collect()
}

/// A file's latest edit, and who made it when that was seen.
pub(crate) struct LatestEdit {
    pub(crate) path: String,
    pub(crate) at_unix_ms: i64,
    pub(crate) author: AuthorHint,
}
