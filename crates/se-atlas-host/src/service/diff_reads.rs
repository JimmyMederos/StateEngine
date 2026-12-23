//! Reads that relate a working-tree diff to the index: whether it has caught
//! up with an edit, who else edited a file, and what Git history says.
use crate::service::{
    RecentEdit, authorship,
    error::{index_error, sqlite},
    root::Root,
};
use rusqlite::OptionalExtension;
use se_atlas::{
    index::{
        custody::{GuardedRead, IndexSourceRoot},
        store::Reader,
    },
    query::{
        SymbolRef,
        blocks::{Home, homes},
        cochange::{Companions, companions},
        leftovers::{Leftovers, Mentions, file_leftovers, leftovers, mentions},
        names::{NameDelta, Texts, changed_names},
        outlines::Outlines,
    },
};
use se_types::{AgentId, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

/// How long finding the types that `impl` blocks belong to may take.
const HOME_WORK: Duration = Duration::from_millis(150);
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
    pub(crate) fn leftovers(&self, delta: &NameDelta, deadline: Instant) -> Result<Leftovers> {
        self.read_leftovers(|reader, source| leftovers(reader, source, delta, deadline))
    }

    /// What still names a file that is gone from `path`, by `deadline`.
    pub(crate) fn file_leftovers(&self, path: &str, deadline: Instant) -> Result<Leftovers> {
        self.read_leftovers(|reader, source| file_leftovers(reader, source, path, deadline))
    }

    /// How many lines besides the `known` ones say a name that `delta`
    /// declares differently at `line`, counted until `deadline`.
    pub(crate) fn mentions(
        &self,
        delta: &NameDelta,
        line: u32,
        known: &BTreeMap<String, BTreeSet<u32>>,
        deadline: Instant,
    ) -> Result<Mentions> {
        self.read_leftovers(|reader, source| mentions(reader, source, delta, line, known, deadline))
    }

    /// Which of `symbols` each block that reopens a type belongs to.
    pub(crate) fn block_homes(&self, symbols: &[SymbolRef], capped: bool) -> Result<Vec<Home>> {
        self.shared.with_reader(|reader| {
            let deadline = Instant::now() + HOME_WORK;
            homes(reader, symbols, capped, deadline).map_err(|e| index_error(&e))
        })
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
