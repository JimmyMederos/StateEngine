//! Reads that relate a working-tree diff to the index: whether it has caught
//! up with an edit, who else edited a file, and what Git history says.
use crate::service::{
    RecentEdit, authorship,
    error::{index_error, sqlite},
    ignores::Ignores,
    root::{Root, Shared},
    wire::find::report,
};
use rusqlite::{Connection, OptionalExtension, params};
use se_atlas::{
    index::{
        custody::{GuardedRead, IndexSourceRoot},
        policy::file_denied,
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

const SETTLE_POLL: Duration = Duration::from_millis(15);
pub(crate) const MAX_SETTLED_TOTAL_BYTES: usize = 16 * 1024 * 1024;

pub(crate) struct SettledTexts {
    pub texts: Vec<Option<Vec<u8>>>,
    pub incomplete: bool,
}

enum Seen {
    Known(Vec<u8>),
    Behind,
    Unlisted,
    Never,
}

impl Shared {
    pub(crate) fn settled_texts(&self, paths: &[&str], deadline: Instant) -> Result<SettledTexts> {
        self.settled_texts_capped(paths, deadline, MAX_SETTLED_TOTAL_BYTES)
    }

    pub(crate) fn settled_texts_capped(
        &self,
        paths: &[&str],
        deadline: Instant,
        max_total_bytes: usize,
    ) -> Result<SettledTexts> {
        let mut texts = vec![None; paths.len()];
        let Some(source) = self.source() else {
            return Ok(SettledTexts {
                texts,
                incomplete: !paths.is_empty(),
            });
        };
        let mut ignores = Ignores::default();
        let mut waiting: Vec<usize> = paths
            .iter()
            .enumerate()
            .filter(|(_, path)| !file_denied(path) && !ignores.ignored(&source, path))
            .map(|(at, _)| at)
            .collect();
        let mut handed = false;
        let mut total_bytes = 0usize;
        let mut incomplete = false;
        loop {
            let mut behind = Vec::new();
            for at in waiting {
                if Instant::now() >= deadline {
                    incomplete = true;
                    break;
                }
                let path = paths[at];
                // Asked first: what the writer is done with, the index has.
                let pending = !handed || self.dirty()?.holds(path);
                match self.seen(&source, path)? {
                    Seen::Known(text) => {
                        if total_bytes.saturating_add(text.len()) <= max_total_bytes {
                            total_bytes += text.len();
                            texts[at] = Some(text);
                        } else {
                            incomplete = true;
                        }
                    }
                    Seen::Never => {}
                    // The writer looked and left it out.
                    Seen::Unlisted if !pending => {}
                    Seen::Unlisted | Seen::Behind => behind.push(at),
                }
            }
            if behind.is_empty() || Instant::now() >= deadline {
                incomplete |= !behind.is_empty();
                return Ok(SettledTexts { texts, incomplete });
            }
            if !handed {
                report(self, behind.iter().map(|at| paths[*at]));
                handed = true;
            }
            waiting = behind;
            std::thread::sleep(SETTLE_POLL);
        }
    }

    fn seen(&self, source: &IndexSourceRoot, path: &str) -> Result<Seen> {
        let live = source.read_guarded_file(path);
        let indexed: Option<Vec<u8>> = self.with_reader(|reader| {
            reader
                .connection()
                .prepare_cached("SELECT hash FROM files WHERE path = ?1")
                .and_then(|mut select| select.query_row([path], |row| row.get(0)).optional())
                .map_err(|e| sqlite(&e))
        })?;
        Ok(match (live, indexed) {
            (Ok(GuardedRead::Source(live)), _) if live.prefix_only => Seen::Never,
            (Ok(GuardedRead::Source(live)), Some(hash)) => {
                match blake3::hash(&live.bytes).as_bytes().as_slice() == hash {
                    true => Seen::Known(live.bytes),
                    false => Seen::Behind,
                }
            }
            (Ok(GuardedRead::Source(_)), None) => Seen::Unlisted,
            (Ok(GuardedRead::Absent), Some(_)) => Seen::Behind,
            (Ok(_), _) => Seen::Never,
            // It changed while it was read, so the next read is the newer text.
            (Err(_), _) => Seen::Behind,
        })
    }
}

impl Root {
    pub(crate) fn settle(&self, deadline: Instant) -> Result<()> {
        while !self.shared.dirty()?.is_empty() && Instant::now() < deadline {
            std::thread::sleep(SETTLE_POLL);
        }
        Ok(())
    }

    pub(crate) fn changed_names(
        &self,
        texts: &[Texts<'_>],
        outlines: &Outlines<'_>,
    ) -> Result<(Vec<NameDelta>, bool)> {
        self.read_index(|r| changed_names(r, texts, outlines))
    }

    pub(crate) fn leftovers(
        &self,
        delta: &NameDelta,
        old: &mut OldImports,
        deadline: Instant,
    ) -> Result<Leftovers> {
        let Some(source) = self.shared.source() else {
            return Ok(Leftovers::default());
        };
        self.read_index(|r| leftovers(r, &source, delta, old, deadline))
    }

    pub(crate) fn block_homes(&self, symbols: &[SymbolRef], capped: bool) -> Result<Vec<Home>> {
        self.read_index(|r| homes(r, symbols, capped))
    }

    pub(crate) fn enclosing(&self, path: &str, line: u32) -> Result<Option<String>> {
        self.shared.with_reader(|reader| {
            let snapshot = reader.snapshot().map_err(|e| index_error(&e))?;
            super::wire::find::enclosing_name(snapshot.connection(), path, line)
        })
    }

    pub(crate) fn excludes_paths<'a>(&self, paths: impl IntoIterator<Item = &'a str>) -> Vec<bool> {
        let source = self.shared.source();
        let mut ignores = Ignores::default();
        paths
            .into_iter()
            .map(|p| file_denied(p) || source.as_deref().is_none_or(|s| ignores.ignored(s, p)))
            .collect()
    }

    pub(crate) fn latest_edits(&self, since: i64, limit: usize) -> Result<Vec<LatestEdit>> {
        self.shared
            .with_reader(|r| latest(r.connection(), since, limit).map_err(|e| sqlite(&e)))
    }

    pub(crate) fn companions(&self, targets: &[&str]) -> Result<Companions> {
        self.read_index(|r| companions(r, targets))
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
