//! Which files the index says a query may match in.
//!
//! A [`Need`] names the text a file must hold, piece by piece. A piece lies
//! inside one indexed token, so the files that may hold it are the files of
//! every vocabulary token containing it: `exact_host` is found through
//! `exact_host`, `exact_host_only` and `net::exact_host`, never through files
//! that merely hold `exact` and `host` apart.
//!
//! The answer is always a superset of the files that match, never a guess:
//! a file whose words the index holds only in part is always in it.
use crate::index::{Result, extract::flags, store::ReadSnapshot};
use crate::search::{Budget, query::Need};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};

/// Flags of a file whose words the vocabulary holds only in part. Such a file
/// may match any query, so every search reads it; in any other file, a piece
/// no token holds is not there.
const INCOMPLETE_WORDS: u32 = flags::TRUNCATED | flags::LONG_TOKENS;
/// A piece in more tokens than this narrows nothing worth its lookups.
const MAX_PIECE_TOKENS: usize = 8_192;
/// Pieces intersected for one literal, fewest tokens first.
const PIECES_USED: usize = 4;
/// Few enough files that intersecting further saves no reading.
const FEW_FILES: usize = 24;

/// Files in id order with how often they use the text, for reading the
/// densest first. `None` when any file may match.
pub(crate) type Holders = Option<Vec<(i64, u32)>>;

/// The vocabulary tokens holding each piece of one query.
pub(crate) struct Tokens {
    by_piece: HashMap<String, Vec<i64>>,
}

impl Tokens {
    /// Find the tokens of every piece in `needs`, or `None` when the deadline
    /// passed first.
    pub fn find<'n>(
        snapshot: &ReadSnapshot<'_>,
        needs: impl Iterator<Item = &'n Need>,
        budget: &Budget,
    ) -> Result<Option<Self>> {
        let mut pieces = Vec::new();
        needs.for_each(|need| need.pieces(&mut pieces));
        if pieces.is_empty() {
            return Ok(Some(Self {
                by_piece: HashMap::new(),
            }));
        }
        let late = || budget.expired();
        // One more than is of any use, to know them for too many.
        let Some(ids) = snapshot.words_holding(&pieces, MAX_PIECE_TOKENS + 1, &late)? else {
            return Ok(None);
        };
        let by_piece = pieces.into_iter().map(str::to_owned).zip(ids).collect();
        Ok(Some(Self { by_piece }))
    }

    fn of(&self, piece: &str) -> &[i64] {
        self.by_piece.get(piece).map_or(&[], Vec::as_slice)
    }
}

/// Maximum vocabulary tokens per piece to sum exact `effective_df` for `Need::All` ordering.
const PIECE_DF_CAP: usize = 32;

/// Reads the files of tokens, each token once per query.
pub(crate) struct Files<'s, 'r> {
    snapshot: &'s ReadSnapshot<'r>,
    tokens: Tokens,
}

impl<'s, 'r> Files<'s, 'r> {
    pub fn new(snapshot: &'s ReadSnapshot<'r>, tokens: Tokens) -> Self {
        Self { snapshot, tokens }
    }

    /// Lookups `need` costs using `effective_df`, so `Need::All` intersects rarest parts first.
    fn cost(&self, need: &Need) -> Result<(u8, u64)> {
        Ok(match need {
            Need::Any => (2, u64::MAX),
            Need::Token(token) => match self.snapshot.token_id(token)? {
                Some(id) => (0, self.snapshot.effective_df(id)?),
                None => (0, 0),
            },
            Need::Piece(piece) => {
                let ids = self.tokens.of(piece);
                if ids.len() > MAX_PIECE_TOKENS {
                    (2, u64::MAX)
                } else if ids.len() <= PIECE_DF_CAP {
                    let mut total = 0u64;
                    for &id in ids {
                        total = total.saturating_add(self.snapshot.effective_df(id)?);
                    }
                    (0, total)
                } else {
                    (1, ids.len() as u64)
                }
            }
            Need::All(parts) => {
                let mut best = (2, u64::MAX);
                for part in parts {
                    best = best.min(self.cost(part)?);
                }
                best
            }
            Need::OneOf(parts) => {
                let (mut tier, mut sum) = (0u8, 0u64);
                for part in parts {
                    let (part_tier, part_cost) = self.cost(part)?;
                    tier = tier.max(part_tier);
                    sum = sum.saturating_add(part_cost);
                }
                (tier, sum)
            }
        })
    }

    /// The files that may meet `need`.
    pub fn of(&self, need: &Need) -> Result<Holders> {
        match need {
            Need::Any => Ok(None),
            Need::Piece(piece) => self.piece(piece),
            Need::Token(token) => Ok(Some(match self.snapshot.token_id(token)? {
                Some(id) => self.snapshot.read_postings(id)?,
                None => Vec::new(),
            })),
            Need::OneOf(parts) => {
                let mut any: Vec<(i64, u32)> = Vec::new();
                for part in parts {
                    let Some(files) = self.of(part)? else {
                        return Ok(None);
                    };
                    any.extend(files);
                }
                any.sort_unstable_by_key(|(file, _)| *file);
                any.dedup_by(|next, kept| {
                    let same = next.0 == kept.0;
                    kept.1 = kept.1.saturating_add(if same { next.1 } else { 0 });
                    same
                });
                Ok(Some(any))
            }
            Need::All(parts) => {
                let mut ranked: Vec<((u8, u64), &Need)> = parts
                    .iter()
                    .map(|part| Ok((self.cost(part)?, part)))
                    .collect::<Result<_>>()?;
                ranked.sort_by_key(|&(cost, _)| cost);
                let mut every: Holders = None;
                for (_, part) in ranked.into_iter().take(PIECES_USED) {
                    if every.as_ref().is_some_and(|known| known.len() <= FEW_FILES) {
                        break;
                    }
                    let Some(files) = self.of(part)? else {
                        continue;
                    };
                    every = Some(match every {
                        None => files,
                        Some(known) => intersect(known, files),
                    });
                }
                Ok(every)
            }
        }
    }

    fn piece(&self, piece: &str) -> Result<Holders> {
        let ids = self.tokens.of(piece);
        if ids.len() > MAX_PIECE_TOKENS {
            return Ok(None);
        }
        Ok(Some(self.snapshot.files_of_any(ids)?))
    }
}

/// Intersect two file-sorted posting vectors by iterating the smaller one.
fn intersect(a: Vec<(i64, u32)>, b: Vec<(i64, u32)>) -> Vec<(i64, u32)> {
    let (small, big) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    small
        .into_iter()
        .filter_map(|(file, tf)| {
            let at = big.binary_search_by_key(&file, |(id, _)| *id).ok()?;
            Some((file, tf.min(big[at].1)))
        })
        .collect()
}

/// Files whose words the index holds only in part.
pub(crate) fn incomplete(conn: &Connection) -> Result<HashSet<i64>> {
    let mut select = conn.prepare_cached("SELECT id FROM files WHERE (flags & ?1) != 0")?;
    let ids = select.query_map([INCOMPLETE_WORDS], |row| row.get(0))?;
    Ok(ids.collect::<rusqlite::Result<_>>()?)
}
