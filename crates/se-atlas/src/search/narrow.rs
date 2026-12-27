//! Which files the index says a query may match in.
use crate::index::{Result, extract::flags, store::ReadSnapshot};
use crate::search::{Budget, query::Need};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};

const INCOMPLETE_WORDS: u32 = flags::TRUNCATED | flags::LONG_TOKENS;
const MAX_PIECE_TOKENS: usize = 8_192;
const EXACT_DF_TOKENS: usize = 32;
const PIECES_USED: usize = 4;
const FEW_FILES: usize = 24;

pub(crate) type Holders = Option<Vec<(i64, u32)>>;

pub(crate) struct Tokens {
    by_piece: HashMap<String, Vec<i64>>,
}

impl Tokens {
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
        let Some(ids) =
            snapshot.words_holding(&pieces, MAX_PIECE_TOKENS + 1, &|| budget.expired())?
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            by_piece: pieces.into_iter().map(str::to_owned).zip(ids).collect(),
        }))
    }

    fn of(&self, piece: &str) -> &[i64] {
        self.by_piece.get(piece).map_or(&[], Vec::as_slice)
    }
}

pub(crate) struct Files<'s, 'r> {
    snapshot: &'s ReadSnapshot<'r>,
    tokens: Tokens,
}

impl<'s, 'r> Files<'s, 'r> {
    pub fn new(snapshot: &'s ReadSnapshot<'r>, tokens: Tokens) -> Self {
        Self { snapshot, tokens }
    }

    fn cost(&self, need: &Need) -> Result<(u8, u64)> {
        Ok(match need {
            Need::Any => (2, u64::MAX),
            Need::Token(tok) => match self.snapshot.token_id(tok)? {
                Some(id) => (0, self.snapshot.effective_df(id)?),
                None => (0, 0),
            },
            Need::Piece(piece) => match self.tokens.of(piece) {
                ids if ids.len() > MAX_PIECE_TOKENS => (2, u64::MAX),
                ids if ids.len() <= EXACT_DF_TOKENS => {
                    let mut df = 0u64;
                    for &id in ids {
                        df = df.saturating_add(self.snapshot.effective_df(id)?);
                    }
                    (0, df)
                }
                ids => (1, ids.len() as u64),
            },
            Need::All(parts) => {
                let mut best = (2, u64::MAX);
                for p in parts {
                    best = best.min(self.cost(p)?);
                }
                best
            }
            Need::OneOf(parts) => {
                let (mut tier, mut sum) = (0u8, 0u64);
                for p in parts {
                    let (t, c) = self.cost(p)?;
                    (tier, sum) = (tier.max(t), sum.saturating_add(c));
                }
                (tier, sum)
            }
        })
    }

    pub fn of(&self, need: &Need) -> Result<Holders> {
        match need {
            Need::Any => Ok(None),
            Need::Piece(piece) => {
                let ids = self.tokens.of(piece);
                if ids.len() > MAX_PIECE_TOKENS {
                    Ok(None)
                } else {
                    Ok(Some(self.snapshot.files_of_any(ids)?))
                }
            }
            Need::Token(token) => Ok(Some(match self.snapshot.token_id(token)? {
                Some(id) => self.snapshot.read_postings(id)?,
                None => Vec::new(),
            })),
            Need::OneOf(parts) => {
                let mut any = Vec::new();
                for part in parts {
                    let Some(files) = self.of(part)? else {
                        return Ok(None);
                    };
                    any.extend(files);
                }
                any.sort_unstable_by_key(|&(file, _)| file);
                any.dedup_by(|n, k| {
                    let same = n.0 == k.0;
                    if same {
                        k.1 = k.1.saturating_add(n.1);
                    }
                    same
                });
                Ok(Some(any))
            }
            Need::All(parts) => {
                let mut ranked: Vec<_> = parts
                    .iter()
                    .map(|p| Ok((self.cost(p)?, p)))
                    .collect::<Result<_>>()?;
                ranked.sort_by_key(|&(cost, _)| cost);
                let mut every: Holders = None;
                for (_, part) in ranked.into_iter().take(PIECES_USED) {
                    if every.as_ref().is_some_and(|k| k.len() <= FEW_FILES) {
                        break;
                    }
                    if let Some(files) = self.of(part)? {
                        every = Some(if let Some(k) = every {
                            intersect(k, files)
                        } else {
                            files
                        });
                    }
                }
                Ok(every)
            }
        }
    }
}

fn intersect(a: Vec<(i64, u32)>, b: Vec<(i64, u32)>) -> Vec<(i64, u32)> {
    let (small, big) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    small
        .into_iter()
        .filter_map(|(file, tf)| {
            let at = big.binary_search_by_key(&file, |&(id, _)| id).ok()?;
            Some((file, tf.min(big[at].1)))
        })
        .collect()
}

pub(crate) fn incomplete(conn: &Connection) -> Result<HashSet<i64>> {
    let mut select = conn.prepare_cached("SELECT id FROM files WHERE (flags & ?1) != 0")?;
    let ids = select.query_map([INCOMPLETE_WORDS], |row| row.get(0))?;
    Ok(ids.collect::<rusqlite::Result<_>>()?)
}
