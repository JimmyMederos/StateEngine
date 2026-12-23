//! Which files the index says a query may match in.
//!
//! A [`Need`] names the text a file must hold, piece by piece. A piece lies
//! inside one indexed token, so the files that may hold it are the files of
//! every vocabulary token containing it: `exact_host` is found through
//! `exact_host`, `exact_host_only` and `net::exact_host`, never through files
//! that merely hold `exact` and `host` apart. One pass over the vocabulary
//! finds the tokens for every piece of a query at once.
//!
//! The answer is always a superset of the files that match, never a guess:
//! a file whose words the index holds only in part is always in it.
use crate::index::{Result, extract::flags, store::ReadSnapshot};
use crate::search::{
    Budget,
    query::{LONG_S, Need},
};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};

/// Flags of a file whose words the index holds only in part. Such a file may
/// match any query, so every search reads it.
const INCOMPLETE_WORDS: u32 = flags::TRUNCATED | flags::EXTRACT_FAILED | LONG_TOKENS;
/// The file holds a token over the length cap, which the vocabulary leaves
/// out. Extraction does not record this yet.
const LONG_TOKENS: u32 = 1 << 7;
/// Whether a piece no token holds proves that no other file holds it. Not
/// before extraction records [`LONG_TOKENS`]: until then the piece may sit in
/// a token left out of the vocabulary, so a regex literal found nowhere means
/// reading all.
const ABSENT_PROVES_NONE: bool = false;
/// A piece in more tokens than this narrows nothing worth its lookups.
const MAX_PIECE_TOKENS: usize = 8_192;
/// Pieces intersected for one literal, fewest tokens first.
const PIECES_USED: usize = 4;
/// Few enough files that intersecting further saves no reading.
const FEW_FILES: usize = 24;
/// Vocabulary rows inspected between looks at the deadline.
const VOCAB_CHUNK: i64 = 32_768;

/// Files in id order with how often they use the text, for reading the
/// densest first. `None` when any file may match.
pub(crate) type Holders = Option<Vec<(i64, u32)>>;

/// The vocabulary tokens holding each piece of one query.
pub(crate) struct Tokens {
    by_piece: HashMap<String, Vec<i64>>,
}

impl Tokens {
    /// Find the tokens of every piece in `needs` with one bounded pass, or
    /// `None` when the deadline passed first.
    pub fn find<'n>(
        snapshot: &ReadSnapshot<'_>,
        needs: impl Iterator<Item = &'n Need>,
        budget: &Budget,
    ) -> Result<Option<Self>> {
        let mut pieces = Vec::new();
        needs.for_each(|need| need.pieces(&mut pieces));
        let mut ids: Vec<Vec<i64>> = vec![Vec::new(); pieces.len()];
        if !pieces.is_empty() {
            let conn = snapshot.connection();
            let last: i64 = conn
                .prepare_cached("SELECT coalesce(max(id), 0) FROM vocab")?
                .query_row([], |row| row.get(0))?;
            let mut select =
                conn.prepare_cached("SELECT id, tok FROM vocab WHERE id > ?1 AND id <= ?2")?;
            let letters_of: Vec<u32> = pieces.iter().map(|p| letters(p.as_bytes())).collect();
            let mut from = 0i64;
            while from < last {
                if budget.expired() {
                    return Ok(None);
                }
                let to = from.saturating_add(VOCAB_CHUNK);
                let mut rows = select.query([from, to])?;
                while let Some(row) = rows.next()? {
                    let token = row.get_ref(1)?.as_bytes().unwrap_or_default();
                    let has = letters(token);
                    for ((piece, needs), ids) in pieces.iter().zip(&letters_of).zip(&mut ids) {
                        if has & needs == *needs && holds(token, piece.as_bytes()) {
                            ids.push(row.get(0)?);
                        }
                    }
                }
                from = to;
            }
        }
        let by_piece = pieces.into_iter().map(str::to_owned).zip(ids).collect();
        Ok(Some(Self { by_piece }))
    }

    fn of(&self, piece: &str) -> &[i64] {
        self.by_piece.get(piece).map_or(&[], Vec::as_slice)
    }

    /// Lookups `need` costs, and so roughly how common it is.
    fn cost(&self, need: &Need) -> usize {
        match need {
            Need::Any => usize::MAX,
            Need::Piece(piece) => self.of(piece).len(),
            Need::All(parts) => parts.iter().map(|p| self.cost(p)).min().unwrap_or(0),
            Need::OneOf(parts) => parts
                .iter()
                .fold(0usize, |sum, p| sum.saturating_add(self.cost(p))),
        }
    }
}

/// The set of bytes in `text`, folded to 32 kinds: a token lacking a kind of
/// a piece cannot hold it, which one comparison settles for most tokens.
fn letters(text: &[u8]) -> u32 {
    text.iter().fold(0, |set, byte| set | 1 << (byte & 31))
}

fn holds(token: &[u8], piece: &[u8]) -> bool {
    let Some((&first, rest)) = piece.split_first() else {
        return true;
    };
    let Some(room) = token.len().checked_sub(piece.len()) else {
        return false;
    };
    (0..=room).any(|at| token[at] == first && token[at + 1..].starts_with(rest))
}

/// How the files that may match a text word differ from a regex literal: a
/// word found nowhere is answered by the index alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Absent {
    /// The index is the answer.
    Nothing,
    /// The files are read to be sure.
    Unproven,
}

/// Reads the files of tokens, each token once per query.
pub(crate) struct Files<'s, 'r> {
    snapshot: &'s ReadSnapshot<'r>,
    tokens: Tokens,
    absent: Absent,
}

impl<'s, 'r> Files<'s, 'r> {
    pub fn new(snapshot: &'s ReadSnapshot<'r>, tokens: Tokens, absent: Absent) -> Self {
        Self {
            snapshot,
            tokens,
            absent,
        }
    }

    /// The files that may meet `need`.
    pub fn of(&self, need: &Need) -> Result<Holders> {
        match need {
            Need::Any => Ok(None),
            Need::Piece(piece) => self.piece(piece),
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
                let mut parts: Vec<&Need> = parts.iter().collect();
                parts.sort_by_key(|part| self.tokens.cost(part));
                let mut every: Holders = None;
                for part in parts.into_iter().take(PIECES_USED) {
                    if every.as_ref().is_some_and(|known| known.len() <= FEW_FILES) {
                        break;
                    }
                    let Some(files) = self.of(part)? else {
                        continue;
                    };
                    every = Some(match every {
                        None => files,
                        Some(known) => files
                            .into_iter()
                            .filter_map(|(file, tf)| {
                                let at = known.binary_search_by_key(&file, |(file, _)| *file);
                                let (_, held) = known.get(at.ok()?)?;
                                Some((file, tf.min(*held)))
                            })
                            .collect(),
                    });
                }
                Ok(every)
            }
        }
    }

    fn piece(&self, piece: &str) -> Result<Holders> {
        let ids = self.tokens.of(piece);
        // Almost no source holds a long s, and `(?i)` asks for one at every
        // `s`: reading all files for it would undo all narrowing.
        let unproven = self.absent == Absent::Unproven && !ABSENT_PROVES_NONE && piece != LONG_S;
        if ids.len() > MAX_PIECE_TOKENS || (ids.is_empty() && unproven) {
            return Ok(None);
        }
        Ok(Some(self.snapshot.files_of_any(ids)?))
    }
}

/// Files whose words the index holds only in part.
pub(crate) fn incomplete(conn: &Connection) -> Result<HashSet<i64>> {
    let mut select = conn.prepare_cached("SELECT id FROM files WHERE (flags & ?1) != 0")?;
    let ids = select.query_map([INCOMPLETE_WORDS], |row| row.get(0))?;
    Ok(ids.collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
mod tests {
    use super::holds;

    #[test]
    fn a_token_holds_a_piece_anywhere_inside_it() {
        for (token, piece, held) in [
            ("exact_host", "exact_host", true),
            ("net::exact_host_only", "exact_host", true),
            ("exact_hos", "exact_host", false),
            ("hoshost", "host", true),
            ("anything", "", true),
            ("", "a", false),
        ] {
            assert_eq!(holds(token.as_bytes(), piece.as_bytes()), held, "{token}");
        }
    }
}
