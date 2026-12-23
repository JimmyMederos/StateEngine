//! The vocabulary held in memory, to find every word that contains a text.
//!
//! A query names pieces of words, and no table tells which words contain a
//! piece. Asking each row in turn costs a tenth of a second in a repository
//! with half a million words, on every search; the same words laid end to end
//! in memory take one or two milliseconds.
//!
//! The copy is as good as the table. A word is stored once and never changed,
//! and the table only gains rows, each with a higher id than all before it,
//! until the whole index is wiped; a wipe leaves a new stamp. So a copy with
//! the stamp of a snapshot holds that snapshot's words once it has read the
//! rows past its last id. Words a later snapshot added have no files in an
//! earlier one.
use crate::index::Result;
use memchr::memmem;
use rusqlite::{Connection, OptionalExtension};
use std::sync::{PoisonError, RwLock};

/// Follows every word; no byte of any text is this one.
const END: u8 = 0xff;
/// Bytes of words held at most. The rows past them are asked one by one.
const MOST_BYTES: usize = 64 << 20;
/// Rows read between looks at the deadline.
const CHUNK: i64 = 32_768;

/// The words of one store, shared by its readers.
pub struct Words {
    list: RwLock<List>,
    most_bytes: usize,
}

impl Default for Words {
    fn default() -> Self {
        Self::with_room(MOST_BYTES)
    }
}

#[derive(Default)]
struct List {
    /// Of the wipe the words were stored after; `None` before any was read.
    stamp: Option<String>,
    /// Every word in id order, each followed by [`END`].
    text: Vec<u8>,
    /// Where each word starts in `text`.
    starts: Vec<u32>,
    ids: Vec<u32>,
    /// Every row up to this id is held.
    last: i64,
    /// The words no longer fit: rows past `last` stay in the table alone.
    full: bool,
}

impl Words {
    fn with_room(most_bytes: usize) -> Self {
        Self {
            list: RwLock::default(),
            most_bytes,
        }
    }

    /// The ids of the words containing each of `pieces`, in order, no more
    /// than `most` for each; `None` when `late` says so first.
    pub(crate) fn holding(
        &self,
        conn: &Connection,
        pieces: &[&str],
        most: usize,
        late: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<Vec<i64>>>> {
        let (stamp, last) = state(conn)?;
        let fits = |list: &List| list.stamp.as_ref() == Some(&stamp) && list.reaches(last);
        // The list is only ever appended to, a whole word at a time, and
        // checked against the table before use.
        let list = self.list.read().unwrap_or_else(PoisonError::into_inner);
        if fits(&list) {
            return list.holding(conn, pieces, most, late);
        }
        drop(list);
        let mut list = self.list.write().unwrap_or_else(PoisonError::into_inner);
        if !fits(&list) && !list.catch_up(conn, stamp, self.most_bytes, late)? {
            return Ok(None);
        }
        list.holding(conn, pieces, most, late)
    }
}

/// The stamp of the last wipe, empty for a store that has none yet, and the
/// highest word id.
fn state(conn: &Connection) -> Result<(String, i64)> {
    let row = conn
        .prepare_cached(
            "SELECT coalesce(json_extract(state_json, '$.wiped'), ''),
                    (SELECT coalesce(max(id), 0) FROM vocab)
             FROM meta WHERE singleton=1",
        )?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    Ok(row.unwrap_or_default())
}

impl List {
    /// Whether nothing up to row `last` is missing that could be held.
    fn reaches(&self, last: i64) -> bool {
        self.last >= last || self.full
    }

    /// Read the rows not held yet; false when `late` said so first, and then
    /// the next search goes on from there.
    fn catch_up(
        &mut self,
        conn: &Connection,
        stamp: String,
        most_bytes: usize,
        late: &dyn Fn() -> bool,
    ) -> Result<bool> {
        if self.stamp.as_ref() != Some(&stamp) {
            *self = Self {
                stamp: Some(stamp),
                ..Self::default()
            };
        }
        let mut select =
            conn.prepare_cached("SELECT id, tok FROM vocab WHERE id > ?1 ORDER BY id LIMIT ?2")?;
        loop {
            if late() {
                return Ok(false);
            }
            let mut rows = select.query([self.last, CHUNK])?;
            let mut read = 0;
            while let Some(row) = rows.next()? {
                let word = row.get_ref(1)?.as_bytes().unwrap_or_default();
                let id: i64 = row.get(0)?;
                let held = (u32::try_from(self.text.len()), u32::try_from(id));
                let ((Ok(start), Ok(short)), true) =
                    (held, self.text.len() + word.len() < most_bytes)
                else {
                    self.full = true;
                    return Ok(true);
                };
                self.text.extend_from_slice(word);
                self.text.push(END);
                self.starts.push(start);
                self.ids.push(short);
                self.last = id;
                read += 1;
            }
            if read < CHUNK {
                // A first reading leaves up to as much room again unused.
                self.text.shrink_to(self.text.len() / 8 * 9);
                return Ok(true);
            }
        }
    }

    fn holding(
        &self,
        conn: &Connection,
        pieces: &[&str],
        most: usize,
        late: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<Vec<i64>>>> {
        let mut held = Vec::with_capacity(pieces.len());
        for piece in pieces {
            if late() {
                return Ok(None);
            }
            held.push(self.containing(piece.as_bytes(), most));
        }
        if self.full && !self.rest(conn, pieces, most, late, &mut held)? {
            return Ok(None);
        }
        Ok(Some(held))
    }

    fn containing(&self, piece: &[u8], most: usize) -> Vec<i64> {
        let mut ids = Vec::new();
        let finder = memmem::Finder::new(piece);
        let (mut from, mut word) = (0usize, 0usize);
        while ids.len() < most
            && let Some(at) = self.text.get(from..).and_then(|text| finder.find(text))
        {
            // The word the match is in: the last to start at or before it.
            let at = from + at;
            let later = self.starts.get(word..).unwrap_or_default();
            word += later.partition_point(|start| *start as usize <= at);
            let Some(id) = word.checked_sub(1).and_then(|held| self.ids.get(held)) else {
                break;
            };
            ids.push(i64::from(*id));
            // On to the next word: this one is held already.
            let Some(next) = self.starts.get(word) else {
                break;
            };
            from = *next as usize;
        }
        ids
    }

    /// Ask the rows there was no room for.
    fn rest(
        &self,
        conn: &Connection,
        pieces: &[&str],
        most: usize,
        late: &dyn Fn() -> bool,
        held: &mut [Vec<i64>],
    ) -> Result<bool> {
        let finders: Vec<_> = pieces
            .iter()
            .map(|piece| memmem::Finder::new(*piece))
            .collect();
        let mut select = conn.prepare_cached("SELECT id, tok FROM vocab WHERE id > ?1")?;
        let mut rows = select.query([self.last])?;
        let mut read = 0i64;
        while let Some(row) = rows.next()? {
            read += 1;
            if read % CHUNK == 0 && late() {
                return Ok(false);
            }
            let word = row.get_ref(1)?.as_bytes().unwrap_or_default();
            for (finder, ids) in finders.iter().zip(held.iter_mut()) {
                if ids.len() < most && finder.find(word).is_some() {
                    ids.push(row.get(0)?);
                }
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::store::schema;

    /// The table asked row by row: what the list has to agree with.
    fn asked(conn: &Connection, piece: &str) -> Result<Vec<i64>> {
        let mut select = conn.prepare("SELECT id FROM vocab WHERE instr(tok, ?1) ORDER BY id")?;
        let ids = select.query_map([piece], |row| row.get(0))?;
        Ok(ids.collect::<rusqlite::Result<_>>()?)
    }

    fn add(conn: &Connection, words: &[&str]) -> Result<()> {
        for word in words {
            conn.execute(
                "INSERT OR IGNORE INTO vocab(tok, compact, df) VALUES (?1, ?1, 0)",
                [word],
            )?;
        }
        Ok(())
    }

    fn wipe(conn: &mut Connection) -> Result<()> {
        let tx = conn.transaction()?;
        crate::index::store::write::clear_index(&tx)?;
        Ok(tx.commit()?)
    }

    const WORDS: &[&str] = &[
        "exact_host",
        "net::exact_host_only",
        "exact_hos",
        "hoshost",
        "h",
        "caf\u{e9}",
        "anything",
        "aaaa",
    ];
    const PIECES: &[&str] = &[
        "exact_host",
        "host",
        "h",
        "caf\u{e9}",
        "\u{e9}",
        "aa",
        "nowhere",
        "g",
        "exact",
    ];

    #[test]
    fn the_list_agrees_with_the_table_as_it_grows_and_after_a_wipe() -> Result<()> {
        // With room for every word, for some of them, and for none.
        for room in [MOST_BYTES, 30, 0] {
            let words = Words::with_room(room);
            let mut conn = Connection::open_in_memory()?;
            schema::create(&conn, &schema::StoreIdentity::default())?;
            let same = |conn: &Connection| -> Result<()> {
                let held = words.holding(conn, PIECES, 99, &|| false)?;
                let asked: Result<Vec<_>> = PIECES.iter().map(|piece| asked(conn, piece)).collect();
                assert_eq!(held, Some(asked?), "room {room}");
                Ok(())
            };
            same(&conn)?;
            for word in WORDS {
                add(&conn, &[word])?;
                same(&conn)?;
            }
            // The same ids come back for other words, and as many of them.
            wipe(&mut conn)?;
            let turned: Vec<&str> = WORDS.iter().rev().copied().collect();
            add(&conn, &turned)?;
            same(&conn)?;
            wipe(&mut conn)?;
            same(&conn)?;
        }
        Ok(())
    }

    #[test]
    fn it_stops_at_the_most_asked_for_and_when_it_is_late() -> Result<()> {
        let conn = Connection::open_in_memory()?;
        schema::create(&conn, &schema::StoreIdentity::default())?;
        add(&conn, WORDS)?;
        for room in [MOST_BYTES, 0] {
            let words = Words::with_room(room);
            assert_eq!(words.holding(&conn, &["host"], 9, &|| true)?, None);
            let two = words.holding(&conn, &["host", "aaaa"], 2, &|| false)?;
            assert_eq!(two, Some(vec![vec![1, 2], vec![8]]));
        }
        Ok(())
    }
}
