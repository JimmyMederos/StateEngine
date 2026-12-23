//! Rows of the index a search reads: files by id, all files in scope, and
//! the lines declaring symbols.
use crate::index::{Result, extract::flags};
use crate::query::target::MEMBER_KINDS;
use crate::search::{
    Scope,
    rank::Origin,
    scan::{Content, ScanFile},
};
use rusqlite::{Connection, OptionalExtension};
use std::{collections::HashMap, rc::Rc};

/// When the files are more than one in this many, their declarations are read
/// in one pass over the index: that costs six tenths of asking for each of
/// all files in turn, however few are wanted.
const DECLARED_IN_ONE_PASS: usize = 2;

/// An indexed file's path and language, cached for one search.
pub(crate) struct FileRow {
    pub path: String,
    lang: String,
    pub content: Content,
    pub size: u64,
    pub origin: Origin,
}

/// What a row's flags say of the file's content.
fn content(flags: Option<u32>) -> Content {
    let flags = flags.unwrap_or(0);
    if flags & flags::LINK != 0 {
        Content::Link
    } else if flags & flags::BINARY != 0 {
        Content::Data
    } else {
        Content::Text
    }
}

pub(crate) struct FileRows<'c> {
    conn: &'c Connection,
    known: HashMap<i64, Option<Rc<FileRow>>>,
}

impl<'c> FileRows<'c> {
    pub fn new(conn: &'c Connection) -> Self {
        Self {
            conn,
            known: HashMap::new(),
        }
    }

    pub fn get(&mut self, id: i64) -> Result<Option<Rc<FileRow>>> {
        if let Some(known) = self.known.get(&id) {
            return Ok(known.clone());
        }
        let row = self
            .conn
            .prepare_cached("SELECT path, lang, flags, coalesce(size, 0) FROM files WHERE id=?1")?
            .query_row([id], |row| {
                let path: String = row.get(0)?;
                let flags: Option<u32> = row.get(2)?;
                Ok(FileRow {
                    origin: Origin::of(&path, flags.unwrap_or(0)),
                    path,
                    lang: row.get(1)?,
                    content: content(flags),
                    size: u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                })
            })
            .optional()?
            .map(Rc::new);
        self.known.insert(id, row.clone());
        Ok(row)
    }

    pub fn admitted(&mut self, id: i64, scope: &Scope) -> Result<Option<Rc<FileRow>>> {
        Ok(self
            .get(id)?
            .filter(|row| scope.admits(&row.path, &row.lang)))
    }
}

/// Every indexed file in `scope`, in path order.
pub(crate) fn all_files(conn: &Connection, scope: &Scope) -> Result<Vec<ScanFile>> {
    let mut select = conn.prepare_cached(
        "SELECT id, path, lang, flags, coalesce(size, 0) FROM files ORDER BY path",
    )?;
    let mut rows = select.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let path = row.get_ref(1)?.as_str().unwrap_or_default();
        if scope.admits(path, row.get_ref(2)?.as_str().unwrap_or_default()) {
            let flags: Option<u32> = row.get(3)?;
            out.push(ScanFile {
                id: row.get(0)?,
                origin: Origin::of(path, flags.unwrap_or(0)),
                path: path.to_owned(),
                live: false,
                content: content(flags),
                size: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
            });
        }
    }
    Ok(out)
}

/// The id of each indexed path.
pub(crate) fn ids_by_path(conn: &Connection) -> Result<HashMap<String, i64>> {
    let mut select = conn.prepare_cached("SELECT path, id FROM files")?;
    let rows = select.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The id `path` is indexed under.
pub(crate) fn id_of(conn: &Connection, path: &str) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached("SELECT id FROM files WHERE path=?1")?
        .query_row([path], |row| row.get(0))
        .optional()?)
}

/// The lines declaring a symbol in each of `files`, in order.
pub(crate) fn declared_lines(
    conn: &Connection,
    files: &[ScanFile],
) -> Result<HashMap<i64, Vec<u32>>> {
    let line = |row: &rusqlite::Row<'_>, at: usize| {
        row.get::<_, i64>(at)
            .map(|line| u32::try_from(line).unwrap_or(0))
    };
    // Not a member's line, nor one that only a macro call names: its text is
    // often a row of a long table.
    let declares =
        format!("COALESCE(kind, 0) NOT IN {MEMBER_KINDS} AND COALESCE(accuracy, 0) < 16");
    let mut out: HashMap<i64, Vec<u32>> = HashMap::new();
    let all: usize = conn
        .prepare_cached("SELECT count(*) FROM files")?
        .query_row([], |row| row.get::<_, i64>(0))?
        .try_into()
        .unwrap_or(0);
    if files.len() > all / DECLARED_IN_ONE_PASS {
        let mut select = conn.prepare_cached(&format!(
            "SELECT file, line FROM sym WHERE {declares} ORDER BY file, line"
        ))?;
        let mut rows = select.query([])?;
        while let Some(row) = rows.next()? {
            out.entry(row.get(0)?).or_default().push(line(row, 1)?);
        }
        return Ok(out);
    }
    let mut select = conn.prepare_cached(&format!(
        "SELECT line FROM sym WHERE file=?1 AND {declares} ORDER BY line"
    ))?;
    for file in files {
        let lines = select.query_map([file.id], |row| line(row, 0))?;
        out.insert(file.id, lines.collect::<rusqlite::Result<_>>()?);
    }
    Ok(out)
}

/// Tf points for ranking candidate files: a file that uses a matched token
/// often is read before one that mentions it once.
pub(crate) fn tf_points(tf: u32) -> u32 {
    const MAX_TF_POINTS: f64 = 100.0;
    ((1.0 + f64::from(tf)).ln() * 20.0)
        .round()
        .clamp(0.0, MAX_TF_POINTS) as u32
}
