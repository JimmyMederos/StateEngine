//! Row writers shared by the cold builder and incremental updates.
use crate::index::{
    Result,
    custody::SourceFile,
    extract::{
        self, Extracted, Symbol, covers::Cover, file_key, parents_first, rust::macros::CallArg,
    },
};
use rusqlite::{OptionalExtension, Transaction, params};

/// One extracted file with its resolved import targets, ready to write.
pub(crate) struct FileRecord {
    pub path: String,
    /// Facts of the bytes that were read; a link has none.
    pub facts: Option<FileFacts>,
    pub extracted: Extracted,
    /// Target file ids per entry of `extracted.imports` (empty when unresolved).
    pub targets: Vec<Vec<i64>>,
}

pub(crate) struct FileFacts {
    size: i64,
    mtime_ns: i64,
    ident: [u8; 32],
}

impl FileRecord {
    /// A link's record: found by its own path, never followed.
    pub fn link(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            facts: None,
            extracted: extract::link(path),
            targets: Vec::new(),
        }
    }

    pub fn new(path: &str, source: &SourceFile, extracted: Extracted) -> Self {
        Self {
            path: path.to_owned(),
            facts: Some(FileFacts {
                size: i64::try_from(source.size).unwrap_or(i64::MAX),
                mtime_ns: source.mtime_ns,
                ident: source.ident,
            }),
            targets: vec![Vec::new(); extracted.imports.len()],
            extracted,
        }
    }
}

/// Insert or refresh a `files` row and return its id. `id` pins the id of a
/// new row (cold builds number files by sorted path).
pub(crate) fn upsert_file(
    tx: &Transaction<'_>,
    id: Option<i64>,
    record: &FileRecord,
) -> Result<i64> {
    let facts = record.facts.as_ref();
    let id = tx
        .prepare_cached(
            "INSERT INTO files(id, key, path, lang, size, mtime_ns, ident, hash, flags)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(path) DO UPDATE SET lang=excluded.lang, size=excluded.size,
               mtime_ns=excluded.mtime_ns, ident=excluded.ident, hash=excluded.hash,
               flags=excluded.flags
             RETURNING id",
        )?
        .query_row(
            params![
                id,
                file_key(&record.path).as_slice(),
                record.path,
                record.extracted.lang.as_str(),
                facts.map(|facts| facts.size),
                facts.map(|facts| facts.mtime_ns),
                facts.map(|facts| facts.ident.as_slice()),
                record.extracted.hash.as_slice(),
                record.extracted.flags,
            ],
            |row| row.get(0),
        )?;
    Ok(id)
}

/// Insert every symbol of a new file. `name_id` maps a lowercase name to its
/// vocab id. Parents are inserted before their children whatever the
/// declaration order, so every parent id is known when a child is written.
pub(crate) fn insert_symbols(
    tx: &Transaction<'_>,
    file: i64,
    record: &FileRecord,
    mut name_id: impl FnMut(&str) -> Result<i64>,
) -> Result<()> {
    let symbols = &record.extracted.symbols;
    let mut ids: Vec<Option<i64>> = vec![None; symbols.len()];
    let mut insert = tx.prepare_cached(INSERT_SYMBOL)?;
    let accuracy = record.extracted.accuracy as i64;
    for index in parents_first(symbols) {
        let symbol = &symbols[index];
        let parent = parent_id(symbol, &ids);
        let name = name_id(&symbol.name.to_lowercase())?;
        insert_symbol(&mut insert, symbol, file, parent, name, accuracy)?;
        ids[index] = Some(tx.last_insert_rowid());
    }
    Ok(())
}

/// The row id of a symbol's parent, once that parent has been written.
pub(crate) fn parent_id(symbol: &Symbol, ids: &[Option<i64>]) -> Option<i64> {
    symbol
        .parent
        .and_then(|index| ids.get(index).copied().flatten())
}

pub(crate) const INSERT_SYMBOL: &str = "INSERT INTO sym(key, file, parent, name, kind, line,
    end_line, accuracy, exported, sig, sig_hash, body_hash)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";

/// Bitmask stored in `sym.exported`: bit 0 = named export, bit 1 = default export.
pub(crate) fn export_code(symbol: &Symbol) -> i64 {
    i64::from(symbol.named_export) | (i64::from(symbol.default_export) << 1)
}

/// The value stored in `sym.accuracy`: the file's own `accuracy`, or which
/// macro argument names a symbol only a macro call declares.
pub(crate) fn accuracy_code(symbol: &Symbol, accuracy: i64) -> i64 {
    symbol.made.map_or(accuracy, CallArg::code)
}

pub(crate) fn insert_symbol(
    insert: &mut rusqlite::Statement<'_>,
    symbol: &Symbol,
    file: i64,
    parent: Option<i64>,
    name: i64,
    accuracy: i64,
) -> Result<()> {
    insert.execute(params![
        symbol.key.as_slice(),
        file,
        parent,
        name,
        symbol.kind.code(),
        symbol.line,
        symbol.end_line,
        accuracy_code(symbol, accuracy),
        export_code(symbol),
        symbol.sig,
        symbol.sig_hash,
        symbol.body_hash,
    ])?;
    Ok(())
}

/// Write import rows for one `(file, spelling)` group (a single `NULL` row when unresolved).
pub(crate) fn write_imp_targets(
    insert: &mut rusqlite::Statement<'_>,
    file: i64,
    spelling: &str,
    targets: &[i64],
    kind: i64,
    reexport: bool,
    names: Option<&str>,
) -> Result<()> {
    if targets.is_empty() {
        insert.execute(params![file, spelling, None::<i64>, kind, reexport, names])?;
    } else {
        for &target in targets {
            insert.execute(params![file, spelling, Some(target), kind, reexport, names])?;
        }
    }
    Ok(())
}

/// Replace a file's import rows.
pub(crate) fn replace_imports(tx: &Transaction<'_>, file: i64, record: &FileRecord) -> Result<()> {
    tx.prepare_cached("DELETE FROM imp WHERE file=?1")?
        .execute([file])?;
    let mut insert = tx.prepare_cached(
        "INSERT OR IGNORE INTO imp(file, spelling, target_file, kind, reexport, reexport_names)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    for (spec, targets) in record.extracted.imports.iter().zip(&record.targets) {
        let names = spec.reexport_spec.encode();
        write_imp_targets(
            &mut insert,
            file,
            &spec.spelling,
            targets,
            spec.kind as i64,
            spec.reexport,
            names.as_deref(),
        )?;
    }
    Ok(())
}

/// Re-insert `NULL` unresolved rows for `(file, spelling)` pairs that lost all resolved targets.
pub(crate) fn restore_unresolved_imports(
    tx: &Transaction<'_>,
    dangling: &[(i64, String, i64, bool, Option<String>)],
) -> Result<()> {
    let mut has_remaining =
        tx.prepare_cached("SELECT 1 FROM imp WHERE file=?1 AND spelling=?2 LIMIT 1")?;
    let mut insert_null = tx.prepare_cached(
        "INSERT INTO imp(file, spelling, target_file, kind, reexport, reexport_names)
         VALUES (?1, ?2, NULL, ?3, ?4, ?5)",
    )?;
    for (file, spelling, kind, reexport, reexport_names) in dangling {
        if has_remaining
            .query_row(params![file, spelling], |_| Ok(()))
            .optional()?
            .is_none()
        {
            insert_null.execute(params![file, spelling, kind, reexport, reexport_names])?;
        }
    }
    Ok(())
}

pub(crate) fn insert_covers(tx: &Transaction<'_>, covers: &[Cover]) -> Result<()> {
    let mut insert = tx.prepare_cached(
        "INSERT OR REPLACE INTO covers(test_file, target_file, how, via_helper)
         VALUES (?1, ?2, ?3, ?4)",
    )?;
    for cover in covers {
        insert.execute(params![
            cover.test_file,
            cover.target_file,
            cover.how as i64,
            cover.via_helper
        ])?;
    }
    Ok(())
}

/// The vocab id of a token, inserting it with `df = 0` when new. New tokens
/// also enter `short` (one or two characters) or `gram_delta` (identifiers).
pub(crate) fn intern_token(tx: &Transaction<'_>, token: &str, grams: bool) -> Result<(i64, bool)> {
    let existing = tx
        .prepare_cached("SELECT id FROM vocab WHERE tok=?1")?
        .query_row([token], |row| row.get(0))
        .optional()?;
    if let Some(id) = existing {
        return Ok((id, false));
    }
    tx.prepare_cached("INSERT INTO vocab(tok, compact, df) VALUES (?1, ?2, 0)")?
        .execute(params![
            token,
            crate::index::extract::tokens::compact(token)
        ])?;
    let id = tx.last_insert_rowid();
    index_new_token(tx, id, token, grams)?;
    Ok((id, true))
}

/// Side tables for a token that just entered vocab with a known id.
pub(crate) fn index_new_token(
    tx: &Transaction<'_>,
    id: i64,
    token: &str,
    grams: bool,
) -> Result<()> {
    use crate::index::extract::tokens;
    if token.len() <= tokens::MAX_SHORT_TOKEN {
        tx.prepare_cached("INSERT OR IGNORE INTO short(tok, vocab_id) VALUES (?1, ?2)")?
            .execute(params![token, id])?;
    } else if grams && tokens::is_gram_token(token) {
        let mut insert =
            tx.prepare_cached("INSERT OR IGNORE INTO gram_delta(g, tok) VALUES (?1, ?2)")?;
        for gram in tokens::trigrams(token) {
            insert.execute(params![gram, id])?;
        }
    }
    Ok(())
}

/// Clear the code index, keeping history and records, and arm the cold
/// watermark so readers find files through `file_tok` until a build ends.
pub(crate) fn clear_index(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "DELETE FROM covers; DELETE FROM imp; DELETE FROM sym; DELETE FROM short;
         DELETE FROM gram_delta; DELETE FROM gram; DELETE FROM file_tok; DELETE FROM post_delta;
         DELETE FROM vocab_post; DELETE FROM vocab; DELETE FROM files;
         UPDATE meta SET discovery_complete=0, manifest_digest=NULL WHERE singleton=1;",
    )?;
    // Word ids start over, so whoever still holds words has to be able to tell.
    tx.execute(
        "UPDATE meta SET state_json=json_object('cold_posted_through', 0,
                                               'wiped', hex(randomblob(16)))
         WHERE singleton=1",
        [],
    )?;
    Ok(())
}

/// The build is done: every file's words are posted.
pub(crate) fn all_posted(tx: &Transaction<'_>) -> Result<()> {
    tx.execute(
        "UPDATE meta SET state_json=json_remove(state_json, '$.cold_posted_through')
         WHERE singleton=1",
        [],
    )?;
    Ok(())
}
