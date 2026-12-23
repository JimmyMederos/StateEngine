//! Positional target resolution, shared by every query.
//!
//! An automatic target is tried, inside one snapshot, as: an indexed path
//! (a path the private-file policy denies is refused, never looked up), then
//! `path:line` for the innermost symbol spanning that line (the file itself
//! when none does), then `path::name` for the definitions of a name in one
//! file, then an exact symbol name (case-insensitive, optionally
//! qualified as `Parent::name` or `Parent.name`). When nothing matches, up
//! to three close spellings come back from the typo-tolerant matcher.
use super::dir_of;
use crate::index::{
    Result,
    extract::{
        Grammar, SymbolKind,
        declared::{
            file_module_segments, norm_segment, parse_qualified, qualifiers_match,
            split_symbol_segments,
        },
        display_name,
        generic::spelling,
    },
    policy,
    store::{ReadSnapshot, Reader},
};
use rusqlite::{OptionalExtension, Row, params};

/// Close spellings offered for a target that matched nothing.
pub const MAX_SUGGESTIONS: usize = 3;
/// Definitions kept for one name.
pub const MAX_DEFINITIONS: usize = 64;
/// Definitions of one name judged for an exact spelling.
pub const MAX_SCANNED_DEFINITIONS: usize = 4_096;

/// What the caller asked about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A path, `path:line`, or symbol name, resolved in that order.
    Auto(String),
    /// A root-relative path only.
    File(String),
    /// A symbol name only.
    Symbol(String),
    /// The definitions of a name, optionally qualified, in one file.
    InFile { path: String, name: String },
    /// The innermost symbol spanning a line of exactly this path, or the
    /// file when none does.
    At { path: String, line: u32 },
}

/// One indexed file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRef {
    pub id: i64,
    pub path: String,
    pub key: Vec<u8>,
    pub lang: String,
    /// `files.flags`; see [`crate::index::extract::flags`].
    pub flags: u32,
}

/// One symbol definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolRef {
    pub id: i64,
    pub key: Vec<u8>,
    pub file: FileRef,
    /// The name as declared when the signature still shows it; otherwise
    /// the indexed lowercase form.
    pub name: String,
    pub kind: Option<SymbolKind>,
    pub line: u32,
    pub end_line: u32,
    /// The declared signature, as indexed.
    pub sig: Option<String>,
    /// The indexed content hash of the file revision this symbol's lines and
    /// signature describe, read in the same snapshot as they were.
    pub revision: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolved {
    File(FileRef),
    /// Every definition of the name (at least one), or the one symbol that
    /// encloses a `path:line`. `capped` says the name has more than
    /// [`MAX_DEFINITIONS`] definitions and only the first are listed.
    Symbols {
        symbols: Vec<SymbolRef>,
        capped: bool,
    },
    Refused {
        path: String,
    },
    NotFound {
        suggestions: Vec<String>,
    },
}

/// Resolve a target against the index behind `reader`.
pub fn resolve(reader: &Reader, target: &Target) -> Result<Resolved> {
    resolve_in(&reader.snapshot()?, target)
}

pub(crate) fn resolve_in(snapshot: &ReadSnapshot<'_>, target: &Target) -> Result<Resolved> {
    match target {
        Target::File(path) => {
            let path = normalize(path);
            if policy::file_denied(&path) {
                return Ok(Resolved::Refused { path });
            }
            Ok(match file_by_path(snapshot, &path)? {
                Some(file) => Resolved::File(file),
                None => Resolved::NotFound {
                    suggestions: path_suggestions(snapshot, &path)?,
                },
            })
        }
        Target::Symbol(name) => match symbols_named(snapshot, name.trim())? {
            (symbols, capped) if !symbols.is_empty() => Ok(Resolved::Symbols { symbols, capped }),
            _ => Ok(Resolved::NotFound {
                suggestions: symbol_suggestions(snapshot, name.trim())?,
            }),
        },
        Target::InFile { path, name } => {
            let path = normalize(path);
            if policy::file_denied(&path) {
                return Ok(Resolved::Refused { path });
            }
            let Some(file) = file_by_path(snapshot, &path)? else {
                return Ok(Resolved::NotFound {
                    suggestions: path_suggestions(snapshot, &path)?,
                });
            };
            match named_in_file(snapshot, &file, name.trim())? {
                (symbols, capped) if !symbols.is_empty() => {
                    Ok(Resolved::Symbols { symbols, capped })
                }
                _ => Ok(Resolved::NotFound {
                    suggestions: symbol_suggestions(snapshot, name.trim())?,
                }),
            }
        }
        Target::At { path, line } => {
            let path = normalize(path);
            if policy::file_denied(&path) {
                return Ok(Resolved::Refused { path });
            }
            match file_by_path(snapshot, &path)? {
                Some(file) => at_line(snapshot, file, *line),
                None => Ok(Resolved::NotFound {
                    suggestions: path_suggestions(snapshot, &path)?,
                }),
            }
        }
        Target::Auto(text) => auto(snapshot, text.trim()),
    }
}

fn at_line(snapshot: &ReadSnapshot<'_>, file: FileRef, line: u32) -> Result<Resolved> {
    Ok(match enclosing(snapshot, &file, line)? {
        Some(symbol) => Resolved::Symbols {
            symbols: vec![symbol],
            capped: false,
        },
        None => Resolved::File(file),
    })
}

fn auto(snapshot: &ReadSnapshot<'_>, text: &str) -> Result<Resolved> {
    let path = normalize(text);
    // Judged before `./` is stripped, so `./credentials` stays a path.
    let path_like = text.contains(['/', '\\', '.']);
    if path_like && policy::file_denied(&path) {
        return Ok(Resolved::Refused { path });
    }
    if let Some(file) = file_by_path(snapshot, &path)? {
        return Ok(Resolved::File(file));
    }
    if let Some((file_part, line)) = split_line(&path) {
        if policy::file_denied(file_part) {
            return Ok(Resolved::Refused {
                path: file_part.to_owned(),
            });
        }
        if let Some(file) = file_by_path(snapshot, file_part)? {
            return at_line(snapshot, file, line);
        }
    }
    if path_like && let Some((file_part, name)) = path.split_once("::") {
        if policy::file_denied(file_part) {
            return Ok(Resolved::Refused {
                path: file_part.to_owned(),
            });
        }
        if let Some(file) = file_by_path(snapshot, file_part)? {
            let (symbols, capped) = named_in_file(snapshot, &file, name)?;
            if !symbols.is_empty() {
                return Ok(Resolved::Symbols { symbols, capped });
            }
        }
    }
    let (symbols, capped) = symbols_named(snapshot, text)?;
    if !symbols.is_empty() {
        return Ok(Resolved::Symbols { symbols, capped });
    }
    if policy::file_denied(&path) {
        return Ok(Resolved::Refused { path });
    }
    let mut suggestions = if path.contains('/') {
        path_suggestions(snapshot, split_line(&path).map_or(&path, |(file, _)| file))?
    } else {
        Vec::new()
    };
    for spelling in symbol_suggestions(snapshot, text)? {
        if suggestions.len() < MAX_SUGGESTIONS && !suggestions.contains(&spelling) {
            suggestions.push(spelling);
        }
    }
    Ok(Resolved::NotFound { suggestions })
}

/// Slash-separated, without a leading `./` or trailing slash. Whitespace is
/// kept: a file path names one file exactly, and ` a.rs` is not `a.rs`.
pub(crate) fn normalize(path: &str) -> String {
    let path = path.replace('\\', "/");
    let mut path = path.as_str();
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    path.trim_end_matches('/').to_owned()
}

/// `path:line` with a positive line number.
fn split_line(text: &str) -> Option<(&str, u32)> {
    let (path, line) = text.rsplit_once(':')?;
    let line: u32 = line.parse().ok().filter(|line| *line > 0)?;
    (!path.is_empty()).then_some((path, line))
}

const FILE_COLUMNS: &str = "f.id, f.path, f.key, f.lang, f.flags";

fn file_row(row: &Row<'_>, at: usize) -> rusqlite::Result<FileRef> {
    Ok(FileRef {
        id: row.get(at)?,
        path: row.get(at + 1)?,
        key: row.get(at + 2)?,
        lang: row.get(at + 3)?,
        flags: row.get::<_, Option<u32>>(at + 4)?.unwrap_or(0),
    })
}

pub(crate) fn file_by_path(snapshot: &ReadSnapshot<'_>, path: &str) -> Result<Option<FileRef>> {
    if path.is_empty() {
        return Ok(None);
    }
    let sql = format!("SELECT {FILE_COLUMNS} FROM files f WHERE f.path=?1");
    Ok(snapshot
        .connection()
        .prepare_cached(&sql)?
        .query_row([path], |row| file_row(row, 0))
        .optional()?)
}

/// `s.*` then the file columns, joined with the symbol's vocab name.
const SYMBOL_SELECT: &str = "SELECT s.id, s.key, v.tok, s.sig, s.kind, s.line, s.end_line,
    f.id, f.path, f.key, f.lang, f.flags, f.hash
    FROM sym s JOIN vocab v ON v.id = s.name JOIN files f ON f.id = s.file";

fn symbol_row(row: &Row<'_>) -> rusqlite::Result<SymbolRef> {
    let lower: String = row.get(2)?;
    let sig: Option<String> = row.get(3)?;
    Ok(SymbolRef {
        id: row.get(0)?,
        key: row.get(1)?,
        name: display_name(sig.as_deref(), &lower),
        kind: row
            .get::<_, Option<i64>>(4)?
            .and_then(SymbolKind::from_code),
        line: row.get::<_, Option<u32>>(5)?.unwrap_or(0),
        end_line: row.get::<_, Option<u32>>(6)?.unwrap_or(0),
        file: file_row(row, 7)?,
        sig,
        revision: row.get(12)?,
    })
}

/// Lightweight symbol span loaded per file for enclosing-symbol lookups.
#[derive(Clone, Debug)]
pub(crate) struct FileSymbol {
    pub id: i64,
    pub parent: Option<i64>,
    pub key: Vec<u8>,
    pub name: String,
    pub line: u32,
    pub end_line: u32,
    /// Whether another file can use it.
    pub exported: bool,
}

/// Load every symbol with a known span in `file_id`.
pub(crate) fn file_symbols(snapshot: &ReadSnapshot<'_>, file_id: i64) -> Result<Vec<FileSymbol>> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT s.id, s.parent, s.key, v.tok, s.sig, s.line, s.end_line, COALESCE(s.exported, 0)
         FROM sym s JOIN vocab v ON v.id = s.name
         WHERE s.file=?1 AND s.line IS NOT NULL AND s.end_line IS NOT NULL",
    )?;
    let rows = select.query_map([file_id], |row| {
        let lower: String = row.get(3)?;
        let sig: Option<String> = row.get(4)?;
        Ok(FileSymbol {
            id: row.get(0)?,
            parent: row.get(1)?,
            key: row.get(2)?,
            name: display_name(sig.as_deref(), &lower),
            line: row.get(5)?,
            end_line: row.get(6)?,
            exported: row.get::<_, i64>(7)? != 0,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The tightest symbol in `symbols` whose `[line, end_line]` spans `site_line`:
/// shortest span, then child over parent, then highest id.
pub(crate) fn tightest_enclosing(symbols: &[FileSymbol], site_line: u32) -> Option<&FileSymbol> {
    let spanning: Vec<&FileSymbol> = symbols
        .iter()
        .filter(|sym| sym.line <= site_line && site_line <= sym.end_line)
        .collect();
    spanning.iter().copied().min_by_key(|sym| {
        let has_child = spanning.iter().any(|child| child.parent == Some(sym.id));
        (
            sym.end_line.saturating_sub(sym.line),
            has_child,
            std::cmp::Reverse(sym.id),
        )
    })
}

/// The innermost symbol spanning `line` in `file`: the shortest span, and
/// of equal spans the one with no child spanning the line.
fn enclosing(snapshot: &ReadSnapshot<'_>, file: &FileRef, line: u32) -> Result<Option<SymbolRef>> {
    let sql = format!(
        "{SYMBOL_SELECT} WHERE s.file=?1 AND s.line<=?2 AND s.end_line>=?2
         ORDER BY (s.end_line - s.line),
           EXISTS(SELECT 1 FROM sym c WHERE c.file=?1 AND c.line<=?2 AND c.end_line>=?2
             AND c.parent=s.id),
           s.id DESC LIMIT 1"
    );
    Ok(snapshot
        .connection()
        .prepare_cached(&sql)?
        .query_row(params![file.id, line], symbol_row)
        .optional()?)
}

/// Every definition of a name, by path then line, up to [`MAX_DEFINITIONS`];
/// the flag says more exist. Qualified names (`module::symbol`, `Type::method`,
/// `pkg.mod.Class.method`) narrow by parent-symbol chain and file/module path.
pub(crate) fn symbols_named(
    snapshot: &ReadSnapshot<'_>,
    text: &str,
) -> Result<(Vec<SymbolRef>, bool)> {
    named_among(snapshot, None, text)
}

/// The definitions of a name in one file.
fn named_in_file(
    snapshot: &ReadSnapshot<'_>,
    file: &FileRef,
    text: &str,
) -> Result<(Vec<SymbolRef>, bool)> {
    named_among(snapshot, Some(file.id), text)
}

fn named_among(
    snapshot: &ReadSnapshot<'_>,
    file: Option<i64>,
    text: &str,
) -> Result<(Vec<SymbolRef>, bool)> {
    // PHP parts a namespace with `\`.
    let joined = text.trim_start_matches('\\').replace('\\', "::");
    let (qualifiers, name) = parse_qualified(&joined);
    let mut found = named_as(snapshot, file, &qualifiers, name)?;
    if found.0.is_empty() && !qualifiers.is_empty() {
        found = named_as(snapshot, file, &qualifiers, &format!("r#{name}"))?;
    }
    if found.0.is_empty() && !qualifiers.is_empty() {
        // `plot.growth` in R is a name in one piece.
        found = named_as(snapshot, file, &[], text)?;
    }
    if found.0.is_empty() {
        return named_in_full(snapshot, file, text);
    }
    if !qualifiers.is_empty() {
        // `task Driver::stop` gives a body to what `class Driver` declares.
        for symbol in named_in_full(snapshot, file, text)?.0 {
            let listed = Grammar::detect(&symbol.file.path).listed().is_some();
            if listed && found.0.iter().all(|known| known.id != symbol.id) {
                found.0.push(symbol);
            }
        }
        found.0.truncate(MAX_DEFINITIONS);
    }
    Ok(found)
}

/// The definitions whose own header writes the scope or sigil `text` does:
/// `s:save` in Vim, `shop::pay` in Lisp, `$count`.
fn named_in_full(
    snapshot: &ReadSnapshot<'_>,
    file: Option<i64>,
    text: &str,
) -> Result<(Vec<SymbolRef>, bool)> {
    let Some(name) = spelling::plain(text) else {
        for text in spelling::decorated(text) {
            let found = named_as(snapshot, file, &[], &text)?;
            if !found.0.is_empty() {
                return Ok(found);
            }
        }
        return Ok((Vec::new(), false));
    };
    let (mut found, capped) = named_as(snapshot, file, &[], name)?;
    let header = |symbol: &SymbolRef| symbol.sig.clone().unwrap_or_default();
    found.retain(|symbol| spelling::declares(&header(symbol), text));
    if found
        .iter()
        .any(|symbol| spelling::writes(&header(symbol), text))
    {
        found.retain(|symbol| spelling::writes(&header(symbol), text));
    }
    Ok((found, capped))
}

fn named_as(
    snapshot: &ReadSnapshot<'_>,
    file: Option<i64>,
    qualifiers: &[&str],
    name: &str,
) -> Result<(Vec<SymbolRef>, bool)> {
    let Some(token) = (!name.is_empty())
        .then(|| snapshot.token_id(&name.to_lowercase()))
        .transpose()?
        .flatten()
    else {
        return Ok((Vec::new(), false));
    };
    let scan = MAX_SCANNED_DEFINITIONS as i64 + 1;
    let (mut exact_both, mut exact_name, mut any, mut scanned) =
        (Vec::new(), Vec::new(), Vec::new(), 0usize);
    let sql = if qualifiers.is_empty() {
        "SELECT s.id, s.key, v.tok, s.sig, s.kind, s.line, s.end_line, f.id, f.path, f.key, f.lang, f.flags, f.hash, s.parent FROM sym s JOIN vocab v ON v.id = s.name JOIN files f ON f.id = s.file WHERE s.name=?1 AND (?3 IS NULL OR s.file=?3) ORDER BY f.path, s.line, s.id LIMIT ?2".to_owned()
    } else {
        "SELECT s.id, s.key, v.tok, s.sig, s.kind, s.line, s.end_line,
            f.id, f.path, f.key, f.lang, f.flags, f.hash, s.parent
            FROM sym s JOIN vocab v ON v.id = s.name JOIN files f ON f.id = s.file
            LEFT JOIN sym p ON p.id = s.parent LEFT JOIN vocab vp ON vp.id = p.name
            WHERE s.name=?1 AND (
              (s.parent IS NOT NULL AND (vp.tok = ?2
                OR (length(vp.tok) >= length(?2) + 2 AND substr(vp.tok, -length(?2) - 2) = '::' || ?2)
                OR (length(vp.tok) >= length(?2) + 1 AND substr(vp.tok, -length(?2) - 1) = '.' || ?2)))
              OR (s.parent IS NULL AND (?3 = '' OR instr(lower(replace(f.path, '-', '_')), ?3) > 0))
            ) AND (?5 IS NULL OR s.file=?5) ORDER BY f.path, s.line, s.id LIMIT ?4"
            .to_owned()
    };
    let mut select = snapshot.connection().prepare_cached(&sql)?;
    let mut rows = if qualifiers.is_empty() {
        select.query(params![token, scan, file])?
    } else {
        let last = qualifiers.last().copied().unwrap_or("");
        let last_norm = norm_segment(last);
        let needle = if last.eq_ignore_ascii_case("crate") || !last_norm.is_ascii() {
            ""
        } else {
            last_norm.as_str()
        };
        select.query(params![token, last.to_lowercase(), needle, scan, file])?
    };
    while let Some(row) = rows.next()? {
        let (symbol, parent) = (symbol_row(row)?, row.get::<_, Option<i64>>(13)?);
        scanned += 1;
        if scanned > MAX_SCANNED_DEFINITIONS
            || exact_both.len() > MAX_DEFINITIONS
            || (qualifiers.is_empty() && exact_name.len() > MAX_DEFINITIONS)
        {
            break;
        }
        let qual_exact = if qualifiers.is_empty() {
            false
        } else {
            let ancestors = ancestor_names(snapshot, parent)?;
            let Some(exact) = qualifiers_match(qualifiers, &symbol.file.path, &ancestors) else {
                continue;
            };
            exact
        };
        if symbol.name == name && qual_exact {
            exact_both.push(symbol);
        } else if symbol.name == name && exact_name.len() <= MAX_DEFINITIONS {
            exact_name.push(symbol);
        } else if any.len() <= MAX_DEFINITIONS {
            any.push(symbol);
        }
    }
    let mut found = if !exact_both.is_empty() {
        exact_both
    } else if !exact_name.is_empty() {
        exact_name
    } else {
        any
    };
    let capped = found.len() > MAX_DEFINITIONS || scanned > MAX_SCANNED_DEFINITIONS;
    found.truncate(MAX_DEFINITIONS);
    Ok((found, capped))
}

/// Walk up a symbol's parent chain (outermost first), bounded against cycles.
pub(crate) fn ancestor_names(
    snapshot: &ReadSnapshot<'_>,
    mut parent: Option<i64>,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut select = snapshot.connection().prepare_cached(
        "SELECT s.parent, v.tok, s.sig FROM sym s JOIN vocab v ON v.id = s.name WHERE s.id=?1",
    )?;
    for _ in 0..8 {
        let Some(id) = parent else { break };
        let Some((next, lower, sig)) = select
            .query_row([id], |r| {
                Ok((
                    r.get(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
            .optional()?
        else {
            break;
        };
        out.push(display_name(sig.as_deref(), &lower));
        parent = next;
    }
    out.reverse();
    Ok(out)
}

/// `(has_parent, normalized_qualifiers)` for a resolved symbol.
pub(crate) fn symbol_scope(
    snapshot: &ReadSnapshot<'_>,
    symbol: &SymbolRef,
) -> Result<(bool, Vec<String>)> {
    let parent: Option<i64> = snapshot
        .connection()
        .prepare_cached("SELECT parent FROM sym WHERE id=?1")?
        .query_row([symbol.id], |r| r.get(0))
        .optional()?
        .flatten();
    let mut out: Vec<String> = file_module_segments(&symbol.file.path)
        .into_iter()
        .map(norm_segment)
        .collect();
    for anc in ancestor_names(snapshot, parent)? {
        out.extend(split_symbol_segments(&anc).into_iter().map(norm_segment));
    }
    Ok((parent.is_some(), out))
}

/// Names of indexed symbols close to `text`, best first.
fn symbol_suggestions(snapshot: &ReadSnapshot<'_>, text: &str) -> Result<Vec<String>> {
    let (qualifiers, name) = parse_qualified(text);
    let lower = name.to_lowercase();
    if lower.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<String> = Vec::new();
    if !qualifiers.is_empty() {
        for sym in symbols_named(snapshot, name)?.0 {
            if out.len() >= MAX_SUGGESTIONS {
                break;
            }
            if let Some(scope) = symbol_scope(snapshot, &sym)?.1.last() {
                let shown = format!("{scope}::{}", sym.name);
                if !out.contains(&shown) {
                    out.push(shown);
                }
            }
        }
    }
    let mut sig = snapshot
        .connection()
        .prepare_cached("SELECT sig FROM sym WHERE name=?1 ORDER BY id LIMIT 1")?;
    for (id, text) in crate::search::spellings(snapshot, &lower)? {
        if out.len() >= MAX_SUGGESTIONS {
            break;
        }
        let Some(signature) = sig
            .query_row([id], |r| r.get::<_, Option<String>>(0))
            .optional()?
        else {
            continue;
        };
        let shown = display_name(signature.as_deref(), &text);
        if !out.contains(&shown) {
            out.push(shown);
        }
    }
    Ok(out)
}

/// Indexed paths with the same file name, or in the same directory.
fn path_suggestions(snapshot: &ReadSnapshot<'_>, path: &str) -> Result<Vec<String>> {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.is_empty() {
        return Ok(Vec::new());
    }
    let conn = snapshot.connection();
    let mut out = Vec::new();
    let mut by_name = conn.prepare_cached(
        "SELECT path FROM files WHERE path=?1 OR path LIKE '%/' || ?2 ESCAPE '\\'
         ORDER BY length(path), path LIMIT ?3",
    )?;
    let escaped = escape_like(name);
    let rows = by_name.query_map(params![name, escaped, MAX_SUGGESTIONS as i64], |row| {
        row.get(0)
    })?;
    for row in rows {
        out.push(row?);
    }
    let dir = dir_of(path);
    if out.is_empty() && !dir.is_empty() {
        let mut in_dir = conn.prepare_cached(
            "SELECT path FROM files WHERE path > ?1 AND path < ?2 ORDER BY path LIMIT ?3",
        )?;
        let (low, high) = (format!("{dir}/"), format!("{dir}0"));
        for row in in_dir.query_map(params![low, high, MAX_SUGGESTIONS as i64], |row| row.get(0))? {
            out.push(row?);
        }
    }
    Ok(out)
}

fn escape_like(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}
