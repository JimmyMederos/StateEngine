//! Positional target resolution, shared by every query.
//!
//! An automatic target is tried, inside one snapshot, as: an indexed path
//! (a path the private-file policy denies is refused, never looked up), then
//! `path:line` for the innermost symbol spanning that line (the file itself
//! when none does), then `path::name` for the definitions of a name in one
//! file, then an exact symbol name (case-insensitive, optionally
//! qualified as `Parent::name` or `Parent.name`). A name that is both a
//! declaration and some type's field or enum value is the declaration. When
//! nothing matches, up to three close spellings come back: the named type's
//! own members first, then the typo-tolerant matcher's.
pub(crate) use super::pick::symbols_named;
pub use super::pick::{Namesakes, namesakes};

use super::{
    TargetOf,
    pick::{named_in_file, path_suggestions, symbol_suggestions},
};
use crate::index::{
    Result,
    extract::{
        SymbolKind,
        declared::{file_module_segments, norm_segment, split_symbol_segments},
        display_name,
    },
    policy,
    store::{ReadSnapshot, Reader},
};
use rusqlite::{OptionalExtension, Row, params};
use std::collections::{BTreeSet, HashSet};

/// Close spellings offered for a target that matched nothing.
pub const MAX_SUGGESTIONS: usize = 3;
/// Definitions kept for one name.
pub const MAX_DEFINITIONS: usize = 64;
/// Definitions of one name judged for an exact spelling.
pub const MAX_SCANNED_DEFINITIONS: usize = 4_096;
/// The codes of kinds that share a name with a declaration without being one:
/// members, and the headings, keys and items of documents and data files.
pub(super) const LESSER_KINDS: &str = "(14, 16, 17, 21, 22)";
/// The codes of [`SymbolKind::is_member`] kinds, as a SQL list.
pub(crate) const MEMBER_KINDS: &str = "(21, 22)";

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
    /// The type a field or enum value belongs to; `None` for anything else.
    pub owner: Option<Owner>,
}

impl SymbolRef {
    /// Whether this is a field or an enum value rather than a declaration.
    pub fn is_member(&self) -> bool {
        self.kind.is_some_and(SymbolKind::is_member)
    }
}

/// The declaration a member stands in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub name: String,
    pub line: u32,
    pub end_line: u32,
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
        // `Envelope.key` is a field, though a file could be named so.
        let (symbols, capped) = if text.contains(['/', '\\']) {
            (Vec::new(), false)
        } else {
            symbols_named(snapshot, text)?
        };
        let mut held = !symbols.is_empty();
        for symbol in &symbols {
            held &= symbol_scope(snapshot, symbol)?.0;
        }
        return Ok(if held {
            Resolved::Symbols { symbols, capped }
        } else {
            Resolved::Refused { path }
        });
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
pub(super) const SYMBOL_SELECT: &str =
    "SELECT s.id, s.key, v.tok, s.sig, s.kind, s.line, s.end_line,
    f.id, f.path, f.key, f.lang, f.flags, f.hash
    FROM sym s JOIN vocab v ON v.id = s.name JOIN files f ON f.id = s.file";

pub(super) fn symbol_row(row: &Row<'_>) -> rusqlite::Result<SymbolRef> {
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
        owner: None,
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
}

/// Load every declaration with a known span in `file_id`. Fields and enum
/// values enclose nothing, so the type around them does.
pub(crate) fn file_symbols(snapshot: &ReadSnapshot<'_>, file_id: i64) -> Result<Vec<FileSymbol>> {
    let mut select = snapshot.connection().prepare_cached(&format!(
        "SELECT s.id, s.parent, s.key, v.tok, s.sig, s.line, s.end_line
         FROM sym s JOIN vocab v ON v.id = s.name
         WHERE s.file=?1 AND s.line IS NOT NULL AND s.end_line IS NOT NULL
           AND COALESCE(s.kind, 0) NOT IN {MEMBER_KINDS}"
    ))?;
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
/// of equal spans the one with no child spanning the line. A type written on
/// one line with its members is the type.
fn enclosing(snapshot: &ReadSnapshot<'_>, file: &FileRef, line: u32) -> Result<Option<SymbolRef>> {
    let sql = format!(
        "{SYMBOL_SELECT} WHERE s.file=?1 AND s.line<=?2 AND s.end_line>=?2
         ORDER BY s.kind IN {MEMBER_KINDS} AND EXISTS(
             SELECT 1 FROM sym p WHERE p.id=s.parent AND p.line=s.line),
           (s.end_line - s.line),
           EXISTS(SELECT 1 FROM sym c WHERE c.file=?1 AND c.line<=?2 AND c.end_line>=?2
             AND c.parent=s.id AND c.line>s.line),
           s.id DESC LIMIT 1"
    );
    let found = snapshot
        .connection()
        .prepare_cached(&sql)?
        .query_row(params![file.id, line], symbol_row)
        .optional()?;
    let mut found: Vec<SymbolRef> = found.into_iter().collect();
    attach_owners(snapshot, &mut found)?;
    Ok(found.pop())
}

/// Give each member the declaration it stands in.
pub(super) fn attach_owners(snapshot: &ReadSnapshot<'_>, symbols: &mut [SymbolRef]) -> Result<()> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT v.tok, p.sig, p.line, p.end_line FROM sym s JOIN sym p ON p.id = s.parent
         JOIN vocab v ON v.id = p.name WHERE s.id=?1",
    )?;
    for symbol in symbols {
        if !symbol.is_member() || symbol.owner.is_some() {
            continue;
        }
        symbol.owner = select
            .query_row([symbol.id], |row| {
                let sig: Option<String> = row.get(1)?;
                Ok(Owner {
                    name: display_name(sig.as_deref(), &row.get::<_, String>(0)?),
                    line: row.get::<_, Option<u32>>(2)?.unwrap_or(0),
                    end_line: row.get::<_, Option<u32>>(3)?.unwrap_or(0),
                })
            })
            .optional()?;
    }
    Ok(())
}

/// The files naming a type that holds one of the target's fields or enum
/// values; `None` for any other target.
pub(crate) fn owner_holders(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
) -> Result<Option<HashSet<i64>>> {
    let symbols = target.symbols();
    if symbols.is_empty() || !symbols.iter().all(SymbolRef::is_member) {
        return Ok(None);
    }
    let owners: BTreeSet<String> = symbols
        .iter()
        .filter_map(|symbol| symbol.owner.as_ref())
        .map(|owner| owner.name.to_lowercase())
        .collect();
    let mut holding = HashSet::new();
    for owner in owners {
        if let Some(token) = snapshot.token_id(&owner)? {
            let postings = snapshot.read_postings(token)?;
            holding.extend(postings.into_iter().map(|(file, _)| file));
        }
    }
    Ok(Some(holding))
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
