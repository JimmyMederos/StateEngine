//! Whether a macro call really declares the names it passes.
//!
//! The index records every name an item-position macro call leads an argument
//! with, and notes in each macro's signature what its rules declare. The two
//! meet here, inside one snapshot, so moving a macro to another file never
//! leaves a stale answer behind.
use crate::index::{
    Result,
    extract::{
        Symbol, SymbolKind,
        rust::macros::{CallArg, Makes, made_by, makes_of},
    },
};
use rusqlite::Connection;
use std::collections::HashMap;

/// Same-named macros read for one call.
const MAX_MACROS: i64 = 64;

/// What the macro's own rules say of one argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// They declare it, as this kind; an enum value names its enum.
    Declares {
        kind: SymbolKind,
        owner: Option<String>,
    },
    /// They only use it: `impl_display!(Name)`.
    Uses,
    /// No macro of that name is indexed, so the call may declare it.
    Unknown,
}

/// Reads each macro's rules once per answer.
#[derive(Default)]
pub(crate) struct Judge {
    macros: HashMap<String, Vec<(String, Vec<Makes>)>>,
}

impl Judge {
    /// Judge the argument `arg` of a call in `path`, recorded as `sig`. When
    /// several macros share the name, the ones nearest the call decide.
    pub fn verdict(
        &mut self,
        conn: &Connection,
        path: &str,
        sig: &str,
        arg: CallArg,
    ) -> Result<Verdict> {
        let Some(name) = made_by(sig) else {
            return Ok(Verdict::Unknown);
        };
        if !self.macros.contains_key(name) {
            self.macros
                .insert(name.to_owned(), macros_named(conn, name)?);
        }
        let known = &self.macros[name];
        let Some(nearest) = known.iter().map(|(at, _)| shared(at, path)).max() else {
            return Ok(Verdict::Unknown);
        };
        let made = known
            .iter()
            .filter(|(at, _)| shared(at, path) == nearest)
            .flat_map(|(_, makes)| makes)
            .find(|makes| makes.covers(arg));
        Ok(match made {
            Some(makes) => Verdict::Declares {
                kind: makes.kind,
                owner: makes.owner.clone(),
            },
            None => Verdict::Uses,
        })
    }
}

/// The kind of a freshly extracted `symbol` of `path`, or `None` for a name a
/// macro call only uses, or may only use.
pub(crate) fn settled_symbol(
    judge: &mut Judge,
    conn: &Connection,
    path: &str,
    symbol: &Symbol,
) -> Result<Option<SymbolKind>> {
    let Some(arg) = symbol.made else {
        return Ok(Some(symbol.kind));
    };
    Ok(match judge.verdict(conn, path, &symbol.sig, arg)? {
        Verdict::Declares { kind, .. } => Some(kind),
        Verdict::Uses | Verdict::Unknown => None,
    })
}

/// The kind of the symbol stored as `(kind, sig, accuracy)` in `path`, or
/// `None` for a name a macro call only uses.
pub(crate) fn settled(
    judge: &mut Judge,
    conn: &Connection,
    path: &str,
    (kind, sig, accuracy): (i64, Option<&str>, Option<i64>),
) -> Result<Option<i64>> {
    let Some(arg) = accuracy.and_then(CallArg::from_code) else {
        return Ok(Some(kind));
    };
    Ok(match judge.verdict(conn, path, sig.unwrap_or(""), arg)? {
        Verdict::Declares { kind, .. } => Some(kind.code()),
        Verdict::Uses | Verdict::Unknown => None,
    })
}

fn macros_named(conn: &Connection, name: &str) -> Result<Vec<(String, Vec<Makes>)>> {
    let mut select = conn.prepare_cached(
        "SELECT f.path, s.sig FROM vocab v JOIN sym s ON s.name = v.id
         JOIN files f ON f.id = s.file
         WHERE v.tok=?1 AND s.kind=?2 ORDER BY f.path, s.line LIMIT ?3",
    )?;
    let rows = select.query_map(
        rusqlite::params![name.to_lowercase(), SymbolKind::Macro.code(), MAX_MACROS],
        |row| {
            let sig: Option<String> = row.get(1)?;
            Ok((row.get(0)?, sig.as_deref().map_or_else(Vec::new, makes_of)))
        },
    )?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// How many leading path parts two files share; a file shares one more with
/// itself.
fn shared(a: &str, b: &str) -> usize {
    let common = a
        .split('/')
        .zip(b.split('/'))
        .take_while(|(a, b)| a == b)
        .count();
    common + usize::from(a == b)
}
