//! Close spellings offered for a target that matched nothing.
use super::named::{is_data, symbols_named};
use crate::index::{
    Result,
    extract::{declared::parse_qualified, display_name},
    store::ReadSnapshot,
};
use crate::query::{
    dir_of,
    target::{MAX_SUGGESTIONS, symbol_scope},
};
use crate::search::{max_distance, osa_distance};
use rusqlite::{OptionalExtension, params};

/// Names of indexed symbols close to `text`, best first: members of the type
/// it names, then the same name elsewhere, then close spellings.
pub(in crate::query) fn symbol_suggestions(
    snapshot: &ReadSnapshot<'_>,
    text: &str,
) -> Result<Vec<String>> {
    let (qualifiers, name) = parse_qualified(text);
    let lower = name.to_lowercase();
    if lower.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<String> = Vec::new();
    if let Some(owner) = qualifiers.last() {
        let members = members_of(snapshot, owner, &lower)?;
        out.extend(members.close);
        for sym in symbols_named(snapshot, name)?.0 {
            if out.len() >= MAX_SUGGESTIONS {
                break;
            }
            // A heading or a data key is no `Type::name`.
            if !is_data(&sym)
                && let Some(scope) = symbol_scope(snapshot, &sym)?.1.last()
            {
                let shown = format!("{scope}::{}", sym.name);
                if !out.contains(&shown) {
                    out.push(shown);
                }
            }
        }
        for shown in members.others {
            if out.len() < MAX_SUGGESTIONS && !out.contains(&shown) {
                out.push(shown);
            }
        }
        if members.known {
            // The type is real: spellings from anywhere else only mislead.
            out.truncate(MAX_SUGGESTIONS);
            return Ok(out);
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

/// Members of one type compared for a close spelling.
const MAX_COMPARED: i64 = 2_000;

/// What a type holds, as `Type::name`.
#[derive(Default)]
struct Members {
    /// The type is indexed and holds something.
    known: bool,
    /// Those a typo away, then those sharing a word with the name asked for.
    close: Vec<String>,
    /// Its first others, in declaration order.
    others: Vec<String>,
}

fn members_of(snapshot: &ReadSnapshot<'_>, owner: &str, lower: &str) -> Result<Members> {
    let mut out = Members::default();
    let Some(token) = snapshot.token_id(&owner.to_lowercase())? else {
        return Ok(out);
    };
    let mut select = snapshot.connection().prepare_cached(
        "SELECT v.tok, c.sig, vp.tok, p.sig
         FROM sym p JOIN sym c ON c.parent = p.id AND c.file = p.file
         JOIN vocab v ON v.id = c.name JOIN vocab vp ON vp.id = p.name
         WHERE p.name=?1 ORDER BY c.file, c.line LIMIT ?2",
    )?;
    let rows = select.query_map(params![token, MAX_COMPARED], |row| {
        let name: String = row.get(0)?;
        let sig: Option<String> = row.get(1)?;
        let holder: String = row.get(2)?;
        let holder_sig: Option<String> = row.get(3)?;
        let holder = display_name(holder_sig.as_deref(), &holder);
        let shown = format!("{holder}::{}", display_name(sig.as_deref(), &name));
        Ok((name, shown))
    })?;
    let words: Vec<&str> = lower.split('_').filter(|word| word.len() > 2).collect();
    let mut close: Vec<(usize, String)> = Vec::new();
    for row in rows {
        let (name, shown) = row?;
        out.known = true;
        let typos = osa_distance(lower, &name, max_distance(lower.len()));
        let related = words.iter().any(|word| name.contains(word)) || lower.contains(&name);
        // Any typo outranks any shared word.
        let rank = typos.or_else(|| related.then_some(usize::MAX));
        match rank {
            Some(rank) if !close.iter().any(|(_, known)| *known == shown) => {
                close.push((rank, shown));
            }
            None if out.others.len() < MAX_SUGGESTIONS && !out.others.contains(&shown) => {
                out.others.push(shown);
            }
            _ => {}
        }
    }
    close.sort_by_key(|(rank, _)| *rank);
    close.truncate(MAX_SUGGESTIONS);
    out.close = close.into_iter().map(|(_, shown)| shown).collect();
    Ok(out)
}

/// Indexed paths with the same file name, or in the same directory.
pub(in crate::query) fn path_suggestions(
    snapshot: &ReadSnapshot<'_>,
    path: &str,
) -> Result<Vec<String>> {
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
