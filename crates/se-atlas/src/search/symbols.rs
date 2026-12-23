//! Symbol definitions from the index: those a matched word names, those a
//! literal names (`app-server`, `QueryReader::new`, `Reader.open`), and the
//! labelled guesses offered when nothing matched.
use crate::index::{
    Result,
    extract::{
        SymbolKind,
        declared::{norm_segment, parse_qualified, qualifiers_match},
        display_name,
        generic::spelling,
    },
    store::ReadSnapshot,
};
use crate::query::{
    made::{Judge, settled},
    target::ancestor_names,
};
use crate::search::{
    Hit, HitField, HitSource, MatchKind, Scope,
    confirm::Covers,
    index::Plan,
    query::Literal,
    rank::{Candidate, Candidates},
    read::{FileRow, FileRows},
};
use rusqlite::Connection;
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

/// Symbol rows read per matched token.
const SYMBOLS_PER_TOKEN: i64 = 512;
const SCOPED_SYMBOLS_PER_TOKEN: i64 = 8_192;
/// Fields and enum values come last, so they never use up the row cap.
const BY_NAME: &str = "SELECT file, line, kind, sig, accuracy FROM sym WHERE name=?1
 ORDER BY kind IN (21, 22), file, line LIMIT ?2";
/// Definitions named `?1` whose parent matches `?2` (exact or trailing `::` / `.`
/// segment), or top-level definitions whose path matches module name `?3` (empty
/// when non-ASCII so Rust's Unicode check decides).
const BY_NAME_IN_CONTEXT: &str = "SELECT s.file, s.line, s.kind, s.sig, s.accuracy, s.parent, f.path
 FROM sym s JOIN files f ON f.id = s.file LEFT JOIN sym p ON p.id = s.parent LEFT JOIN vocab v ON v.id = p.name
 WHERE s.name=?1 AND (v.tok = ?2
   OR (length(v.tok) >= length(?2) + 2 AND substr(v.tok, -length(?2) - 2) = '::' || ?2)
   OR (length(v.tok) >= length(?2) + 1 AND substr(v.tok, -length(?2) - 1) = '.' || ?2)
   OR (s.parent IS NULL AND (?3 = '' OR instr(lower(replace(f.path, '-', '_')), ?3) > 0)))
 ORDER BY s.kind IN (21, 22), s.file, s.line LIMIT ?4";

/// The limit applies before the scope filter, so a filtered search reads
/// further to find definitions inside its scope.
fn limit(scope: &Scope) -> i64 {
    if scope.filters() {
        SCOPED_SYMBOLS_PER_TOKEN
    } else {
        SYMBOLS_PER_TOKEN
    }
}

/// One `sym` row: file, line, kind code, declaration header and accuracy.
type SymbolRow = (i64, i64, i64, Option<String>, Option<i64>);

fn symbol_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SymbolRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
    ))
}

/// Whether leaving a row out past the cap loses a definition. A field's or
/// enum value's line is still found by its text.
fn declares(symbol: &SymbolRow) -> bool {
    !SymbolKind::from_code(symbol.2).is_some_and(SymbolKind::is_member)
}

/// Give a name passed to a macro the kind the macro gives it; false for one
/// the macro only uses.
fn settle(
    judge: &mut Judge,
    conn: &Connection,
    path: &str,
    symbol: &mut SymbolRow,
) -> Result<bool> {
    let row = (symbol.2, symbol.3.as_deref(), symbol.4);
    let kind = settled(judge, conn, path, row)?;
    symbol.2 = kind.unwrap_or(symbol.2);
    Ok(kind.is_some())
}

fn candidate(plan: &Plan, row: &FileRow, symbol: SymbolRow, file: i64) -> Candidate {
    let (_, line, kind, sig, _) = symbol;
    let line = u32::try_from(line).unwrap_or(0);
    let mut candidate = Candidate::new(file, &row.path, line, HitField::Symbol, plan.terms);
    candidate.symbol_kind = SymbolKind::from_code(kind);
    candidate.text = sig.unwrap_or_default();
    candidate
}

/// Symbol definitions named by a matched token. Returns the files holding one
/// and whether any token hit the symbol row cap.
pub(crate) fn token_hits(
    conn: &Connection,
    plan: &Plan,
    scope: &Scope,
    rows: &mut FileRows<'_>,
    candidates: &mut Candidates,
) -> Result<(HashSet<i64>, bool)> {
    let mut files = HashSet::new();
    let mut truncated = false;
    let cap = limit(scope);
    let cap_usize = usize::try_from(cap).unwrap_or(usize::MAX);
    let mut judge = Judge::default();
    let mut select = conn.prepare_cached(BY_NAME)?;
    for token in &plan.symbol_tokens {
        for (seen, symbol) in select
            .query_map(rusqlite::params![token.id, cap + 1], symbol_row)?
            .enumerate()
        {
            let mut symbol = symbol?;
            // A member named by one word of a description is only noise beside
            // the declarations; its line is still found by its text.
            let whole = token.full || plan.terms < 2;
            if seen >= cap_usize || !(whole || declares(&symbol)) {
                truncated |= declares(&symbol);
                break;
            }
            let file = symbol.0;
            let Some(row) = rows.admitted(file, scope)? else {
                continue;
            };
            if !settle(&mut judge, conn, &row.path, &mut symbol)? || !(whole || declares(&symbol)) {
                continue;
            }
            let mut candidate = candidate(plan, &row, symbol, file);
            candidate.exact_case = plan
                .query_exact_word
                .as_deref()
                .is_some_and(|w| display_name(Some(&candidate.text), &w.to_ascii_lowercase()) == w);
            plan.apply(&mut candidate, token.covers, token.hit);
            candidate.full_compact = token.full;
            candidates.add(candidate);
            files.insert(file);
        }
    }
    Ok((files, truncated))
}

/// Definitions another spelling of `text` names: `brand` for `--brand`, or
/// `s:save` and `shop::pay` for what is declared with that scope.
fn respelled(snapshot: &ReadSnapshot<'_>, text: &str, cap: i64) -> Result<Vec<SymbolRow>> {
    let mut by_name = snapshot.connection().prepare_cached(BY_NAME)?;
    let mut named = |name: &str| -> Result<Vec<SymbolRow>> {
        let Some(id) = snapshot.token_id(name)? else {
            return Ok(Vec::new());
        };
        let rows = by_name.query_map(rusqlite::params![id, cap], symbol_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    };
    let mut found = Vec::new();
    for name in spelling::decorated(text) {
        found.extend(named(&name)?);
    }
    if found.is_empty()
        && let Some(name) = spelling::plain(text)
    {
        found = named(name)?;
        found.retain(|symbol| spelling::declares(symbol.3.as_deref().unwrap_or_default(), text));
    }
    Ok(found)
}

/// Symbol definitions a literal names: the literal as one name, or a
/// qualified name whose last segment is the symbol and whose qualifier ends
/// in its parent's name. Only that last qualifier segment is compared; for a
/// top-level definition it names the module, so it must match the file's
/// stem or directory. A hit must satisfy every literal of the query.
/// Returns the files holding one and whether any symbol lookup hit its cap.
pub(crate) fn literal_hits(
    snapshot: &ReadSnapshot<'_>,
    plan: &Plan,
    literals: &[Literal],
    scope: &Scope,
    rows: &mut FileRows<'_>,
    candidates: &mut Candidates,
) -> Result<(HashSet<i64>, bool)> {
    let conn = snapshot.connection();
    let mut by_name = conn.prepare_cached(BY_NAME)?;
    let mut in_context = conn.prepare_cached(BY_NAME_IN_CONTEXT)?;
    let mut by_place: HashMap<(i64, i64), Candidate> = HashMap::new();
    let mut judge = Judge::default();
    let mut truncated = false;
    let cap = limit(scope);
    let cap_usize = usize::try_from(cap).unwrap_or(usize::MAX);
    for (offset, literal) in literals.iter().enumerate() {
        let term = plan.words + offset;
        let Some(pattern) = plan
            .patterns
            .iter()
            .find(|pattern| pattern.covers == Covers::Term(term))
        else {
            continue;
        };
        let mut found: Vec<SymbolRow> = Vec::new();
        if let Some(id) = snapshot.token_id(&literal.text)? {
            for (seen, symbol) in by_name
                .query_map(rusqlite::params![id, cap + 1], symbol_row)?
                .enumerate()
            {
                let symbol = symbol?;
                if seen >= cap_usize {
                    truncated |= declares(&symbol);
                    break;
                }
                found.push(symbol);
            }
        }
        let (qualifiers, qname) = parse_qualified(&literal.text);
        let word = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_');
        if !qualifiers.is_empty()
            && word(qname)
            && qualifiers.iter().all(|q| word(q))
            && let Some(id) = snapshot.token_id(qname)?
        {
            let last = qualifiers.last().copied().unwrap_or("");
            let last_norm = norm_segment(last);
            let path_needle = if last.eq_ignore_ascii_case("crate") || !last_norm.is_ascii() {
                ""
            } else {
                last_norm.as_str()
            };
            let named =
                in_context.query_map(rusqlite::params![id, last, path_needle, cap + 1], |row| {
                    Ok((
                        symbol_row(row)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, String>(6)?,
                    ))
                })?;
            for (seen, symbol) in named.enumerate() {
                let (symbol, parent_id, path) = symbol?;
                if seen >= cap_usize {
                    truncated |= declares(&symbol);
                    break;
                }
                let ancestors = ancestor_names(snapshot, parent_id)?;
                if qualifiers_match(&qualifiers, &path, &ancestors).is_some() {
                    found.push(symbol);
                }
            }
        }
        if found.is_empty() {
            found = respelled(snapshot, &literal.text, cap)?;
        }
        for mut symbol in found {
            let place = (symbol.0, symbol.1);
            if let Some(known) = by_place.get_mut(&place) {
                known.record(term, pattern.hit);
                continue;
            }
            let Some(row) = rows.admitted(symbol.0, scope)? else {
                continue;
            };
            if !settle(&mut judge, conn, &row.path, &mut symbol)? {
                continue;
            }
            let mut candidate = candidate(plan, &row, symbol, place.0);
            plan.match_text(&candidate.text.clone(), &mut candidate);
            candidate.record(term, pattern.hit);
            candidate.full_compact |= pattern.full;
            by_place.insert(place, candidate);
        }
    }
    let mut files = HashSet::new();
    for candidate in by_place.into_values() {
        if plan.satisfied(&candidate) {
            files.insert(candidate.file);
            candidates.add(candidate);
        }
    }
    Ok((files, truncated))
}

/// Up to three labelled close spellings, each placed at its first symbol
/// definition or first file in scope.
pub(crate) fn guesses(
    snapshot: &ReadSnapshot<'_>,
    plan: &Plan,
    scope: &Scope,
    rows: &mut FileRows<'_>,
) -> Result<Vec<Hit>> {
    let mut out: Vec<Hit> = Vec::new();
    let mut seen = HashSet::new();
    let mut symbols = snapshot.connection().prepare_cached(
        "SELECT file, line, kind FROM sym WHERE name=?1
         ORDER BY kind IN (21, 22), file, line LIMIT 16",
    )?;
    for token in &plan.near {
        if out.len() == 3 || !seen.insert(token.id) {
            continue;
        }
        let mut place = None;
        let found = symbols.query_map([token.id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        for symbol in found {
            let (file, line, kind) = symbol?;
            if let Some(row) = rows.admitted(file, scope)? {
                let line = u32::try_from(line).unwrap_or(0);
                place = Some((row, line, HitField::Symbol, SymbolKind::from_code(kind)));
                break;
            }
        }
        if place.is_none() {
            place = first_file(snapshot, token.id, scope, rows)?
                .map(|row| (row, 0, HitField::Path, None));
        }
        if let Some((row, line, field, symbol_kind)) = place {
            out.push(Hit {
                path: row.path.clone(),
                line,
                field,
                symbol_kind,
                text: token.text.clone(),
                match_kind: MatchKind::Guess,
                terms_matched: 0,
                terms: plan.terms,
                words: Vec::new(),
                score: 0,
                source: HitSource::Index,
            });
        }
    }
    Ok(out)
}

fn first_file(
    snapshot: &ReadSnapshot<'_>,
    token: i64,
    scope: &Scope,
    rows: &mut FileRows<'_>,
) -> Result<Option<Rc<FileRow>>> {
    for (file, _) in snapshot.read_postings(token)? {
        if let Some(row) = rows.admitted(file, scope)? {
            return Ok(Some(row));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualified_literals_match_symbols_and_modules() {
        assert_eq!(
            parse_qualified("queryreader::new"),
            (vec!["queryreader"], "new")
        );
        assert_eq!(
            parse_qualified("crate::store::reader.open"),
            (vec!["store", "reader"], "open")
        );
        assert!(qualifiers_match(&["reader"], "a.rs", &["crate::queryreader".into()]).is_none());
        assert!(qualifiers_match(&["store"], "src/store/mod.rs", &[]).is_some());
        assert!(qualifiers_match(&["store"], "src/store.rs", &["reader".into()]).is_none());
        let invoice = "src/com/shop/Invoice.java";
        assert!(qualifiers_match(&["com", "shop"], invoice, &[]).is_some());
        assert!(qualifiers_match(&["com", "bank"], invoice, &[]).is_none());
        assert!(qualifiers_match(&["shop"], "src/shop/invoice.rs", &[]).is_none());
    }

    #[test]
    fn symbol_kind_codes_round_trip_exhaustively() {
        let all = [
            SymbolKind::Module,
            SymbolKind::Function,
            SymbolKind::Method,
            SymbolKind::Struct,
            SymbolKind::Enum,
            SymbolKind::Interface,
            SymbolKind::Impl,
            SymbolKind::Class,
            SymbolKind::Type,
            SymbolKind::Const,
            SymbolKind::Variable,
            SymbolKind::Macro,
            SymbolKind::Namespace,
            SymbolKind::Section,
            SymbolKind::Table,
            SymbolKind::Key,
            SymbolKind::Item,
            SymbolKind::Target,
            SymbolKind::Stage,
            SymbolKind::Test,
            SymbolKind::Variant,
            SymbolKind::Field,
        ];
        for kind in all {
            let expected = match kind {
                SymbolKind::Module => 1,
                SymbolKind::Function => 2,
                SymbolKind::Method => 3,
                SymbolKind::Struct => 4,
                SymbolKind::Enum => 5,
                SymbolKind::Interface => 6,
                SymbolKind::Impl => 7,
                SymbolKind::Class => 8,
                SymbolKind::Type => 9,
                SymbolKind::Const => 10,
                SymbolKind::Variable => 11,
                SymbolKind::Macro => 12,
                SymbolKind::Namespace => 13,
                SymbolKind::Section => 14,
                SymbolKind::Table => 15,
                SymbolKind::Key => 16,
                SymbolKind::Item => 17,
                SymbolKind::Target => 18,
                SymbolKind::Stage => 19,
                SymbolKind::Test => 20,
                SymbolKind::Variant => 21,
                SymbolKind::Field => 22,
            };
            assert_eq!(kind.code(), expected);
            assert_eq!(SymbolKind::from_code(expected), Some(kind));
        }
        assert_eq!(SymbolKind::from_code(0), None);
        assert_eq!(SymbolKind::from_code(23), None);
    }
}
