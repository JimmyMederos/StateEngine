//! What a scan for uses must know of its target before it reads a line.
use super::{
    SymbolRef, TargetOf,
    target::{MEMBER_KINDS, symbol_scope},
};
use crate::index::{
    Result,
    extract::{
        Grammar, SymbolKind,
        declared::{norm_segment, split_symbol_segments},
        generic::spelling,
    },
    store::ReadSnapshot,
};
use crate::search::{ref_lines::TargetProfile, ref_members::Member};
use std::collections::{BTreeSet, HashSet};

/// How a target is used, and the scopes that may stand before its name.
pub(crate) fn scan_profile(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
) -> Result<(TargetProfile, HashSet<String>)> {
    use SymbolKind as S;
    let TargetOf::Symbols { symbols, .. } = target else {
        return Ok((TargetProfile::File, HashSet::new()));
    };
    if let Some(first) = symbols
        .first()
        .filter(|_| symbols.iter().all(SymbolRef::is_member))
    {
        // Only its type makes a name this member; a module never does.
        let owners = symbols
            .iter()
            .filter_map(|symbol| symbol.owner.as_ref())
            .flat_map(|owner| split_symbol_segments(&owner.name))
            .map(norm_segment)
            .collect();
        let member = if first.kind == Some(S::Variant) {
            Member::Variant
        } else {
            Member::Field
        };
        return Ok((TargetProfile::Member(member), owners));
    }
    let (mut quals, mut has_parent) = (HashSet::new(), false);
    for sym in symbols {
        let (parent, scopes) = symbol_scope(snapshot, sym)?;
        has_parent |= parent;
        quals.extend(scopes);
        if let Some(header) = &sym.sig {
            let grammar = Grammar::detect(&sym.file.path);
            quals.extend(spelling::scopes(grammar, header, &sym.name));
        }
    }
    if !has_parent && symbols.iter().any(|s| s.file.path == "src/lib.rs") {
        // With no manifest indexed, any qualifier may be the crate's name.
        let named: bool = snapshot.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM files WHERE path='Cargo.toml')",
            [],
            |row| row.get(0),
        )?;
        if !named {
            quals.clear();
        }
    }
    let ks: Vec<S> = symbols.iter().filter_map(|s| s.kind).collect();
    let all = |f: fn(&S) -> bool| !ks.is_empty() && ks.iter().all(f);
    let profile = if all(|k| matches!(k, S::Function | S::Method | S::Macro)) {
        TargetProfile::Callable(!has_parent && all(|k| *k == S::Function))
    } else if all(|k| matches!(k, S::Struct | S::Enum | S::Interface | S::Class | S::Type)) {
        TargetProfile::Type
    } else {
        TargetProfile::Value
    };
    Ok((profile, quals))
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

/// The lines that declare the target. For a field or an enum value those of
/// every other type that has one of the name too: none of them uses it.
pub(crate) fn declaring_lines(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
) -> Result<HashSet<(i64, u32)>> {
    let symbols = target.symbols();
    let mut lines: HashSet<(i64, u32)> = symbols
        .iter()
        .map(|symbol| (symbol.file.id, symbol.line))
        .collect();
    let Some(first) = symbols.first().filter(|symbol| symbol.is_member()) else {
        return Ok(lines);
    };
    let Some(token) = snapshot.token_id(&first.name.to_lowercase())? else {
        return Ok(lines);
    };
    // A key of an object held by a constant may be a use of its type's field.
    let mut select = snapshot.connection().prepare_cached(&format!(
        "SELECT s.file, s.line FROM sym s JOIN sym p ON p.id = s.parent
         WHERE s.name=?1 AND s.kind IN {MEMBER_KINDS} AND s.line IS NOT NULL
           AND p.kind IN (4, 5, 6, 8, 9)"
    ))?;
    let rows = select.query_map([token], |row| Ok((row.get(0)?, row.get(1)?)))?;
    for row in rows {
        lines.insert(row?);
    }
    Ok(lines)
}
