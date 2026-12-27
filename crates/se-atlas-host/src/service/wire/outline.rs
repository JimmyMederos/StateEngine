//! `outline` on the wire. A file the watcher reported changed or removed is
//! read through custody as it is now: an editor's atomic save reports the
//! old name removed while the new file already sits there, so only custody
//! decides whether the file is gone, private or present.
use super::{
    answer, kind, language,
    nav::{refused, unresolved},
    pointer, present, records, size, span, unknown,
};
use crate::service::{
    error::{index_error, sqlite},
    read::{RecordCheck, STARTING},
    root::{Dirty, Shared},
};
use rusqlite::{Connection, OptionalExtension};
use se_atlas::index::{
    custody::GuardedRead,
    extract::{self, file_key, flags},
};
use se_atlas::query::{
    Answer as Found, Target,
    outline::{Incomplete, Members, OutlineRequest},
};
use se_types::code::AtlasText as _;
use se_types::{
    Read, Result,
    code::{
        Answer, AtlasTarget, CoverageReason, FileCoverage, IndexSummary, MemberNames, Outline,
        OutlineQuery, OutlineSymbol, SnapshotFreshness, SymbolId,
    },
};
use std::collections::HashMap;

pub(crate) fn outline(
    shared: &Shared,
    index: &IndexSummary,
    dirty: &Dirty,
    query: &OutlineQuery,
    records: &dyn RecordCheck,
) -> Result<Answer<Read<Outline>>> {
    let path = query.path.as_str();
    let limit = usize::from(query.budget.max_results);
    let mut value = if dirty.change(path).is_some() {
        match live(shared, path, limit)? {
            Live::Outline(value) => *value,
            Live::Absent => {
                return Ok(unknown(
                    index,
                    &format!("{path} was deleted; the index is catching up"),
                ));
            }
            Live::Refused => return Ok(unknown(index, &refused(path))),
            Live::Starting => return Ok(unknown(index, STARTING)),
        }
    } else {
        let request = OutlineRequest {
            target: Target::File(path.to_owned()),
            limit,
        };
        let found = shared.with_reader(|reader| {
            let found =
                se_atlas::query::outline::outline(reader, &request).map_err(|e| index_error(&e))?;
            match found {
                Found::Found(outline) => indexed(reader.connection(), &outline).map(Found::Found),
                Found::Refused { path } => Ok(Found::Refused { path }),
                Found::NotFound { suggestions } => Ok(Found::NotFound { suggestions }),
            }
        })?;
        match unresolved(index, found, &AtlasTarget::File(query.path.clone()))? {
            Ok(value) => value,
            Err(answer) => return Ok(answer),
        }
    };
    let linked = records::linked(shared, records, &[("file", file_key(path).to_vec())])?;
    value.records = linked.hits;
    // Symbols go first; linked records only once no symbol is left.
    fit_outline(index, &mut value, query.budget.max_bytes as usize);
    present(index, value, query.budget)
}

fn indexed(conn: &Connection, outline: &se_atlas::query::outline::Outline) -> Result<Outline> {
    let mut keys: HashMap<i64, [u8; 32]> = HashMap::new();
    {
        let mut select = conn
            .prepare_cached("SELECT id, key FROM sym WHERE file=?1")
            .map_err(|e| sqlite(&e))?;
        let rows = select
            .query_map([outline.file.id], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| sqlite(&e))?;
        for row in rows {
            let (id, key) = row.map_err(|e| sqlite(&e))?;
            if let Some(key) = super::hash(Some(key)) {
                keys.insert(id, key);
            }
        }
    }
    let hash: Option<Vec<u8>> = conn
        .query_row(
            "SELECT hash FROM files WHERE id=?1 AND hash IS NOT NULL",
            [outline.file.id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| sqlite(&e))?;
    let symbols = outline
        .entries
        .iter()
        .filter_map(|entry| {
            Some(OutlineSymbol {
                id: SymbolId(*keys.get(&entry.id)?),
                parent: entry
                    .parent
                    .and_then(|parent| keys.get(&parent))
                    .map(|key| SymbolId(*key)),
                name: entry.name.clone(),
                kind: kind(entry.kind?),
                span: span(entry.line, entry.end_line),
                members: names(&entry.members),
            })
        })
        .collect();
    let coverage = match outline.incomplete {
        None => FileCoverage::Indexed,
        Some(Incomplete::Binary) => binary(),
        Some(Incomplete::Minified) => partial(CoverageReason::SourceBytesLimit),
        Some(Incomplete::Truncated) => partial(CoverageReason::ResultLimit),
        Some(Incomplete::ExtractFailed) => partial(CoverageReason::ParseErrors),
    };
    Ok(Outline {
        link: outline.link,
        file: pointer(
            &outline.file.path,
            None,
            super::hash(hash),
            SnapshotFreshness::Current,
        )?,
        language: language(&outline.file.lang, &outline.file.path),
        complete: outline.omitted == 0 && outline.incomplete.is_none(),
        coverage,
        symbols,
        records: Vec::new(),
        next: None,
    })
}

/// A link the index has yet to take in, as it will be listed once it has.
fn link(path: &str) -> Result<Outline> {
    Ok(Outline {
        link: true,
        file: pointer(path, None, None, SnapshotFreshness::Current)?,
        language: None,
        coverage: FileCoverage::Indexed,
        complete: true,
        symbols: Vec::new(),
        records: Vec::new(),
        next: None,
    })
}

fn names(members: &Members) -> Option<MemberNames> {
    (members.total > 0).then(|| MemberNames {
        names: members.names.clone(),
        total: u32::try_from(members.total).unwrap_or(u32::MAX),
    })
}

fn binary() -> FileCoverage {
    FileCoverage::Deferred {
        reason: CoverageReason::UnsupportedEncoding,
    }
}

fn partial(reason: CoverageReason) -> FileCoverage {
    FileCoverage::Partial {
        reasons: vec![reason],
    }
}

/// What custody found at a changed file's name.
enum Live {
    Outline(Box<Outline>),
    Absent,
    Refused,
    Starting,
}

/// Outline a changed file from its current bytes, read through custody,
/// keeping every reason the extraction was incomplete.
fn live(shared: &Shared, path: &str, limit: usize) -> Result<Live> {
    let Some(source) = shared.source() else {
        return Ok(Live::Starting);
    };
    let file = match source
        .read_guarded_file(path)
        .map_err(|e| index_error(&e.into()))?
    {
        GuardedRead::Source(file) => file,
        GuardedRead::Absent => return Ok(Live::Absent),
        GuardedRead::Refused if source.is_link(path).map_err(|e| index_error(&e.into()))? => {
            return Ok(Live::Outline(Box::new(link(path)?)));
        }
        GuardedRead::Denied | GuardedRead::Refused => return Ok(Live::Refused),
    };
    let extracted = extract::extract(path, &file.bytes, file.prefix_only);
    let mut held: HashMap<usize, Members> = HashMap::new();
    let mut listed = Vec::new();
    for (at, symbol) in extracted.symbols.iter().enumerate() {
        // What a macro makes is only known from the index's own copy of it.
        match symbol.parent {
            Some(parent) if symbol.kind.is_member() => {
                held.entry(parent).or_default().add(|| symbol.name.clone());
            }
            _ if !symbol.only_named_to_a_macro() => listed.push((at, symbol)),
            _ => {}
        }
    }
    let total = listed.len();
    let symbols: Vec<OutlineSymbol> = listed
        .into_iter()
        .take(limit)
        .map(|(at, symbol)| OutlineSymbol {
            members: held.get(&at).and_then(names),
            id: SymbolId(symbol.key),
            parent: symbol
                .parent
                .and_then(|at| extracted.symbols.get(at))
                .map(|parent| SymbolId(parent.key)),
            name: symbol.name.clone(),
            kind: kind(symbol.kind),
            span: span(symbol.line, symbol.end_line),
        })
        .collect();
    let set = |flag: u32| extracted.flags & flag != 0;
    let mut reasons = Vec::new();
    if file.prefix_only || set(flags::MINIFIED) {
        reasons.push(CoverageReason::SourceBytesLimit);
    }
    if set(flags::TRUNCATED) {
        reasons.push(CoverageReason::ResultLimit);
    }
    if set(flags::EXTRACT_FAILED) {
        reasons.push(CoverageReason::ParseErrors);
    }
    let coverage = if set(flags::BINARY) {
        binary()
    } else if reasons.is_empty() {
        FileCoverage::Indexed
    } else {
        FileCoverage::Partial { reasons }
    };
    Ok(Live::Outline(Box::new(Outline {
        link: false,
        file: pointer(path, None, Some(extracted.hash), SnapshotFreshness::Current)?,
        language: language(extracted.lang.as_str(), path),
        complete: matches!(coverage, FileCoverage::Indexed) && total <= limit,
        coverage,
        symbols,
        records: Vec::new(),
        next: None,
    })))
}

/// Fit an outline inside `max_bytes` in O(N) time without cloning.
/// Symbols are dropped from the tail first; linked records only once no symbol remains.
pub(crate) fn fit_outline(index: &IndexSummary, value: &mut Outline, max_bytes: usize) {
    if size(&answer(index, Read::Present { value: &*value })) <= max_bytes
        || (value.symbols.is_empty() && value.records.is_empty())
    {
        return;
    }
    value.complete = false;
    let (all_symbols, all_records) = (
        std::mem::take(&mut value.symbols),
        std::mem::take(&mut value.records),
    );
    let total_records = all_records.len();
    let mut bytes = size(&answer(index, Read::Present { value: &*value }));
    fit_prefix(all_records, &mut value.records, &mut bytes, max_bytes);
    if value.records.len() == total_records {
        fit_prefix(all_symbols, &mut value.symbols, &mut bytes, max_bytes);
    }
    while size(&answer(index, Read::Present { value: &*value })) > max_bytes
        && (value.symbols.pop().is_some() || value.records.pop().is_some())
    {}
}

fn fit_prefix<T: serde::Serialize>(
    items: Vec<T>,
    out: &mut Vec<T>,
    bytes: &mut usize,
    max_bytes: usize,
) {
    for item in items {
        let cost = usize::from(!out.is_empty()) + size(&item);
        if *bytes + cost > max_bytes {
            break;
        }
        *bytes += cost;
        out.push(item);
    }
}
