//! Authorized record queries on the wire; hidden records never affect counts or cursors.
use super::{
    Examined, PageBuilder, PageFacts, answer, cursor, find::RANK_VERSION, page, present, size,
};
use crate::service::{
    error::{index_error, sqlite},
    read::RecordCheck,
    root::Shared,
};
use rusqlite::Connection;
use se_types::code::AtlasText as _;
use se_types::{
    Detail, Read, Result, SeError,
    code::{
        Answer, CoverageReason, FindQuery, HitReason, HitTarget, IndexSummary, QueryText,
        RecordHit, RecordKey, RecordKind, RecordPointer, SearchHit, SearchMode, SearchResults,
    },
    details,
};

pub(crate) const MAX_LINKED: usize = 10;
const MAX_SCANNED: usize = 512;
const CHUNK: u64 = 64;

pub(crate) fn authorize(
    records: &dyn RecordCheck,
    pointer: &RecordPointer,
    query: Option<&QueryText>,
) -> Result<Option<RecordHit>> {
    match records.hit(pointer, query)? {
        Read::Present { value } => Ok(Some(value)),
        Read::Absent { .. } => Ok(None),
        Read::Unreadable {
            source,
            reason,
            error,
        } => Err(match error {
            Some(body) => SeError::from(*body),
            None => unreadable(&source, &reason),
        }),
        Read::Unknown { what } => Err(unreadable("the record store", &what)),
    }
}

fn unreadable(subject: &str, reason: &str) -> SeError {
    SeError::new(Detail::SourceUnreadable(details::SourceUnreadable {
        subject: subject.into(),
        reason: reason.into(),
        next_step: "Retry the query; linked records are checked for every viewer.".into(),
    }))
}

pub(crate) struct Linked {
    pub hits: Vec<RecordHit>,
    pub limited: bool,
}

pub(crate) fn linked(
    shared: &Shared,
    records: &dyn RecordCheck,
    targets: &[(&str, Vec<u8>)],
) -> Result<Linked> {
    let candidates = shared.with_reader(|reader| {
        let conn = reader.connection();
        let mut select = conn
            .prepare_cached(
                "SELECT r.record_id, r.kind, r.source_event, r.occurred_unix_ms
                 FROM mentions m JOIN records r ON r.id = m.source_id
                 WHERE m.source_kind='record' AND m.target_kind=?1 AND m.target_key=?2
                 ORDER BY r.occurred_unix_ms DESC, r.id DESC LIMIT ?3",
            )
            .map_err(|e| sqlite(&e))?;
        let mut found: Vec<(i64, String, String, String)> = Vec::new();
        for (kind, key) in targets {
            let rows = select
                .query_map(rusqlite::params![kind, key, MAX_SCANNED as i64], |row| {
                    Ok((row.get(3)?, row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(|e| sqlite(&e))?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|e| sqlite(&e))?;
            found.extend(rows);
        }
        found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        found.dedup_by(|a, b| a.1 == b.1);
        Ok(found)
    })?;
    let mut hits = Vec::new();
    let mut limited = false;
    for (_, key, kind, event) in &candidates {
        let Some(pointer) = pointer(key, kind, event) else {
            continue;
        };
        let Some(hit) = authorize(records, &pointer, None)? else {
            continue;
        };
        if hits.len() >= MAX_LINKED {
            limited = true;
            break;
        }
        hits.push(hit);
    }
    Ok(Linked { hits, limited })
}

fn pointer(record_id: &str, kind: &str, event: &str) -> Option<RecordPointer> {
    let kind = match kind {
        "decision" => RecordKind::Decision,
        "message" => RecordKind::Message,
        "working" => RecordKind::Working,
        "edit" => RecordKind::Edit,
        "commit" => RecordKind::Commit,
        "turn" => RecordKind::Turn,
        _ => return None,
    };
    Some(RecordPointer {
        key: RecordKey::new(record_id).ok()?,
        kind,
        source_event: event.parse().ok()?,
    })
}

pub(crate) fn find(
    shared: &Shared,
    index: &IndexSummary,
    query: &FindQuery,
    kind: RecordKind,
    records: &dyn RecordCheck,
) -> Result<Answer<Read<SearchResults>>> {
    let deadline = std::time::Instant::now().checked_add(query.budget.work);
    let start = match &query.next {
        Some(next) => key(next)?,
        None => (i64::MAX, i64::MAX),
    };
    let widest = key_cursor((i64::MAX, i64::MAX))?;
    let mut sized_index = index.clone();
    sized_index.note(CoverageReason::TimeLimit);
    let empty = results(&sized_index, query, Vec::new(), Some(widest), true, 0)?;
    let base = size(&answer(&sized_index, Read::Present { value: empty }));
    let mut builder = PageBuilder::new(base, query.budget);
    let mut timed_out = false;
    shared.with_reader(|reader| {
        let snapshot = reader.snapshot().map_err(|e| index_error(&e))?;
        let mut after = start;
        loop {
            if deadline.is_some_and(|until| std::time::Instant::now() >= until) {
                timed_out = true;
                return Ok(());
            }
            let rows = rows(snapshot.connection(), query, kind, after, CHUNK)?;
            let exhausted = (rows.len() as u64) < CHUNK;
            for (record, event, at) in rows {
                if deadline.is_some_and(|until| std::time::Instant::now() >= until) {
                    timed_out = true;
                    return Ok(());
                }
                after = at;
                let Some(pointer) =
                    pointer(&record, crate::service::records::kind_name(kind), &event)
                else {
                    continue;
                };
                let Some(value) = authorize(records, &pointer, Some(&query.query))? else {
                    continue;
                };
                if !builder.try_push(record_hit(value), at)? {
                    return Ok(());
                }
            }
            if exhausted {
                return Ok(());
            }
        }
    })?;

    let mut summary = index.clone();
    if timed_out {
        summary.note(CoverageReason::TimeLimit);
    }
    let next = builder
        .last
        .filter(|_| builder.truncated || timed_out)
        .map(key_cursor)
        .transpose()?;
    let value = results(
        &summary,
        query,
        builder.items,
        next,
        timed_out,
        builder.bytes,
    )?;
    present(&summary, value, query.budget)
}

fn key_cursor((at, id): (i64, i64)) -> Result<se_types::code::AtlasCursor> {
    cursor::wrap('m', &format!("{at}.{id}"))
}

fn key(next: &se_types::code::AtlasCursor) -> Result<(i64, i64)> {
    cursor::unwrap('m', next)?
        .split_once('.')
        .and_then(|(at, id)| Some((at.parse().ok()?, id.parse().ok()?)))
        .ok_or_else(cursor::bad)
}

pub(crate) fn over_budget(requested: usize, available: u32) -> SeError {
    exceeded(
        "Atlas response bytes",
        requested as u64,
        u64::from(available),
    )
}

pub(crate) fn exceeded(resource: &str, requested: u64, available: u64) -> SeError {
    SeError::new(Detail::AtlasResourceBudget(details::AtlasResourceBudget {
        resource: resource.into(),
        requested,
        available,
    }))
}

fn record_hit(value: RecordHit) -> SearchHit {
    SearchHit {
        target: HitTarget::Record(value),
        reason: HitReason {
            mode: SearchMode::Exact,
            match_tier: 100,
            last_touch_unix_ms: None,
            edited_by: None,
            cited_messages: 0,
            text_only: false,
            related: false,
            matched: Vec::new(),
        },
        rank_version: RANK_VERSION,
        body: None,
    }
}

fn results(
    index: &IndexSummary,
    query: &FindQuery,
    items: Vec<SearchHit>,
    next: Option<se_types::code::AtlasCursor>,
    timed_out: bool,
    bytes: usize,
) -> Result<SearchResults> {
    Ok(SearchResults {
        mode: SearchMode::Exact,
        fallback_from: None,
        page: page(
            items,
            PageFacts {
                index,
                budget: query.budget,
                after: query.next.as_ref(),
                next,
                examined: if timed_out {
                    Examined::Deadline
                } else {
                    Examined::All
                },
                bytes,
            },
        )?,
        truncated_candidates: (!timed_out).then_some(0),
        full: false,
        bodies_omitted: 0,
        text: None,
    })
}

type Candidate = (String, String, (i64, i64));

fn rows(
    conn: &Connection,
    query: &FindQuery,
    kind: RecordKind,
    after: (i64, i64),
    limit: u64,
) -> Result<Vec<Candidate>> {
    let words: Vec<String> = query
        .query
        .as_str()
        .split_whitespace()
        .map(|word| format!("\"{}\"", word.replace('"', "\"\"")))
        .collect();
    if words.is_empty() {
        return Ok(Vec::new());
    }
    let pattern = words.join(" ");
    let mut select = conn
        .prepare_cached(
            "SELECT r.record_id, r.source_event, r.occurred_unix_ms, r.id FROM records r
             WHERE r.kind=?2 AND (r.id IN (SELECT rowid FROM record_fts WHERE record_fts MATCH ?1)
                OR r.id IN (SELECT rowid FROM record_text_fts WHERE record_text_fts MATCH ?1))
               AND (r.occurred_unix_ms, r.id) < (?4, ?5)
             ORDER BY r.occurred_unix_ms DESC, r.id DESC LIMIT ?3",
        )
        .map_err(|e| sqlite(&e))?;
    let rows = select
        .query_map(
            rusqlite::params![
                pattern,
                crate::service::records::kind_name(kind),
                i64::try_from(limit).unwrap_or(i64::MAX),
                after.0,
                after.1
            ],
            |row| Ok((row.get(0)?, row.get(1)?, (row.get(2)?, row.get(3)?))),
        )
        .map_err(|e| sqlite(&e))?;
    rows.collect::<rusqlite::Result<_>>()
        .map_err(|e| sqlite(&e))
}
