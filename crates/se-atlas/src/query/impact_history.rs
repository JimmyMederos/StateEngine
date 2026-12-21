//! Linked-record and recent-change sections for `query::impact`.
use super::{
    Section, TargetOf,
    impact::{Impact, LinkedRecord, MAX_CHANGES, MAX_RECORDS, RecentChange},
};
use crate::index::{Result, store::ReadSnapshot};
use crate::search::Budget;
use rusqlite::params;
use std::{cmp::Reverse, collections::HashSet};

/// History rows read per defining file, newest first.
const MAX_SCANNED_CHANGES: usize = 64;

/// Project-visible records mentioning the target, newest first. Restricted
/// records are only counted: their audience is checked by the record store.
pub(super) fn records(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    budget: &Budget,
    out: &mut Impact,
) -> Result<()> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT r.record_id, r.kind, r.title, r.occurred_unix_ms, m.accuracy, r.visibility
         FROM mentions m JOIN records r ON r.id = m.source_id
         WHERE m.target_kind=?1 AND m.target_key=?2 AND m.source_kind='record'",
    )?;
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for (kind, key) in keys(target) {
        if budget.expired() {
            out.deadline_reached = true;
            out.records.more_is_floor = true;
            break;
        }
        let rows = select.query_map(params![kind, key], |row| {
            Ok((
                row.get::<_, String>(5)?,
                LinkedRecord {
                    record_id: row.get(0)?,
                    kind: row.get(1)?,
                    title: row.get(2)?,
                    occurred_unix_ms: row.get(3)?,
                    accuracy: row.get(4)?,
                },
            ))
        })?;
        for row in rows {
            let (visibility, record) = row?;
            if !seen.insert(record.record_id.clone()) {
                continue;
            }
            if visibility == "project" {
                found.push(record);
            } else {
                out.restricted_records += 1;
            }
        }
    }
    found.sort_by(|a, b| {
        b.occurred_unix_ms
            .cmp(&a.occurred_unix_ms)
            .then_with(|| a.record_id.cmp(&b.record_id))
    });
    let floor = out.records.more_is_floor;
    out.records = Section::capped(found, MAX_RECORDS);
    out.records.more_is_floor |= floor;
    Ok(())
}

/// Index changes to a defining file (file-level rows, and for a symbol its
/// own rows) and project-visible touches of the target, newest first. Each
/// source reads at most [`MAX_SCANNED_CHANGES`] rows; an indexed count
/// covers the rest, and where their relevance is unknown `more` is a floor.
/// Touches from restricted records are never read.
pub(crate) fn recent_changes(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
) -> Result<Section<RecentChange>> {
    let mut ignored = false;
    recent_changes_bounded(snapshot, target, None, &mut ignored)
}

pub(super) fn recent_changes_bounded(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    budget: Option<&Budget>,
    deadline_reached: &mut bool,
) -> Result<Section<RecentChange>> {
    let conn = snapshot.connection();
    let wanted: HashSet<&[u8]> = target
        .symbols()
        .iter()
        .map(|symbol| symbol.key.as_slice())
        .collect();
    let scan = MAX_SCANNED_CHANGES as i64;
    let mut changes = conn.prepare_cached(
        "SELECT c.generation, g.observed_unix_ms, c.kind, c.path, c.pointer_json, c.symbol_key,
           c.ordinal
         FROM changes c JOIN generations g ON g.generation = c.generation
         WHERE c.file_key=?1 ORDER BY c.generation DESC, c.ordinal DESC LIMIT ?2",
    )?;
    let mut count_changes =
        conn.prepare_cached("SELECT count(*) FROM changes WHERE file_key=?1")?;
    let (mut found, mut unread, mut floor) = (Vec::new(), 0usize, false);
    for file in target.files() {
        if budget.is_some_and(Budget::expired) {
            *deadline_reached = true;
            floor = true;
            break;
        }
        let rows = changes.query_map(params![file.key.as_slice(), scan], |row| {
            let change = RecentChange {
                generation: Some(row.get(0)?),
                at_unix_ms: row.get(1)?,
                kind: row.get(2)?,
                path: row.get(3)?,
                // The pointer's JSON until the page is cut; see below.
                symbol: row.get::<_, Option<String>>(4)?,
                actor: None,
            };
            Ok((
                change,
                row.get::<_, Option<Vec<u8>>>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?;
        let mut read = 0usize;
        for row in rows {
            let (change, symbol_key, ordinal) = row?;
            read += 1;
            let relevant =
                symbol_key.is_none_or(|key| wanted.is_empty() || wanted.contains(key.as_slice()));
            if relevant {
                found.push((change, ordinal));
            }
        }
        if read == MAX_SCANNED_CHANGES {
            let rest =
                count(&mut count_changes, params![file.key.as_slice()])?.saturating_sub(read);
            // A file target wants every row; a symbol's rows are unknown.
            if wanted.is_empty() {
                unread += rest;
            } else {
                floor |= rest > 0;
            }
        }
    }
    let (touch_unread, touch_floor) =
        collect_touches(conn, target, scan, budget, deadline_reached, &mut found)?;
    unread += touch_unread;
    floor |= touch_floor;
    found.sort_by_key(|(change, ordinal)| {
        (
            Reverse(change.at_unix_ms),
            Reverse(change.generation),
            *ordinal,
        )
    });
    let mut section = Section::capped(
        found.into_iter().map(|(change, _)| change).collect(),
        MAX_CHANGES,
    );
    section.more += unread;
    section.more_is_floor = floor;
    for change in &mut section.items {
        change.symbol = change.symbol.as_deref().and_then(pointer_name);
    }
    Ok(section)
}

fn collect_touches(
    conn: &rusqlite::Connection,
    target: &TargetOf,
    scan: i64,
    budget: Option<&Budget>,
    deadline_reached: &mut bool,
    found: &mut Vec<(RecentChange, i64)>,
) -> Result<(usize, bool)> {
    let mut touches = conn.prepare_cached(
        "SELECT at_unix_ms, touch_kind, actor FROM touches
         WHERE target_kind=?1 AND target_key=?2 AND restricted_record IS NULL
         ORDER BY at_unix_ms DESC LIMIT ?3",
    )?;
    let mut count_touches = conn.prepare_cached(
        "SELECT count(*) FROM touches
         WHERE target_kind=?1 AND target_key=?2 AND restricted_record IS NULL",
    )?;
    let (mut unread, mut floor) = (0usize, false);
    for (kind, key) in keys(target) {
        if budget.is_some_and(Budget::expired) {
            *deadline_reached = true;
            floor = true;
            break;
        }
        let rows = touches.query_map(params![kind, key, scan], |row| {
            let touch = RecentChange {
                at_unix_ms: row.get(0)?,
                kind: row.get(1)?,
                actor: row.get(2)?,
                path: None,
                symbol: None,
                generation: None,
            };
            Ok((touch, 0))
        })?;
        let before = found.len();
        for row in rows {
            found.push(row?);
        }
        if found.len() - before == MAX_SCANNED_CHANGES {
            unread +=
                count(&mut count_touches, params![kind, key])?.saturating_sub(MAX_SCANNED_CHANGES);
        }
    }
    Ok((unread, floor))
}

fn count(
    select: &mut rusqlite::CachedStatement<'_>,
    params: impl rusqlite::Params,
) -> Result<usize> {
    let n: i64 = select.query_row(params, |row| row.get(0))?;
    Ok(usize::try_from(n).unwrap_or(0))
}

fn pointer_name(json: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(json)
        .ok()?
        .get("name")?
        .as_str()
        .map(str::to_owned)
}

/// The `(target_kind, target_key)` pairs history and records use.
pub(crate) fn keys(target: &TargetOf) -> Vec<(&'static str, &[u8])> {
    let mut keys: Vec<(&'static str, &[u8])> = target
        .files()
        .into_iter()
        .map(|file| ("file", file.key.as_slice()))
        .collect();
    keys.extend(
        target
            .symbols()
            .iter()
            .map(|symbol| ("symbol", symbol.key.as_slice())),
    );
    keys
}
