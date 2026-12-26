//! `find`: one search over the index and the files, with every file that
//! changed since it was indexed read as it is now, so an edited or new file
//! ranks like any other and a stale line never shows. Close spellings offered
//! when nothing matched are a labelled fallback, never ordinary hits.
use super::{
    Examined, PageFacts, answer, check_scope, checked, cursor, file_id, kind, language_tags,
    page_of, pointer, size, span, unknown,
};
use crate::service::{
    dirty::Change,
    error::{index_error, sqlite},
    ignores::Ignores,
    overlay,
    read::{RecordCheck, STARTING},
    root::{Dirty, Msg, Shared},
};
use rusqlite::{Connection, OptionalExtension};
use se_atlas::index::{
    custody::{GuardedRead, IndexSourceRoot},
    decode,
    extract::{LanguageTag, SymbolKind as V5Kind, display_name},
    policy::file_denied,
};
use se_atlas::search::{
    Hit, HitField, Ideas, KindFilter, MAX_OFFSET, MatchKind, QueryMode, SEARCH_DEADLINE,
    SearchOutcome, SearchRequest, hit_text,
};
use se_types::code::AtlasText as _;
use se_types::{
    Detail, Read, Result, SeError,
    code::{
        ATLAS_SOFT_WORK, Answer, BodyOrigin, CodeHit, ContentHash, CoverageReason, FindMethod,
        FindQuery, HitBody, HitReason, HitTarget, IndexState, IndexSummary, RecordKind,
        RelativePath, SearchHit, SearchKind, SearchMode, SearchResults, SearchScope,
        SnapshotFreshness, SymbolId, TextSearchStats,
    },
    details,
};
use std::{borrow::Cow, collections::BTreeSet, time::Duration};

/// Ranking version reported with every v5 hit.
pub const RANK_VERSION: u32 = 6;
/// Whole-response ceiling when bodies are included.
const FULL_RESPONSE: usize = 12 * 1024;

pub(crate) fn find(
    shared: &Shared,
    index: &IndexSummary,
    dirty: &Dirty,
    query: &FindQuery,
    records: &dyn RecordCheck,
) -> Result<Answer<Read<SearchResults>>> {
    check_scope(&query.scope)?;
    if query.regex
        && (!matches!(
            query.kind,
            SearchKind::All | SearchKind::Code | SearchKind::Text
        ) || query.mode.is_some_and(|mode| mode != SearchMode::Literal))
    {
        return Err(SeError::invalid(
            "Atlas regular expression",
            "a code query (all, code or text) with automatic or literal mode",
        ));
    }
    if let Some(kind) = record_kind(query.kind) {
        return super::records::find(shared, index, query, kind, records);
    }
    let Some(source) = shared.source() else {
        return Ok(unknown(index, STARTING));
    };
    for path in query.scope.paths.iter().map(RelativePath::as_str) {
        if file_denied(path) {
            return Ok(unknown(
                index,
                &format!("{path} is private; Atlas never opens it"),
            ));
        }
        if !source.holds_allowed(path) {
            let missing = Detail::AtlasNoSuchFolder(details::AtlasNoSuchFolder {
                path: path.to_owned(),
            });
            return Err(SeError::new(missing));
        }
    }
    let offset = match &query.next {
        Some(next) => decode_cursor(next)?,
        None => 0,
    };
    shared.with_reader(|reader| {
        let conn = reader.connection();
        let mut request = request(query, offset);
        let mut ignores = Ignores::default();
        request.changed = dirty
            .paths
            .iter()
            .filter(|dirty| !file_denied(&dirty.path) && !ignores.ignored(&source, &dirty.path))
            .map(|dirty| dirty.path.clone())
            .collect();
        request.unsettled = unsettled(index, dirty);
        let run = |request: &SearchRequest| {
            se_atlas::search::search(reader, &source, request).map_err(|error| index_error(&error))
        };
        let mut outcome = run(&request)?;
        // A file the watcher has not reported yet makes its index rows wrong:
        // search once more with it read as it is.
        let checked_files = answer_files(&outcome, &request.changed);
        let stale = overlay::stale_files(conn, &source, &checked_files, now_ns());
        if !stale.is_empty() {
            report(shared, stale.iter().map(String::as_str));
            request.changed.extend(stale.iter().cloned());
            outcome = run(&request)?;
        }
        let verified = checked_files.iter().map(String::as_str);
        let view = View {
            conn,
            source: &source,
            index,
            verified: verified
                .chain(request.changed.iter().map(String::as_str))
                .collect(),
            changed: request.changed.iter().map(String::as_str).collect(),
            behind: stale.len().max(usize::from(dirty.overflowed)),
        };
        assemble(&view, query, offset, &outcome)
    })
}

/// Whether there may be files the index misses that `dirty` does not name: too
/// many changed, the watcher lost some, some could not be read when they were
/// indexed, or the tree is still being compared with the index.
fn unsettled(index: &IndexSummary, dirty: &Dirty) -> bool {
    dirty.overflowed
        || index.coverage.failed_files > 0
        || match index.state {
            IndexState::Updating { .. } => dirty.paths.is_empty(),
            IndexState::VerificationNeeded { .. } => true,
            // A first build in progress is the store's own to tell; the rest
            // name their changes, or cannot answer at all.
            IndexState::Opening
            | IndexState::ColdIndexing { .. }
            | IndexState::Current
            | IndexState::Partial { .. }
            | IndexState::NotBuilt
            | IndexState::Disabled
            | IndexState::Dormant
            | IndexState::Absent
            | IndexState::Suspended { .. }
            | IndexState::Unreadable { .. }
            | IndexState::Draining
            | IndexState::Closed => false,
        }
}

/// Hand files found changed to the writer.
pub(crate) fn report<'p>(shared: &Shared, stale: impl Iterator<Item = &'p str>) {
    if let Ok(mut set) = shared.dirty() {
        for path in stale {
            set.mark(path, Change::Modified);
        }
    }
    shared.send(Msg::Wake);
}

/// What one answer is made from: the search's connection and root, the index
/// summary taken when the query began, and what was learned of the files.
struct View<'a> {
    conn: &'a Connection,
    source: &'a IndexSourceRoot,
    index: &'a IndexSummary,
    /// Files whose rows are known to describe them as they are now.
    verified: BTreeSet<&'a str>,
    /// Files read instead of their index rows.
    changed: BTreeSet<&'a str>,
    /// Files the index was found behind on without having been told.
    behind: usize,
}

fn record_kind(kind: SearchKind) -> Option<RecordKind> {
    match kind {
        SearchKind::Message => Some(RecordKind::Message),
        SearchKind::Working => Some(RecordKind::Working),
        SearchKind::Edit => Some(RecordKind::Edit),
        SearchKind::Commit => Some(RecordKind::Commit),
        SearchKind::Turn => Some(RecordKind::Turn),
        _ => None,
    }
}

fn filter(kind: SearchKind) -> KindFilter {
    match kind {
        SearchKind::Symbol => KindFilter::Symbol,
        SearchKind::Text => KindFilter::Text,
        SearchKind::Path => KindFilter::Path,
        _ => KindFilter::All,
    }
}

fn request(query: &FindQuery, offset: usize) -> SearchRequest {
    let text = match query.mode {
        Some(SearchMode::Phrase) if !query.query.as_str().contains('"') => {
            format!("\"{}\"", query.query.as_str())
        }
        _ => query.query.as_str().to_owned(),
    };
    let mut request = SearchRequest::new(text);
    request.mode = if query.regex {
        QueryMode::Regex
    } else {
        QueryMode::Text
    };
    request.kind = filter(query.kind);
    request.ideas = match query.mode {
        None => Ideas::Auto,
        Some(SearchMode::Related) => Ideas::Only,
        Some(SearchMode::Exact | SearchMode::Literal | SearchMode::Phrase | SearchMode::Broad) => {
            Ideas::Off
        }
    };
    request.in_paths = query
        .scope
        .paths
        .iter()
        .map(|path| path.as_str().to_owned())
        .collect();
    request.languages = language_tags(&query.scope.languages);
    request.offset = offset;
    request.limit = usize::from(query.budget.max_results);
    request.max_bytes = se_atlas::search::MAX_MAX_BYTES;
    request.deadline = deadline(query.budget.work);
    request
}

/// The usual work budget covers index lookups; a search also reads every file
/// that may match, for which it gets its own. A caller that asked for less
/// than usual is held to what it asked for.
fn deadline(work: Duration) -> Duration {
    if work < ATLAS_SOFT_WORK {
        work
    } else {
        SEARCH_DEADLINE.max(work)
    }
}

pub(crate) fn admits(scope: &SearchScope, path: &str) -> bool {
    let in_path = scope.paths.is_empty()
        || RelativePath::new(path).is_ok_and(|relative| scope.includes_path(&relative));
    let tags = language_tags(&scope.languages);
    in_path && (tags.is_empty() || tags.contains(&LanguageTag::detect(path)))
}

fn assemble(
    view: &View<'_>,
    query: &FindQuery,
    offset: usize,
    outcome: &SearchOutcome,
) -> Result<Answer<Read<SearchResults>>> {
    let mut index = view.index.clone();
    let late = outcome.deadline_reached || outcome.ideas.cut;
    if late {
        index.note(CoverageReason::TimeLimit);
    }
    if view.behind > 0 {
        updating(&mut index, view.behind);
    }
    // The last page is where files that no page reads have to be admitted.
    let short = outcome.files_beyond_best > 0 && !outcome.more_pages();
    // With guesses in it, an answer is never the whole of what was asked.
    let guessed = outcome.ideas.count > 0;
    let partly = outcome.stopped_early() || short || guessed;
    let shape = Shape {
        examined: Examined::of(partly, late),
        stats: stats(outcome, view),
        total: offset + outcome.hits.len() + outcome.omitted,
        more: outcome.more_pages(),
        guesses: false,
        offset,
    };
    if outcome.guesses.is_empty() {
        return finish(view, &index, query, &outcome.hits, &shape);
    }
    let rest = outcome.guesses.get(offset..).unwrap_or_default();
    let shape = Shape {
        total: outcome.guesses.len(),
        more: false,
        guesses: true,
        ..shape
    };
    finish(view, &index, query, rest, &shape)
}

/// The answer read past what the index holds: it is updating, never current.
fn updating(index: &mut IndexSummary, pending: usize) {
    let pending = pending.max(1) as u64;
    index.note(CoverageReason::StaleSnapshot);
    index.coverage.stale_files = index.coverage.stale_files.max(pending);
    if matches!(
        index.state,
        IndexState::Current | IndexState::VerificationNeeded { .. }
    ) {
        index.state = IndexState::Updating {
            pending_files: pending,
            pending_change_batches: 1,
            discovery_complete: index.coverage.discovery_complete,
        };
    }
}

/// How one page is cut and labelled.
struct Shape {
    /// Hits before the page.
    offset: usize,
    examined: Examined,
    stats: TextSearchStats,
    /// Every hit there is to page through, as far as the search looked.
    total: usize,
    /// There are more hits than those handed to the page.
    more: bool,
    guesses: bool,
}

/// Distinct files of the answer, in rank order, not read as they are already.
fn answer_files(outcome: &SearchOutcome, changed: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for hit in &outcome.hits {
        if out.len() >= overlay::MAX_STAT_FILES {
            break;
        }
        if !changed.contains(&hit.path) && !out.contains(&hit.path) {
            out.push(hit.path.clone());
        }
    }
    out
}

fn stats(outcome: &SearchOutcome, view: &View<'_>) -> TextSearchStats {
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    TextSearchStats {
        scanned_files: count(outcome.files_read),
        matching_files: count(outcome.matching_files),
        binary_files: count(outcome.files_binary),
        non_utf8_files: 0,
        oversized_files: count(outcome.files_partly_read),
        changed_files: count(view.changed.len()),
        unavailable_files: count(
            outcome.files_absent + outcome.files_refused + outcome.files_read_failed,
        ),
        time_limited_files: count(outcome.files_unread),
        line_limited_files: 0,
        omitted_matches: outcome.omitted as u64,
        matches: outcome.matches as u64,
        matches_at_least: outcome.matches_at_least(),
        guesses: count(outcome.ideas.count),
        lower_ranked_files: count(outcome.files_passed_over + outcome.files_beyond_best),
    }
}

fn finish(
    view: &View<'_>,
    index: &IndexSummary,
    query: &FindQuery,
    rows: &[Hit],
    shape: &Shape,
) -> Result<Answer<Read<SearchResults>>> {
    let mut budget = query.budget;
    if query.full {
        budget.max_bytes = budget.max_bytes.min(FULL_RESPONSE as u32);
    }
    // Sized with the longest cursor, mode and omitted-body count, so a page
    // that gains any of them still fits.
    let widest = encode_cursor(MAX_OFFSET)?;
    let mut empty = results(index, query, Vec::new(), Some(widest), 0, shape)?;
    empty.mode = SearchMode::Literal;
    empty.bodies_omitted = budget.max_results;
    count_left(&mut empty, rows.len());
    let mut bytes = size(&answer(index, Read::Present { value: empty }));
    let (mut items, mut bodies_omitted) = (Vec::new(), 0u16);
    let mut body_bytes = 0usize;
    let mut stopped_at = None;
    let mut guesses = query.guesses.map_or(usize::MAX, usize::from);
    for (at, row) in rows.iter().enumerate() {
        let guess = row.match_kind == MatchKind::Idea;
        if items.len() >= usize::from(budget.max_results) || (guess && guesses == 0) {
            stopped_at = Some(at);
            break;
        }
        let mut hit = search_hit(view, query.full, row)?;
        let escaped_body_len = hit
            .body
            .as_ref()
            .map_or(0, |body| se_atlas::render::escape_body(&body.text).len());
        let mut omitted_this = false;
        if hit.body.is_some() && body_bytes + escaped_body_len > FULL_RESPONSE / 2 {
            hit.body = None;
            omitted_this = true;
        }
        let hit_cost = |hit: &SearchHit, body_len: usize| {
            let wire = size(hit) + 1;
            if query.full {
                wire.max(se_atlas::render::hit_line(hit).len() + body_len + 8)
            } else {
                wire
            }
        };
        let mut cost = hit_cost(
            &hit,
            if hit.body.is_some() {
                escaped_body_len
            } else {
                0
            },
        );
        let max_bytes = budget.max_bytes as usize;
        // The first hit must fit, or the page could never progress.
        if items.is_empty() && bytes + cost > max_bytes && hit.body.take().is_some() {
            omitted_this = true;
            cost = hit_cost(&hit, 0);
        }
        if items.is_empty() && bytes + cost > max_bytes {
            return Err(super::records::over_budget(bytes + cost, budget.max_bytes));
        }
        if bytes + cost > max_bytes {
            stopped_at = Some(at);
            break;
        }
        if hit.body.is_some() {
            body_bytes += escaped_body_len;
        } else if omitted_this {
            bodies_omitted += 1;
        }
        bytes += cost;
        guesses -= usize::from(guess);
        items.push(hit);
    }
    let shown = stopped_at.unwrap_or(rows.len());
    let next = (stopped_at.is_some() || shape.more)
        .then_some(shape.offset + shown)
        .filter(|at| *at <= MAX_OFFSET && !items.is_empty())
        .map(encode_cursor)
        .transpose()?;
    let mut value = results(index, query, items, next, bytes, shape)?;
    value.bodies_omitted = bodies_omitted;
    count_left(&mut value, stopped_at.map_or(0, |at| rows.len() - at));
    value.validate()?;
    checked(answer(index, Read::Present { value }), query.budget)
}

/// Add the rows this page left out to those the search itself did.
fn count_left(results: &mut SearchResults, left: usize) {
    if let Some(stats) = &mut results.text {
        stats.omitted_matches += left as u64;
    }
}

fn results(
    index: &IndexSummary,
    query: &FindQuery,
    items: Vec<SearchHit>,
    next: Option<se_types::code::AtlasCursor>,
    bytes: usize,
    shape: &Shape,
) -> Result<SearchResults> {
    let shown = shape.offset.saturating_add(items.len());
    let left = shape.total.saturating_sub(shown);
    // A guess further down may turn out to be one of the matches too.
    let counted = !shape.stats.matches_at_least && shape.stats.guesses == 0;
    let mode = if shape.guesses {
        SearchMode::Broad
    } else if query.regex {
        SearchMode::Literal
    } else {
        items
            .first()
            .map_or(SearchMode::Exact, |hit| hit.reason.mode)
    };
    let truncated = u64::from(shape.stats.time_limited_files);
    Ok(SearchResults {
        mode,
        fallback_from: shape.guesses.then_some(SearchMode::Exact),
        page: page_of(
            items,
            PageFacts {
                index,
                budget: query.budget,
                after: query.next.as_ref(),
                next,
                examined: shape.examined,
                bytes,
            },
            counted.then_some(left as u64),
        )?,
        truncated_candidates: Some(truncated),
        full: query.full,
        bodies_omitted: 0,
        text: Some(shape.stats.clone()),
    })
}

fn search_hit(view: &View<'_>, full: bool, hit: &Hit) -> Result<SearchHit> {
    let (path, line, field) = (hit.path.as_str(), hit.line, hit.field);
    let matched = hit.match_kind;
    let live =
        matches!(field, HitField::Body | HitField::Signature) || view.verified.contains(path);
    let freshness = if live {
        SnapshotFreshness::Current
    } else {
        SnapshotFreshness::Unknown
    };
    // The index holds another version of a changed file.
    let indexed = !view.changed.contains(path);
    let hash = if indexed {
        indexed_hash(view.conn, path)?
    } else {
        None
    };
    let symbol = if indexed && field == HitField::Symbol {
        symbol_key(view.conn, path, line)?
    } else {
        None
    };
    let lines = (line > 0).then_some((line, line));
    let mut pointer = pointer(path, lines, hash, freshness)?;
    if let Some(span) = &mut pointer.span {
        // Where the match starts; how long it is, nobody asked.
        (span.start.byte_column, span.end.byte_column) = (hit.column, hit.column);
    }
    let mode = mode_of(matched);
    let body = if full && line > 0 {
        body(view.source, path, line, hit.column)
    } else {
        None
    };
    Ok(SearchHit {
        target: HitTarget::Code(CodeHit {
            pointer,
            symbol: symbol.map(SymbolId),
            name: hit.text.clone(),
            kind: hit.symbol_kind.map(kind),
            method: method(field, matched),
            accuracy: None,
            // An edit not yet indexed may have moved the outline's lines.
            enclosing_name: match (indexed, field, matched) {
                (true, HitField::Body, _) => enclosing_name(view.conn, path, line)?,
                // Nobody asked for the name, so it has to say whose it is.
                (true, _, MatchKind::Idea) => owner(view.conn, path, line)?,
                _ => None,
            },
        }),
        reason: HitReason {
            mode,
            match_tier: matched.evidence(),
            last_touch_unix_ms: None,
            edited_by: None,
            cited_messages: 0,
            text_only: matches!(field, HitField::Body | HitField::Signature),
            related: matched == MatchKind::Idea,
            matched: hit.words.clone(),
        },
        rank_version: RANK_VERSION,
        body,
    })
}

fn mode_of(matched: MatchKind) -> SearchMode {
    match matched {
        MatchKind::Exact | MatchKind::Compact => SearchMode::Exact,
        MatchKind::Literal | MatchKind::Regex => SearchMode::Literal,
        MatchKind::Fuzzy { .. } | MatchKind::Partial | MatchKind::Guess => SearchMode::Broad,
        MatchKind::Idea => SearchMode::Related,
    }
}

fn method(field: HitField, matched: MatchKind) -> FindMethod {
    match field {
        HitField::Symbol if matches!(matched, MatchKind::Exact | MatchKind::Literal) => {
            FindMethod::ExactName
        }
        HitField::Symbol => FindMethod::SplitIdentifier,
        HitField::Path => FindMethod::MetadataFts,
        HitField::Signature | HitField::Body => FindMethod::Text,
    }
}

fn indexed_hash(conn: &Connection, path: &str) -> Result<Option<[u8; 32]>> {
    let blob: Option<Vec<u8>> = conn
        .prepare_cached("SELECT hash FROM files WHERE path=?1 AND hash IS NOT NULL")
        .and_then(|mut select| select.query_row([path], |row| row.get(0)).optional())
        .map_err(|e| sqlite(&e))?;
    Ok(super::hash(blob))
}

fn symbol_key(conn: &Connection, path: &str, line: u32) -> Result<Option<[u8; 32]>> {
    let blob: Option<Vec<u8>> = conn
        .prepare_cached(
            "SELECT s.key FROM sym s JOIN files f ON f.id = s.file
             WHERE f.path=?1 AND s.line=?2 ORDER BY s.kind IN (21, 22), s.id LIMIT 1",
        )
        .and_then(|mut select| {
            select
                .query_row(rusqlite::params![path, line], |row| row.get(0))
                .optional()
        })
        .map_err(|e| sqlite(&e))?;
    Ok(super::hash(blob))
}

/// The innermost function or type whose body holds `line`, not a field or
/// enum value, and not one the line itself declares.
pub(crate) fn enclosing_name(conn: &Connection, path: &str, line: u32) -> Result<Option<String>> {
    let members = [V5Kind::Variant.code(), V5Kind::Field.code()];
    conn.prepare_cached(
        "SELECT v.tok, s.sig FROM sym s JOIN files f ON f.id = s.file
         JOIN vocab v ON v.id = s.name
         WHERE f.path=?1 AND s.line<?2 AND s.end_line>=?2 AND s.kind NOT IN (?3, ?4)
         ORDER BY s.end_line - s.line, s.id DESC LIMIT 1",
    )
    .and_then(|mut select| {
        let row = rusqlite::params![path, line, members[0], members[1]];
        let name = |row: &rusqlite::Row<'_>| {
            let (lower, sig): (String, Option<String>) = (row.get(0)?, row.get(1)?);
            Ok(display_name(sig.as_deref(), &lower))
        };
        select.query_row(row, name).optional()
    })
    .map_err(|e| sqlite(&e))
}

/// The type or `impl` block a definition belongs to, as declared.
fn owner(conn: &Connection, path: &str, line: u32) -> Result<Option<String>> {
    conn.prepare_cached(
        "SELECT owner.kind, v.tok, owner.sig FROM sym s JOIN files f ON f.id = s.file
         JOIN sym owner ON owner.id = s.parent JOIN vocab v ON v.id = owner.name
         WHERE f.path=?1 AND s.line=?2 ORDER BY s.id LIMIT 1",
    )
    .and_then(|mut select| {
        let named = |row: &rusqlite::Row<'_>| {
            let (kind, lower, sig): (i64, String, Option<String>) =
                (row.get(0)?, row.get(1)?, row.get(2)?);
            let whole = sig.as_deref().and_then(|sig| sig.strip_prefix("impl"));
            Ok(match V5Kind::from_code(kind) {
                Some(V5Kind::Module | V5Kind::Namespace) | None => None,
                Some(V5Kind::Impl) if whole.is_some() => sig,
                Some(_) => Some(display_name(sig.as_deref(), &lower)),
            })
        };
        select
            .query_row(rusqlite::params![path, line], named)
            .optional()
    })
    .map(Option::flatten)
    .map_err(|e| sqlite(&e))
}

/// Up to two lines either side of a hit, read live through custody.
fn body(source: &IndexSourceRoot, path: &str, line: u32, column: u32) -> Option<HitBody> {
    /// Bytes past which a line shows only the part around its match.
    const LONG_LINE: usize = 2_000;
    let Ok(GuardedRead::Source(file)) = source.read_guarded_file(path) else {
        return None;
    };
    let text = decode::text(&file.bytes)?;
    let first = line.saturating_sub(2).max(1);
    let mut whole = !file.prefix_only;
    let lines: Vec<Cow<'_, str>> = (first..)
        .zip(text.lines().skip(first as usize - 1).take(5))
        .map(|(number, text)| {
            if text.len() <= LONG_LINE {
                return text.into();
            }
            whole = false;
            let at = if number == line { column } else { 0 };
            hit_text(text, at as usize).into()
        })
        .collect();
    let last = first + lines.len().saturating_sub(1) as u32;
    let excerpt = lines.join("\n");
    let origin = BodyOrigin::LiveSource {
        file: file_id(path),
        path: RelativePath::new(path).ok()?,
        span: span(first, last),
        range_hash: ContentHash(*blake3::hash(excerpt.as_bytes()).as_bytes()),
        content_hash: None,
        matches_index: None,
    };
    HitBody::new(origin, excerpt, whole).ok()
}

fn now_ns() -> i128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i128::try_from(elapsed.as_nanos()).unwrap_or(i128::MAX)
        })
}

fn encode_cursor(offset: usize) -> Result<se_types::code::AtlasCursor> {
    cursor::wrap('f', &format!("v{RANK_VERSION}.{offset}"))
}

fn decode_cursor(next: &se_types::code::AtlasCursor) -> Result<usize> {
    let payload = cursor::unwrap('f', next)?;
    let prefix = format!("v{RANK_VERSION}.");
    let offset = payload.strip_prefix(&prefix).ok_or_else(cursor::bad)?;
    let parsed: u64 = offset.parse().map_err(|_| cursor::bad())?;
    Ok(usize::try_from(parsed).unwrap_or(usize::MAX))
}
