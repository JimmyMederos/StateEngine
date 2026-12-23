//! `find`: index search, the dirty-file overlay and the top-K stat check,
//! merged into one ranked page. Lines read live come first; index rows of
//! any file read live are dropped, so a stale line never shows beside its
//! replacement. Close spellings offered when nothing matched are a labelled
//! fallback, never ordinary hits.
use super::{
    Examined, PageFacts, answer, check_scope, checked, cursor, file_id, kind, language_tags, page,
    pointer, size, span, unknown,
};
use crate::service::{
    dirty::Change,
    error::{index_error, sqlite},
    overlay::{self, FreshHit, Overlay, Terms},
    read::{RecordCheck, STARTING},
    root::{Dirty, Msg, Shared},
};
use rusqlite::{Connection, OptionalExtension};
use se_atlas::index::{
    custody::{GuardedRead, IndexSourceRoot},
    decode,
    extract::{LanguageTag, SymbolKind as V5Kind, display_name},
    store::Reader,
};
use se_atlas::search::{
    Hit, HitField, Ideas, KindFilter, MatchKind, QueryMode, SearchOutcome, SearchRequest, Signal,
};
use se_types::code::AtlasText as _;
use se_types::{
    Read, Result, SeError,
    code::{
        Answer, BodyOrigin, CodeHit, ContentHash, CoverageReason, FindMethod, FindQuery, HitBody,
        HitReason, HitTarget, IndexState, IndexSummary, RecordKind, RelativePath, SearchHit,
        SearchKind, SearchMode, SearchResults, SearchScope, SnapshotFreshness, SymbolId,
        TextSearchStats,
    },
};
use std::collections::BTreeSet;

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
    let offset = match &query.next {
        Some(next) => decode_cursor(next)?,
        None => 0,
    };
    shared.with_reader(|reader| {
        let outcome = se_atlas::search::search(reader, &source, &request(query, offset))
            .map_err(|error| index_error(&error))?;
        let view = View {
            shared,
            reader,
            source: &source,
            index,
            dirty,
        };
        assemble(&view, query, offset, &outcome)
    })
}

/// What one query reads from: the root, its connection, and the summary
/// and dirty paths taken together when the query began.
struct View<'a> {
    shared: &'a Shared,
    reader: &'a Reader,
    source: &'a IndexSourceRoot,
    index: &'a IndexSummary,
    dirty: &'a Dirty,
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
    request.limit = offset
        .saturating_add(usize::from(query.budget.max_results))
        .min(se_atlas::search::MAX_LIMIT);
    request.max_bytes = se_atlas::search::MAX_MAX_BYTES;
    request.deadline = query.budget.work;
    request
}

pub(crate) fn admits(scope: &SearchScope, path: &str) -> bool {
    let in_path = scope.paths.is_empty()
        || RelativePath::new(path).is_ok_and(|relative| scope.includes_path(&relative));
    let tags = language_tags(&scope.languages);
    in_path && (tags.is_empty() || tags.contains(&LanguageTag::detect(path)))
}

/// One merged row before mapping.
enum Row<'h> {
    Fresh(FreshHit),
    Indexed(&'h Hit),
}

impl Row<'_> {
    fn key(&self) -> (&str, u32) {
        match self {
            Self::Fresh(hit) => (&hit.path, hit.line),
            Self::Indexed(hit) => (&hit.path, hit.line),
        }
    }
}

fn assemble(
    view: &View<'_>,
    query: &FindQuery,
    offset: usize,
    outcome: &SearchOutcome,
) -> Result<Answer<Read<SearchResults>>> {
    let (shared, source, dirty) = (view.shared, view.source, view.dirty);
    let kinds = filter(query.kind);
    let terms = Terms::new(
        query.query.as_str(),
        query.regex,
        matches!(kinds, KindFilter::All | KindFilter::Text),
        matches!(kinds, KindFilter::All | KindFilter::Path),
    );
    let mut fresh = Overlay::default();
    fresh.read(source, &terms, &dirty.paths, &|path| {
        admits(&query.scope, path)
    });
    let checked_files = answer_files(outcome, &fresh.stale);
    let conn = view.reader.connection();
    let stale = overlay::stale_files(conn, source, &checked_files, now_ns());
    if !stale.is_empty() {
        if let Ok(mut set) = shared.dirty() {
            for path in &stale {
                set.mark(path, Change::Modified);
            }
        }
        shared.send(Msg::Wake);
        for path in &stale {
            fresh.file(source, &terms, path);
        }
    }
    fresh.unread = fresh.unread.max(unreproduced(outcome, &fresh, kinds));
    let verified: BTreeSet<&str> = checked_files
        .iter()
        .map(String::as_str)
        .filter(|path| !fresh.stale.contains(*path))
        .collect();
    // Live lines lead the page; among them, the same signal order as the index.
    fresh.hits.sort_by_key(|hit| Signal::of(&hit.path, false));
    let mut rows: Vec<Row<'_>> = fresh.hits.drain(..).map(Row::Fresh).collect();
    rows.extend(
        outcome
            .hits
            .iter()
            .filter(|hit| !fresh.stale.contains(&hit.path))
            .map(Row::Indexed),
    );
    let mut seen = BTreeSet::new();
    rows.retain(|row| {
        let (path, line) = row.key();
        seen.insert((path.to_owned(), line))
    });
    let partial = outcome.stopped_early() || fresh.unread > 0 || dirty.overflowed;
    let mut index = view.index.clone();
    if outcome.deadline_reached {
        index.note(CoverageReason::TimeLimit);
    }
    if fresh.unread > 0 || dirty.overflowed || !stale.is_empty() {
        updating(&mut index, fresh.unread.max(stale.len()));
    }
    let context = Context {
        conn,
        source,
        verified: &verified,
        full: query.full,
    };
    let mut shape = Shape {
        offset,
        examined: Examined::of(partial, outcome.deadline_reached),
        stats: stats(outcome, &fresh),
        guesses: false,
        more_ranked: outcome.omitted > 0 || outcome.omitted_at_least,
    };
    if rows.is_empty() && !outcome.guesses.is_empty() {
        let guesses: Vec<Row<'_>> = outcome.guesses.iter().map(Row::Indexed).collect();
        shape.guesses = true;
        shape.more_ranked = false;
        return finish(&context, &index, query, &guesses, &shape);
    }
    finish(&context, &index, query, &rows, &shape)
}

/// Files read live whose index rows were dropped but which the literal
/// overlay cannot fully re-evaluate: a symbol search (the overlay reads lines,
/// not declarations) or a search whose hits came from close spellings.
fn unreproduced(outcome: &SearchOutcome, fresh: &Overlay, kinds: KindFilter) -> usize {
    if fresh.stale.is_empty() {
        return 0;
    }
    let close = |hit: &Hit| {
        matches!(
            hit.match_kind,
            MatchKind::Fuzzy { .. }
                | MatchKind::Partial
                | MatchKind::Compact
                | MatchKind::Idea
                | MatchKind::Guess
        )
    };
    let fuzzy = outcome.hits.iter().any(close) || !outcome.guesses.is_empty();
    if matches!(kinds, KindFilter::Symbol) || fuzzy {
        fresh.stale.len()
    } else {
        0
    }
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
    offset: usize,
    examined: Examined,
    stats: TextSearchStats,
    guesses: bool,
    /// The search ranked more hits than it returned.
    more_ranked: bool,
}

/// Distinct files of the answer, in rank order, not already read live.
fn answer_files(outcome: &SearchOutcome, read: &BTreeSet<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for hit in &outcome.hits {
        if out.len() >= overlay::MAX_STAT_FILES {
            break;
        }
        if !read.contains(&hit.path) && !out.contains(&hit.path) {
            out.push(hit.path.clone());
        }
    }
    out
}

fn stats(outcome: &SearchOutcome, fresh: &Overlay) -> TextSearchStats {
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    TextSearchStats {
        scanned_files: count(outcome.files_read),
        matching_files: 0,
        binary_files: 0,
        non_utf8_files: 0,
        oversized_files: count(outcome.files_partly_read),
        changed_files: count(fresh.stale.len()),
        unavailable_files: count(
            outcome.files_absent + outcome.files_refused + outcome.files_read_failed + fresh.unread,
        ),
        time_limited_files: count(outcome.files_unread),
        line_limited_files: 0,
        omitted_matches: outcome.omitted as u64,
    }
}

struct Context<'a> {
    conn: &'a Connection,
    source: &'a IndexSourceRoot,
    verified: &'a BTreeSet<&'a str>,
    full: bool,
}

fn finish(
    context: &Context<'_>,
    index: &IndexSummary,
    query: &FindQuery,
    rows: &[Row<'_>],
    shape: &Shape,
) -> Result<Answer<Read<SearchResults>>> {
    let mut budget = query.budget;
    if query.full {
        budget.max_bytes = budget.max_bytes.min(FULL_RESPONSE as u32);
    }
    // Sized with the longest cursor, mode and omitted-body count, so a page
    // that gains any of them still fits.
    let widest = encode_cursor(se_atlas::search::MAX_LIMIT)?;
    let mut empty = results(index, query, Vec::new(), Some(widest), 0, shape)?;
    empty.mode = SearchMode::Literal;
    empty.bodies_omitted = budget.max_results;
    count_left(&mut empty, rows.len());
    let mut bytes = size(&answer(index, Read::Present { value: empty }));
    let (mut items, mut bodies_omitted) = (Vec::new(), 0u16);
    let mut body_bytes = 0usize;
    let mut stopped_at = None;
    let mut guesses = query.guesses.map_or(usize::MAX, usize::from);
    for (at, row) in rows.iter().enumerate().skip(shape.offset) {
        let guess = matches!(row, Row::Indexed(hit) if hit.match_kind == MatchKind::Idea);
        if items.len() >= usize::from(budget.max_results) || (guess && guesses == 0) {
            stopped_at = Some(at);
            break;
        }
        let mut hit = search_hit(context, row)?;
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
    let resume_at = stopped_at
        .or_else(|| (shape.more_ranked && !items.is_empty()).then_some(shape.offset + items.len()));
    let next = resume_at
        .filter(|at| *at < se_atlas::search::MAX_LIMIT && !items.is_empty())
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
        page: page(
            items,
            PageFacts {
                index,
                budget: query.budget,
                after: query.next.as_ref(),
                next,
                examined: shape.examined,
                bytes,
            },
        )?,
        truncated_candidates: Some(truncated),
        full: query.full,
        bodies_omitted: 0,
        text: Some(shape.stats.clone()),
    })
}

fn search_hit(context: &Context<'_>, row: &Row<'_>) -> Result<SearchHit> {
    let (path, line, text, field, kind_of, matched, words) = match row {
        Row::Fresh(hit) => (
            hit.path.as_str(),
            hit.line,
            hit.text.as_str(),
            if hit.line == 0 {
                HitField::Path
            } else {
                HitField::Body
            },
            None,
            MatchKind::Exact,
            &[][..],
        ),
        Row::Indexed(hit) => (
            hit.path.as_str(),
            hit.line,
            hit.text.as_str(),
            hit.field,
            hit.symbol_kind,
            hit.match_kind,
            hit.words.as_slice(),
        ),
    };
    let live = matches!(row, Row::Fresh(_))
        || matches!(field, HitField::Body | HitField::Signature)
        || context.verified.contains(path);
    let freshness = if live {
        SnapshotFreshness::Current
    } else {
        SnapshotFreshness::Unknown
    };
    let hash = indexed_hash(context.conn, path)?.filter(|_| !matches!(row, Row::Fresh(_)));
    let symbol = if field == HitField::Symbol {
        symbol_key(context.conn, path, line)?
    } else {
        None
    };
    let lines = (line > 0).then_some((line, line));
    let mode = mode_of(matched);
    let body = if context.full && line > 0 {
        body(context.source, path, line)
    } else {
        None
    };
    Ok(SearchHit {
        target: HitTarget::Code(CodeHit {
            pointer: pointer(path, lines, hash, freshness)?,
            symbol: symbol.map(SymbolId),
            name: text.to_owned(),
            kind: kind_of.map(kind),
            method: method(field, matched),
            accuracy: None,
            // An edit not yet indexed may have moved the outline's lines.
            enclosing_name: match row {
                Row::Indexed(_) if field == HitField::Body => {
                    enclosing_name(context.conn, path, line)?
                }
                // Nobody asked for the name, so it has to say whose it is.
                Row::Indexed(_) if matched == MatchKind::Idea => owner(context.conn, path, line)?,
                Row::Indexed(_) | Row::Fresh(_) => None,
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
            matched: words.to_vec(),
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
fn body(source: &IndexSourceRoot, path: &str, line: u32) -> Option<HitBody> {
    let Ok(GuardedRead::Source(file)) = source.read_guarded_file(path) else {
        return None;
    };
    let text = decode::text(&file.bytes)?;
    let first = line.saturating_sub(2).max(1);
    let lines: Vec<&str> = text.lines().skip(first as usize - 1).take(5).collect();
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
    HitBody::new(origin, excerpt, !file.prefix_only).ok()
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
