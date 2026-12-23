//! Compact text is budgeted as UTF-8 and escapes source/record terminal
//! controls, BiDi and invisible characters through the shared sanitizer.
mod diff;
mod inspect;
mod pages;
mod pointer;
use crate::errors::{AtlasResult, capacity};
use crate::search::Signal;
pub use diff::{Beside, fit_report, impact_report};
pub use inspect::{
    INSPECT_HEADING, INSPECT_SINGLE_RESERVE, InspectSections, Surface, focus, inspect, keep_nearby,
    map,
};
pub use pages::{
    changes, drop_impact_rows, fewest_dropped, fit_impact, impact, impact_rows, outline, refs,
};
use pointer::{extent, location, pointer};
use se_types::{OmissionReason, Read, code::*, terminal};
/// Hits shown under one file; the rest of that file's hits on the page are
/// counted, so one noisy file cannot fill the screen.
pub const HITS_PER_FILE: usize = 3;
/// The longest worktree folder an index line shows in full.
const WORKTREE_BYTES: usize = 256;
/// One line of untrusted text: controls, BiDi and invisible characters escaped.
pub fn escape(text: &str) -> String {
    terminal::line(text).into_owned()
}
/// `--full` source keeps its lines and tabs (CRLF read as LF); every other
/// control, BiDi and invisible character is still shown escaped.
pub fn escape_body(text: &str) -> String {
    terminal::text(&text.replace("\r\n", "\n")).into_owned()
}
pub fn search(
    answer: &Answer<Read<SearchResults>>,
    max_bytes: usize,
    explain: bool,
    surface: Surface,
) -> AtlasResult<String> {
    let mut output = String::new();
    match &answer.data {
        Read::Present { value } => {
            match value.fallback_from {
                _ if value.page.items().is_empty() => {
                    output.push_str(none(value.page.window().complete()));
                }
                // Loose words are suggestions; they never count as matches.
                Some(_) if matches!(value.mode, SearchMode::Broad | SearchMode::Related) => {
                    output.push_str("no matches; loose guesses (did you mean):\n");
                }
                Some(previous) => output.push_str(&format!(
                    "[no {previous:?} matches; showing {:?}]\n",
                    value.mode
                )),
                None => (),
            }
            grouped(value.page.items(), explain, surface, &mut output)?;
            if let Some(next) = value.page.next() {
                output.push_str(&more(next.as_str(), surface));
            }
            // More pages are not a gap: the cursor above reaches them.
            let window = value.page.window();
            let gap = window
                .omitted()
                .reason
                .is_some_and(|r| r != OmissionReason::Limit);
            if gap && !value.page.items().is_empty() {
                output.push_str("[partial; inspect coverage or narrow the query]\n");
            }
            if value.bodies_omitted > 0 {
                output.push_str(&format!(
                    "[{} bodies unavailable or omitted for the response budget]\n",
                    value.bodies_omitted
                ));
            }
            if let Some(stats) = &value.text {
                output.push_str(&text_stats(stats));
            }
            if explain {
                output.push_str(&explain_summary(value));
            }
        }
        Read::Absent { checked } => output.push_str(&format!("absent: {}\n", escape(checked))),
        Read::Unknown { what } => output.push_str(&format!("unknown: {}\n", escape(what))),
        Read::Unreadable { source, reason, .. } => output.push_str(&format!(
            "unreadable {}: {}\n",
            escape(source),
            escape(reason)
        )),
    }
    output.push_str(&footer(&answer.index));
    let full = matches!(
        &answer.data,
        Read::Present { value }
            if value.full || value.page.items().iter().any(|h| h.body.is_some())
    );
    let limit = if full {
        max_bytes.min(12 * 1024)
    } else {
        max_bytes
    };
    if output.len() > limit {
        return Err(capacity(
            if full {
                "Atlas full-body response"
            } else {
                "Atlas compact response bytes"
            },
            output.len() as u64,
            limit as u64,
        ));
    }
    Ok(output)
}

fn explain_summary(value: &SearchResults) -> String {
    let items = value.page.items();
    let Some(first) = items.first() else {
        return format!(
            "rank_version: none (0 hits); truncated candidates: {:?}\n",
            value.truncated_candidates
        );
    };
    let has_code = items
        .iter()
        .any(|hit| matches!(hit.target, HitTarget::Code(_)));
    let has_records = items
        .iter()
        .any(|hit| !matches!(hit.target, HitTarget::Code(_)));
    let order = if value.fallback_from.is_some()
        && matches!(value.mode, SearchMode::Broad | SearchMode::Related)
    {
        "near-match spelling suggestions (did you mean)"
    } else {
        match (has_code, has_records) {
            (true, false) => {
                "terms matched, typo-free, signal: definition > source > test > docs, spelled as asked, score, path, line"
            }
            (false, true) => "newest first (occurred_unix_ms desc)",
            _ => {
                "code (terms matched, typo-free, signal: definition > source > test > docs, spelled as asked, score, path, line), records (newest first)"
            }
        }
    };
    format!(
        "rank_version: {}; order: {order}; truncated candidates: {:?}\n",
        first.rank_version, value.truncated_candidates
    )
}

/// The search's tally: every match counted and the files read, then only what
/// was left out, each reason with its own count and what to do about it.
fn text_stats(stats: &TextSearchStats) -> String {
    let plural = |count: u64, one: &str, many: &str| {
        let noun = if count == 1 { one } else { many };
        format!("{count} {noun}")
    };
    let mut line = format!(
        "[{}{} in {}; {} read",
        if stats.matches_at_least {
            "at least "
        } else {
            ""
        },
        plural(stats.matches, "match", "matches"),
        plural(u64::from(stats.matching_files), "file", "files"),
        plural(u64::from(stats.scanned_files), "file", "files"),
    );
    if stats.omitted_matches > 0 {
        line.push_str(&format!(
            "; {} after this page",
            plural(stats.omitted_matches, "match", "matches")
        ));
    }
    let skipped: Vec<String> = [
        (stats.binary_files, "binary"),
        (stats.non_utf8_files, "non-UTF-8"),
        (stats.unavailable_files, "unavailable"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, what)| format!("{count} {what}"))
    .collect();
    if !skipped.is_empty() {
        line.push_str(&format!("; skipped {}", skipped.join(", ")));
    }
    for (count, what) in [
        (stats.changed_files, "read as changed since indexing"),
        (stats.oversized_files, "too large to read to the end"),
        (
            stats.lower_ranked_files,
            "not read: they hold only some of the words",
        ),
        (
            stats.time_limited_files,
            "not read before the time limit: narrow with a path or language, or ask again",
        ),
        (stats.line_limited_files, "cut by the line limit"),
    ] {
        if count > 0 {
            line.push_str(&format!(
                "; {} {what}",
                plural(u64::from(count), "file", "files")
            ));
        }
    }
    line.push_str("]\n");
    line
}

/// The continuation line: the token to repeat the same request with, named
/// as the reader's surface spells it.
fn more(cursor: &str, surface: Surface) -> String {
    match surface {
        Surface::Cli => format!("more: --cursor {}\n", escape(cursor)),
        Surface::Tool => format!("more: cursor {}\n", escape(cursor)),
    }
}
/// Code hits under one header per file, in the order each file first ranks,
/// at most [`HITS_PER_FILE`] each; records and commits keep their own lines.
fn grouped(
    hits: &[SearchHit],
    explain: bool,
    surface: Surface,
    output: &mut String,
) -> AtlasResult<()> {
    let mut groups: Vec<(Option<&str>, Vec<&SearchHit>)> = Vec::new();
    for hit in hits {
        let path = match &hit.target {
            HitTarget::Code(code) => Some(code.pointer.path.as_str()),
            HitTarget::Record(_) | HitTarget::Commit(_) => None,
        };
        match groups
            .iter_mut()
            .find(|(known, _)| path.is_some() && *known == path)
        {
            Some((_, members)) => members.push(hit),
            None => groups.push((path, vec![hit])),
        }
    }
    let single_file = groups.iter().filter(|(path, _)| path.is_some()).count() == 1;
    let per_file = if single_file {
        usize::MAX
    } else {
        HITS_PER_FILE
    };
    let mut bodies = 0;
    for (path, members) in &groups {
        if let Some(path) = path {
            output.push_str(&format!("{}\n", escape(path)));
        }
        for hit in members.iter().take(per_file) {
            let indent = if path.is_some() { "  " } else { "" };
            let line = format!("{} · {}", target(hit, path.is_none()), reason(hit));
            output.push_str(&format!("{indent}{line}{}\n", explained(hit, explain)));
            if let Some(body) = &hit.body {
                let escaped = escape_body(&body.text);
                bodies += escaped.len();
                if bodies > 12 * 1024 {
                    return Err(capacity(
                        "Atlas full-body response",
                        bodies as u64,
                        12 * 1024,
                    ));
                }
                output.push_str(&escaped);
                output.push('\n');
                if !body.complete {
                    output.push_str("[body incomplete]\n");
                }
            }
        }
        let hidden = members.len().saturating_sub(per_file);
        if let Some(path) = path
            && hidden > 0
        {
            let narrow = match surface {
                Surface::Cli => format!("--in {}", escape(path)),
                Surface::Tool => format!("paths [\"{}\"]", escape(path)),
            };
            output.push_str(&format!(
                "  (+{hidden} more in this file; narrow with {narrow})\n"
            ));
        }
    }
    Ok(())
}
/// Why a hit ranked where it did, for `--explain`.
fn explained(hit: &SearchHit, explain: bool) -> String {
    if !explain {
        return String::new();
    }
    let signal = match &hit.target {
        HitTarget::Code(code) => Signal::of(code.pointer.path.as_str(), code.kind.is_some()),
        HitTarget::Record(_) | HitTarget::Commit(_) => {
            return format!(" · evidence {}", hit.reason.match_tier);
        }
    };
    format!(
        " · signal {} · evidence {}",
        signal.label(),
        hit.reason.match_tier
    )
}
pub fn hit_line(hit: &SearchHit) -> String {
    format!("{} · {}", target(hit, true), reason(hit))
}
/// The hit's place and name; a grouped code hit leaves its path to the header.
fn target(hit: &SearchHit, with_path: bool) -> String {
    let place = |code: &CodeHit| match code.pointer.span {
        _ if with_path => location(&code.pointer.path, code.pointer.span),
        Some(span) => format!("L{}", extent(span)),
        None => "file".to_owned(),
    };
    match &hit.target {
        HitTarget::Code(code) if code.kind.is_some() => format!(
            "{} {:?} {}",
            place(code),
            code.kind.unwrap_or(SymbolKind::Function),
            escape(&code.name)
        ),
        HitTarget::Code(code)
            if code.method == FindMethod::MetadataFts && code.pointer.span.is_none() =>
        {
            place(code)
        }
        HitTarget::Code(code) => format!("{} {}", place(code), escape(&code.name)),
        HitTarget::Record(record) => format!(
            "{:?} {} \"{}\"",
            record.pointer.kind,
            escape(record.pointer.key.as_str()),
            escape(&record.line)
        ),
        HitTarget::Commit(commit) => format!(
            "commit {} \"{}\" (Git author time {})",
            oid(&commit.oid),
            escape(&commit.subject),
            commit.author_unix_ms
        ),
    }
}
fn reason(hit: &SearchHit) -> String {
    let mut reason = format!("{:?}", hit.reason.mode);
    if let HitTarget::Code(code) = &hit.target {
        if code.kind.is_some() {
            reason.push_str(" · symbol");
        } else if code.method == FindMethod::MetadataFts {
            reason.push_str(" · path");
        }
    }
    if let Some(agent) = &hit.reason.edited_by {
        reason.push_str(&format!(" · edited by {agent}"));
    }
    if let Some(time) = hit.reason.last_touch_unix_ms {
        reason.push_str(&format!(" · touched {time}"));
    }
    if hit.reason.cited_messages > 0 {
        reason.push_str(&format!(
            " · cited in {} recent msgs",
            hit.reason.cited_messages
        ));
    }
    if hit.reason.text_only {
        reason.push_str(" · text-only");
    }
    if hit.reason.related {
        reason.push_str(" · related");
    }
    if let HitTarget::Code(code) = &hit.target {
        match code.pointer.freshness {
            SnapshotFreshness::Current => (),
            SnapshotFreshness::Stale => reason.push_str(" · stale"),
            SnapshotFreshness::Unknown => reason.push_str(" · unverified revision"),
        }
    }
    reason
}
pub fn resume(code: &ResumeCode) -> AtlasResult<String> {
    let mut output = format!("code {:?}", code.state);
    for item in &code.items {
        match item {
            ResumeChange::File {
                pointer,
                kinds,
                changes,
                author,
                late_attribution,
                baseline_reset,
                ..
            } => {
                output.push_str(&format!(
                    "\n{} {:?} ×{}",
                    self::pointer(pointer),
                    kinds,
                    changes
                ));
                if let Some((_, name)) = author.agent() {
                    output.push_str(&format!(" by {}", escape(name)));
                }
                if *late_attribution {
                    output.push_str(" [late attribution]");
                }
                if *baseline_reset {
                    output.push_str(" [baseline reset]");
                }
            }
            ResumeChange::Bulk(bulk) => output.push_str(&format!(
                "\nrepository activity: {} files {:?}{}",
                bulk.files,
                bulk.reason,
                if bulk.complete { "" } else { " [incomplete]" }
            )),
        }
    }
    if code.unattributed_omitted.is_some_and(|n| n > 0) {
        output.push_str(&format!(
            "\nunattributed: {}",
            code.unattributed_omitted.unwrap_or(0)
        ));
    }
    if !code.complete {
        output.push_str("\n[summary incomplete]");
    }
    if let Some(cursor) = &code.omitted_since {
        output.push_str(&format!("\natlas changes --since {}", cursor.as_str()));
    }
    if output.len() > 600 {
        return Err(capacity(
            "Atlas resume context bytes",
            output.len() as u64,
            600,
        ));
    }
    Ok(output)
}
/// An empty page: honest when complete, otherwise a gap with a next step.
fn none(complete: bool) -> &'static str {
    if complete {
        "no matches\n"
    } else {
        "no matches (incomplete; retry shortly or narrow the query)\n"
    }
}
/// One plain line: index state, file count, and any gap a reader should weigh.
fn footer(index: &IndexSummary) -> String {
    let state = match &index.state {
        IndexState::Current => "current",
        IndexState::Partial { .. } => "partial",
        IndexState::Disabled => "disabled",
        IndexState::NotBuilt => "not built",
        IndexState::Dormant => "dormant",
        IndexState::Absent => "absent",
        IndexState::Opening => "opening",
        IndexState::ColdIndexing { .. } => "indexing",
        IndexState::Updating { .. } => "updating",
        IndexState::VerificationNeeded { .. } => "verification needed",
        IndexState::Suspended { .. } => "suspended",
        IndexState::Unreadable { .. } => "unreadable",
        IndexState::Draining => "draining",
        IndexState::Closed => "closed",
    };
    let c = &index.coverage;
    let mut line = match &index.state {
        IndexState::ColdIndexing {
            discovered_files: 0,
            ..
        } => format!("index: {state} · still listing files"),
        IndexState::ColdIndexing {
            discovered_files, ..
        } => format!(
            "index: {state} · {} of {discovered_files} files so far",
            c.indexed_files
        ),
        _ => format!("index: {state} · {} files", c.indexed_files),
    };
    if let IndexState::Suspended { reason } = &index.state {
        line.push_str(&format!(" · {}", escape(&reason.message())));
    }
    for (count, what) in [
        (c.stale_files, "stale"),
        (c.partial_files + c.failed_files, "incomplete"),
        (c.deferred_files, "skipped"),
    ] {
        if count > 0 {
            line.push_str(&format!(" · {count} {what}"));
        }
    }
    for reason in &c.reasons {
        line.push_str(match reason {
            CoverageReason::TimeLimit => " · deadline reached",
            CoverageReason::StaleSnapshot => " · unverified snapshot",
            CoverageReason::ChangedDuringRead => " · source changed during the read",
            CoverageReason::ReadFailure => " · some files unreadable",
            CoverageReason::SourceBytesLimit => " · extraction cap hit",
            CoverageReason::RetentionGap => " · retained since the oldest kept change",
            _ => continue,
        });
    }
    // Named on every answer: this folder, not the project's own checkout.
    if let Some(worktree) = &index.worktree {
        line.push_str(" · worktree ");
        line.push_str(&terminal::preview_line(&worktree.path, WORKTREE_BYTES, "…"));
    }
    line.push('\n');
    line
}

fn oid(id: &GitObjectId) -> String {
    let bytes = match id {
        GitObjectId::Sha1(v) => v.as_slice(),
        GitObjectId::Sha256(v) => v.as_slice(),
    };
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
