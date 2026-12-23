//! Find's page: matches under their file, the function around each line, and
//! one line that says what was not read and why.
use super::*;

/// The longest declaration a guess shows, and the longest owner.
const GUESS_BYTES: usize = 90;
const OWNER_BYTES: usize = 60;

pub fn search(
    answer: &Answer<Read<SearchResults>>,
    max_bytes: usize,
    explain: bool,
    surface: Surface,
) -> AtlasResult<String> {
    let mut output = String::new();
    match &answer.data {
        Read::Present { value } => results(answer, value, explain, surface, &mut output)?,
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

fn results(
    answer: &Answer<Read<SearchResults>>,
    value: &SearchResults,
    explain: bool,
    surface: Surface,
    output: &mut String,
) -> AtlasResult<()> {
    let items = value.page.items();
    let loose = matches!(value.mode, SearchMode::Broad | SearchMode::Related);
    let guesses = items.iter().any(|hit| hit.reason.related);
    match value.fallback_from {
        _ if items.is_empty() => output.push_str(none(value.page.window().complete())),
        // Loose words are suggestions; they never count as matches.
        Some(_) if loose => {
            output.push_str("no matches; loose guesses (did you mean):\n");
        }
        Some(previous) => output.push_str(&format!(
            "[no {previous:?} matches; showing {:?}]\n",
            value.mode
        )),
        None if guesses => output
            .push_str("guesses fit the description, best first; each lists the words it matched\n"),
        None if loose => {
            output.push_str("closest matches (not every word, or another spelling):\n")
        }
        None => (),
    }
    grouped(items, value.mode, explain, surface, output)?;
    if let Some(total) = value
        .text
        .as_ref()
        .and_then(|stats| total(value, stats, surface))
    {
        output.push_str(&total);
    }
    if let Some(next) = value.page.next() {
        output.push_str(&more(next.as_str(), surface));
    }
    if value.bodies_omitted > 0 {
        output.push_str(&format!(
            "[{} bodies unavailable or omitted for the response budget]\n",
            value.bodies_omitted
        ));
    }
    let timed = answer
        .index
        .coverage
        .reasons
        .contains(&CoverageReason::TimeLimit);
    let unread = value
        .text
        .as_ref()
        .map_or_else(Vec::new, |stats| unread(stats, timed));
    if !unread.is_empty() {
        output.push_str(&format!(
            "[partial: {}; narrow the query or its paths]\n",
            unread.join(", ")
        ));
    } else if !value.page.window().complete() && !items.is_empty() && (timed || !guesses) {
        output.push_str("[partial: not every file was read; narrow the query or its paths]\n");
    }
    if explain {
        output.push_str(&explain_summary(value));
    }
    Ok(())
}

/// How many matches there are past the ones shown, when they were counted.
fn total(value: &SearchResults, stats: &TextSearchStats, surface: Surface) -> Option<String> {
    let items = value.page.items();
    let shown = items.len() as u64;
    if stats.omitted_matches > 0 && items.last().is_some_and(|hit| hit.reason.related) {
        let left = stats.omitted_matches;
        let all = (shown + left).min(u64::from(ATLAS_FIND_PAGE.1));
        let limit = match surface {
            Surface::Cli => format!("--limit {all}"),
            Surface::Tool => format!("limit {all}"),
        };
        return Some(format!("[{left} more fit less well: {limit}]\n"));
    }
    (stats.omitted_matches > 0).then(|| {
        let floor = if value.page.window().complete() {
            ""
        } else {
            "+"
        };
        format!(
            "[showing {shown}; {}{floor} more matches ranked lower]\n",
            stats.omitted_matches
        )
    })
}

/// What the scan did not read, each with its own reason. `timed` says the
/// deadline stopped it; without that, only the file cap can have.
fn unread(stats: &TextSearchStats, timed: bool) -> Vec<String> {
    let unread = if timed {
        "files not read before the time limit"
    } else {
        "files not read (cap on files per search)"
    };
    [
        (stats.time_limited_files, unread),
        (stats.line_limited_files, "files cut at the line limit"),
        (stats.oversized_files, "large files read in part"),
        (stats.unavailable_files, "files unavailable"),
        (stats.non_utf8_files, "files not UTF-8"),
        (stats.binary_files, "binary files"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, what)| format!("{count} {what}"))
    .collect()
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
    } else if items.iter().any(|hit| hit.reason.related) {
        "live edits, exact names and lines, then guesses (words said by the name, comment, signature, text and code of each definition, rarer words a little more), then other word matches"
    } else {
        match (has_code, has_records) {
            (true, false) => {
                "live edits (by signal), then indexed (terms matched, typo-free, signal: definition > source > test > docs, score, path, line)"
            }
            (false, true) => "newest first (occurred_unix_ms desc)",
            _ => {
                "live edits, indexed code (terms matched, typo-free, signal: definition > source > test > docs, score, path, line), records (newest first)"
            }
        }
    };
    format!(
        "rank_version: {}; order: {order}; truncated candidates: {:?}\n",
        first.rank_version, value.truncated_candidates
    )
}

/// Code hits under one header per file, in the order each file first ranks,
/// at most [`HITS_PER_FILE`] each; records and commits keep their own lines.
fn grouped(
    hits: &[SearchHit],
    mode: SearchMode,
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
            output.push_str(&format!(
                "{indent}{}{}{}\n",
                target(hit, path.is_none()),
                notes(hit, mode),
                explained(hit, explain)
            ));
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
            output.push_str(&format!("  +{hidden} more here: {narrow}\n"));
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
        " · {:?} · signal {} · evidence {}",
        hit.reason.mode,
        signal.label(),
        hit.reason.match_tier
    )
}

/// One hit on one line with its path, as long as any line a page gives it.
pub fn hit_line(hit: &SearchHit) -> String {
    target(hit, true) + &notes(hit, SearchMode::Exact)
}

/// The hit's place and text; a grouped code hit leaves its path to the header.
fn target(hit: &SearchHit, with_path: bool) -> String {
    let code = match &hit.target {
        HitTarget::Code(code) => code,
        HitTarget::Record(record) => {
            return format!(
                "{:?} {} \"{}\"",
                record.pointer.kind,
                escape(record.pointer.key.as_str()),
                escape(&record.line)
            );
        }
        HitTarget::Commit(commit) => {
            return format!(
                "commit {} \"{}\" (Git author time {})",
                oid(&commit.oid),
                escape(&commit.subject),
                commit.author_unix_ms
            );
        }
    };
    let place = match code.pointer.span {
        _ if with_path => location(&code.pointer.path, code.pointer.span),
        Some(span) => format!("L{}", extent(span)),
        None => "file".to_owned(),
    };
    let name = if hit.reason.related {
        terminal::preview_line(&code.name, GUESS_BYTES, "…")
    } else {
        escape(&code.name)
    };
    // Every guess is a definition; only other hits need telling apart.
    let label = if hit.reason.related {
        ""
    } else {
        "definition: "
    };
    match (code.kind, &code.enclosing_name) {
        // The owner first: `fn from(_: String) -> Self` says little alone.
        (Some(_), Some(owner)) => {
            let owner = terminal::preview_line(owner, OWNER_BYTES, "…");
            format!("{place} in {owner}: {name}")
        }
        // A signature says what it declares; a bare name needs its kind.
        (Some(_), _) if name.contains(char::is_whitespace) => {
            format!("{place} {label}{name}")
        }
        (Some(kind), _) => format!("{place} {label}{kind:?} {name}"),
        (None, _) if code.method == FindMethod::MetadataFts && code.pointer.span.is_none() => {
            format!("{place} (path match)")
        }
        (None, Some(within)) => format!("{place} in {}: {name}", escape(within)),
        (None, None) => format!("{place} {name}"),
    }
}

/// What sets a hit apart from the rest of its page.
fn notes(hit: &SearchHit, page: SearchMode) -> String {
    let mut notes = String::new();
    let mode = hit.reason.mode;
    if hit.reason.related {
        let words = escape(&hit.reason.matched.join(", "));
        notes.push_str(&format!(" · guess: {words}"));
    } else if mode != page && matches!(mode, SearchMode::Broad | SearchMode::Related) {
        notes.push_str(" · near match");
    }
    if let Some(agent) = &hit.reason.edited_by {
        notes.push_str(&format!(" · edited by {agent}"));
    }
    if let Some(time) = hit.reason.last_touch_unix_ms {
        notes.push_str(&format!(" · touched {time}"));
    }
    if hit.reason.cited_messages > 0 {
        notes.push_str(&format!(
            " · cited in {} recent msgs",
            hit.reason.cited_messages
        ));
    }
    if let HitTarget::Code(code) = &hit.target {
        match code.pointer.freshness {
            SnapshotFreshness::Current => (),
            SnapshotFreshness::Stale => notes.push_str(" · stale"),
            SnapshotFreshness::Unknown => notes.push_str(" · unverified revision"),
        }
    }
    notes
}
