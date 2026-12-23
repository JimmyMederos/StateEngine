//! Find's page: matches under their file, the function around each line, one
//! line that counts every match, and one that says what was not read and why.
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
        Read::Present { value } => results(value, explain, surface, &mut output)?,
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
    // More pages are not a gap: the cursor below reaches them.
    let omitted = value.page.window().omitted().reason;
    let gap = omitted.is_some_and(|reason| reason != OmissionReason::Limit);
    if let Some(total) = value
        .text
        .as_ref()
        .and_then(|stats| total(value, stats, gap, surface))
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
    let unread = value
        .text
        .as_ref()
        .map_or_else(Vec::new, |stats| unread(stats, gap));
    if !unread.is_empty() {
        output.push_str(&format!(
            "[partial: {}; narrow the query or its paths]\n",
            unread.join(", ")
        ));
    } else if gap && !items.is_empty() && !guesses_only(value.text.as_ref()) {
        output.push_str("[partial: not every file was read; narrow the query or its paths]\n");
    }
    if explain {
        output.push_str(&explain_summary(value));
    }
    Ok(())
}

/// Whether nothing holds the words and the answer is guesses alone.
fn guesses_only(stats: Option<&TextSearchStats>) -> bool {
    stats.is_some_and(|stats| stats.matches == 0 && stats.guesses > 0)
}

/// Every match counted, how many are shown, and files with no text to match.
/// Suggestions are not matches and have no total; guesses have their own.
fn total(
    value: &SearchResults,
    stats: &TextSearchStats,
    gap: bool,
    surface: Surface,
) -> Option<String> {
    let items = value.page.items();
    let shown = items.len();
    let guesses = counted(u64::from(stats.guesses), "guess", "guesses");
    if value.fallback_from.is_some() || (stats.matches == 0 && stats.guesses == 0) {
        return None;
    }
    let floor = if stats.matches_at_least {
        "at least "
    } else {
        ""
    };
    let mut line = match stats.matches {
        // Without a full search for the words, nothing is said of them.
        0 if stats.matches_at_least => format!("[{guesses}"),
        0 => format!("[no matches; {guesses}"),
        matches => format!(
            "[{floor}{} in {}",
            counted(matches, "match", "matches"),
            counted(u64::from(stats.matching_files), "file", "files"),
        ),
    };
    if stats.matches > 0 && stats.guesses > 0 {
        line.push_str(&format!(", and {guesses}"));
    }
    if stats.omitted_matches > 0 {
        let more = stats.omitted_matches;
        if items.last().is_some_and(|hit| hit.reason.related) {
            let all = (shown as u64 + more).min(u64::from(ATLAS_FIND_PAGE.1));
            let limit = match surface {
                Surface::Cli => "--limit",
                Surface::Tool => "limit",
            };
            line.push_str(&format!("; {more} more fit less well: {limit} {all}"));
        } else {
            line.push_str(&format!("; showing {shown}, {more} more ranked lower"));
        }
    }
    let skipped = [
        (stats.binary_files, "binary"),
        (stats.unavailable_files, "gone or private"),
    ];
    // With a gap, files that could not be read are part of it.
    for (count, what) in skipped.into_iter().take(if gap { 1 } else { 2 }) {
        if count > 0 {
            let files = counted(u64::from(count), "file", "files");
            line.push_str(&format!("; {files} skipped as {what}"));
        }
    }
    line.push_str("]\n");
    Some(line)
}

fn counted(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// What the search did not read, each with its own reason. `gap` says that
/// the answer may miss something it was asked for.
fn unread(stats: &TextSearchStats, gap: bool) -> Vec<String> {
    let unavailable = if gap { stats.unavailable_files } else { 0 };
    [
        (stats.time_limited_files, "not read before the time limit"),
        (
            stats.lower_ranked_files,
            "not read that hold only some of the words",
        ),
        (stats.line_limited_files, "cut at the line limit"),
        (stats.oversized_files, "too large to read to the end"),
        (unavailable, "unavailable"),
        (stats.non_utf8_files, "not UTF-8"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, what)| format!("{} {what}", counted(u64::from(count), "file", "files")))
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
                "terms matched, typo-free, own files before data, generated and vendored ones, capitals as asked, signal: definition > source > test > docs, spelled as asked, score, path, line"
            }
            (false, true) => "newest first (occurred_unix_ms desc)",
            _ => {
                "code (terms matched, typo-free, own files before data, generated and vendored ones, capitals as asked, signal: definition > source > test > docs, spelled as asked, score, path, line), records (newest first)"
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
