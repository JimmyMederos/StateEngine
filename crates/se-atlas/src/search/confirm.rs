//! Reading candidate files and confirming matches line by line.
//!
//! Files are read only through [`IndexSourceRoot::read_guarded_file`], so the
//! private-file policy and the no-follow custody apply to every byte read,
//! and as the same text the index was built from.
//! A grep prefilter finds lines holding any pattern; each such line is then
//! checked pattern by pattern with [`LineText::contains`], which requires the
//! match to start and end where the tokenizer would split an identifier, so
//! `id` matches `user_id` and `userId` but not `valid`.
use crate::index::{
    IndexError, Result,
    custody::{GuardedRead, IndexSourceRoot},
    decode,
    extract::{
        Grammar, char_prefix, lex,
        tokens::{boundary, in_part},
    },
};
use crate::search::{SearchOutcome, rank::TermHit};
use grep_regex::{RegexMatcher, RegexMatcherBuilder};
use grep_searcher::{Searcher, SearcherBuilder, sinks::Lossy};

/// Confirmed lines kept per file.
const LINES_PER_FILE: usize = 200;
/// Prefilter lines examined per file, confirmed or not.
const SCANNED_LINES_PER_FILE: usize = 20_000;
/// Bytes of a line kept as hit text.
pub(crate) const TEXT_BYTES: usize = 240;
/// Marks a side where a long line is cut.
const CUT: &str = "…";
/// Bytes of a long line shown before its match.
const BYTES_BEFORE: usize = 80;
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// What a pattern stands for in the query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Covers {
    /// One query term, by index.
    Term(usize),
    /// Every plain word at once: the words written as one identifier.
    Words,
}

/// One spelling a query term may take in text.
#[derive(Clone, Debug)]
pub(crate) struct Pattern {
    /// Lowercase; a space stands for any run of whitespace.
    pub text: String,
    chars: Vec<char>,
    pub covers: Covers,
    pub hit: TermHit,
    /// The spelling equals the whole query once separators are removed.
    pub full: bool,
}

impl Pattern {
    pub fn new(text: &str, covers: Covers, hit: TermHit, full: bool) -> Self {
        let text = text.to_lowercase();
        Self {
            chars: lower_chars(&text),
            text,
            covers,
            hit,
            full,
        }
    }

    /// The regex alternative that finds lines that may hold this pattern.
    fn prefilter(&self) -> String {
        self.text
            .split(' ')
            .map(regex_syntax::escape)
            .collect::<Vec<_>>()
            .join(r"\s+")
    }
}

/// A line's chars as written and lowercased, position for position.
pub(crate) struct LineText {
    original: Vec<char>,
    lower: Vec<char>,
}

impl LineText {
    pub fn new(line: &str) -> Self {
        let original: Vec<char> = line.chars().collect();
        let lower = lower_chars(line);
        Self { original, lower }
    }

    /// Whether `pattern` occurs case-insensitively with token-split edges.
    pub fn contains(&self, pattern: &Pattern) -> bool {
        let needle = &pattern.chars;
        if needle.is_empty() {
            return false;
        }
        (0..self.lower.len()).any(|start| {
            self.match_at(start, needle)
                .is_some_and(|end| self.edges_split(start, end))
        })
    }

    fn match_at(&self, start: usize, needle: &[char]) -> Option<usize> {
        let mut at = start;
        for &want in needle {
            if want == ' ' {
                let run = self.lower[at.min(self.lower.len())..]
                    .iter()
                    .take_while(|c| c.is_whitespace())
                    .count();
                if run == 0 {
                    return None;
                }
                at += run;
            } else if self.lower.get(at) == Some(&want) {
                at += 1;
            } else {
                return None;
            }
        }
        Some(at)
    }

    fn edges_split(&self, start: usize, end: usize) -> bool {
        let text = &self.original;
        let splits = |left: usize| {
            let (previous, current) = (text[left], text[left + 1]);
            !(in_part(previous) && in_part(current))
                || boundary(previous, current, text.get(left + 2).copied())
        };
        (start == 0 || splits(start - 1)) && (end >= text.len() || splits(end - 1))
    }
}

fn lower_chars(text: &str) -> Vec<char> {
    text.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// A case-insensitive matcher for lines holding any of `patterns`.
pub(crate) fn prefilter(patterns: &[Pattern]) -> Result<RegexMatcher> {
    let mut alternatives: Vec<String> = patterns.iter().map(Pattern::prefilter).collect();
    alternatives.sort_unstable();
    alternatives.dedup();
    RegexMatcherBuilder::new()
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build(&alternatives.join("|"))
        .map_err(|_| IndexError::Invalid("search patterns do not compile"))
}

/// A matcher for a regex query as written.
pub(crate) fn regex(pattern: &str) -> Result<RegexMatcher> {
    RegexMatcherBuilder::new()
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build(pattern)
        .map_err(|_| IndexError::Invalid("regex query does not compile"))
}

pub(crate) fn searcher() -> Searcher {
    SearcherBuilder::new().line_number(true).build()
}

/// How one file read ended.
pub enum FileRead {
    /// Bytes read; `partial` when a line cap or the full-read limit stopped
    /// the read before the end of the file.
    Done {
        bytes: u64,
        partial: bool,
    },
    Absent,
    Refused,
    Failed,
}

impl FileRead {
    /// Count this read in the outcome's per-reason file counts.
    pub fn tally(&self, outcome: &mut SearchOutcome) {
        match self {
            Self::Done { partial, .. } => {
                outcome.files_read += 1;
                outcome.files_partly_read += usize::from(*partial);
            }
            Self::Absent => outcome.files_absent += 1,
            Self::Refused => outcome.files_refused += 1,
            Self::Failed => outcome.files_read_failed += 1,
        }
    }
}

/// The lines of indexed files that hold one literal, read through custody
/// for callers that judge each line themselves.
pub struct LiteralLines {
    matcher: RegexMatcher,
    searcher: Searcher,
}

impl LiteralLines {
    /// Lines holding `literal`, ignoring case unless `case_exact`.
    pub fn new(literal: &str, case_exact: bool) -> Result<Self> {
        let matcher = RegexMatcherBuilder::new()
            .case_insensitive(!case_exact)
            .build(&regex_syntax::escape(literal))
            .map_err(|_| IndexError::Invalid("the literal does not compile"))?;
        Ok(Self {
            matcher,
            searcher: searcher(),
        })
    }

    /// Offer each line of `path` holding the literal to `on_line`, which
    /// answers whether it kept the line, under the per-file line caps.
    pub fn read(
        &mut self,
        root: &IndexSourceRoot,
        path: &str,
        on_line: impl FnMut(u32, &str) -> bool,
    ) -> FileRead {
        read_lines(root, path, &self.matcher, &mut self.searcher, on_line)
    }
}

/// One file's bytes up to the read limit, and whether it goes on past them.
fn body(root: &IndexSourceRoot, path: &str) -> std::result::Result<(Vec<u8>, bool), FileRead> {
    match root.read_guarded_file(path) {
        Ok(GuardedRead::Source(file)) => Ok((file.bytes, file.prefix_only)),
        Ok(GuardedRead::Absent) => Err(FileRead::Absent),
        Ok(GuardedRead::Denied | GuardedRead::Refused) => Err(FileRead::Refused),
        Err(_) => Err(FileRead::Failed),
    }
}

/// Feed every line of `path` the matcher finds to `on_line` as
/// `(line number, text)`; it answers whether it kept the line. Reading stops
/// after [`LINES_PER_FILE`] kept or [`SCANNED_LINES_PER_FILE`] offered lines.
pub(crate) fn read_lines(
    root: &IndexSourceRoot,
    path: &str,
    matcher: &RegexMatcher,
    searcher: &mut Searcher,
    mut on_line: impl FnMut(u32, &str) -> bool,
) -> FileRead {
    let (raw, cut) = match body(root, path) {
        Ok(body) => body,
        Err(ended) => return ended,
    };
    let bytes = raw.len() as u64;
    let Some(text) = decode::text(&raw) else {
        // Data has no lines, so none are missing.
        return FileRead::Done {
            bytes,
            partial: false,
        };
    };
    let (mut kept, mut offered) = (0usize, 0usize);
    let sink = Lossy(|number, line: &str| {
        let line = line.trim_end_matches(['\r', '\n']);
        offered += 1;
        kept += usize::from(on_line(u32::try_from(number).unwrap_or(u32::MAX), line));
        Ok(kept < LINES_PER_FILE && offered < SCANNED_LINES_PER_FILE)
    });
    match searcher.search_slice(matcher, text.as_bytes(), sink) {
        Ok(()) => FileRead::Done {
            bytes,
            partial: cut || kept >= LINES_PER_FILE || offered >= SCANNED_LINES_PER_FILE,
        },
        Err(_) => FileRead::Failed,
    }
}

/// Read `path` through custody and feed `(grammar, line, raw, code, comments_only)`
/// to `on_line`, stopping after [`LINES_PER_FILE`] kept lines.
pub(crate) fn read_masked_lines(
    root: &IndexSourceRoot,
    path: &str,
    keep_strings: bool,
    mut on_line: impl FnMut(Grammar, u32, &str, &str, Option<&str>) -> bool,
) -> FileRead {
    read_masked_lines_with(
        root,
        path,
        keep_strings,
        |_, _, _| (),
        |_, _, grammar, line, raw, code, comments| on_line(grammar, line, raw, code, comments),
    )
}

pub(crate) fn read_masked_lines_with<T>(
    root: &IndexSourceRoot,
    path: &str,
    keep_strings: bool,
    setup: impl FnOnce(Grammar, &str, &str) -> T,
    mut on_line: impl FnMut(&T, usize, Grammar, u32, &str, &str, Option<&str>) -> bool,
) -> FileRead {
    let (buf, mut partial) = match body(root, path) {
        Ok(body) => body,
        Err(ended) => return ended,
    };
    let bytes = buf.len() as u64;
    let Some(text) = decode::text(&buf) else {
        return FileRead::Done {
            bytes,
            partial: false,
        };
    };
    let raw: &str = &text;
    let (grammar, mut kept) = (Grammar::detect_in(path, raw), 0usize);
    let masked = lex::mask_for(grammar, raw);
    let ctx = setup(grammar, raw, &masked);
    let comments = keep_strings.then(|| lex::mask_comments_for(grammar, raw));
    let mut c_iter = comments.as_deref().map(|s| s.split('\n'));
    let mut line_start = 0usize;
    for (idx, (r, c)) in raw.split('\n').zip(masked.split('\n')).enumerate() {
        let cm = c_iter
            .as_mut()
            .and_then(Iterator::next)
            .map(|s| s.trim_end_matches('\r'));
        let n = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        if on_line(
            &ctx,
            line_start,
            grammar,
            n,
            r.trim_end_matches('\r'),
            c.trim_end_matches('\r'),
            cm,
        ) {
            kept += 1;
            if kept >= LINES_PER_FILE {
                partial = true;
                break;
            }
        }
        line_start += c.len() + 1;
    }
    FileRead::Done { bytes, partial }
}

/// Source `bytes` of `path` with comments and strings masked, line for line,
/// or `None` when they look binary.
pub(crate) fn masked_code(path: &str, bytes: &[u8]) -> Option<String> {
    let raw = decode::text(bytes)?;
    Some(lex::mask_for(Grammar::detect_in(path, &raw), &raw))
}

/// The trimmed text of a line as shown in a hit. Of a long line, the part
/// around byte `at`, where it matches, with `…` where it is cut.
pub fn hit_text(line: &str, at: usize) -> String {
    let text = line.trim();
    if text.len() <= TEXT_BYTES {
        return text.to_owned();
    }
    let at = at.saturating_sub(line.len() - line.trim_start().len());
    let room = TEXT_BYTES - 2 * CUT.len();
    let last = text.len().saturating_sub(room);
    let from = text.ceil_char_boundary(at.saturating_sub(BYTES_BEFORE).min(last));
    // Too close to the start to be worth a cut.
    let from = if from <= CUT.len() { 0 } else { from };
    let shown = char_prefix(text.get(from..).unwrap_or_default(), room);
    let open = if from > 0 { CUT } else { "" };
    let close = if from + shown.len() < text.len() {
        CUT
    } else {
        ""
    };
    format!("{open}{shown}{close}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::MatchKind;

    fn pattern(text: &str) -> Pattern {
        let hit = TermHit {
            kind: MatchKind::Exact,
            evidence: 100,
            idf: 0,
        };
        Pattern::new(text, Covers::Term(0), hit, false)
    }

    #[test]
    fn matches_need_identifier_split_edges() {
        let id = pattern("id");
        for line in ["let user_id = 1;", "userId", "ID", "fn id()", "x.id"] {
            assert!(LineText::new(line).contains(&id), "{line}");
        }
        for line in ["valid", "idx", "IDs", "userid"] {
            assert!(!LineText::new(line).contains(&id), "{line}");
        }
        let run = pattern("self.conn.run");
        assert!(LineText::new("    Self.conn.runQuery()").contains(&run));
        assert!(!LineText::new("self.conn.running").contains(&run));
        let phrase = pattern("open the door");
        assert!(LineText::new("// Open   the\tdoor now").contains(&phrase));
        assert!(!LineText::new("open thedoor").contains(&phrase));
        let arrow = pattern("->");
        assert!(LineText::new("fn f() -> u8").contains(&arrow));
    }

    #[test]
    fn a_long_line_is_shown_around_its_match() {
        let line = format!("  {}needle{}", "é ".repeat(300), " after".repeat(100));
        let at = line.find("needle").unwrap_or_default();
        let shown = hit_text(&line, at);
        assert!(shown.starts_with('…') && shown.ends_with('…'), "{shown}");
        assert!(
            shown.contains("needle after") && shown.len() <= TEXT_BYTES,
            "{shown}"
        );
        // Near an end, only the other side is cut.
        let shown = hit_text(&line, 2);
        assert!(shown.starts_with("é é") && shown.ends_with('…'), "{shown}");
        let shown = hit_text(&line, line.len() - 5);
        assert!(
            shown.starts_with('…') && shown.ends_with("after after"),
            "{shown}"
        );
        assert_eq!(hit_text("\tshort needle \n", 7), "short needle");
    }
}
