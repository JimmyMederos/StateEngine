//! Finding the lines of a file that answer a query.
//!
//! A grep matcher finds lines holding any pattern; each such line is then
//! checked pattern by pattern with [`LineText::contains`], which requires the
//! match to start and end where the tokenizer would split an identifier, so
//! `id` matches `user_id` and `userId` but not `valid`. A regex is its own
//! whole test. The masked readers below serve reference and caller queries.
use crate::index::{
    IndexError, Result,
    custody::{FULL_READ_LIMIT, GuardedOpen, IndexSourceRoot},
    extract::{Grammar, char_prefix, lex, tokens::boundary},
};
use crate::search::rank::TermHit;
use grep_regex::{RegexMatcher, RegexMatcherBuilder};
use grep_searcher::{Searcher, SearcherBuilder, sinks::Lossy};
use std::{
    cell::OnceCell,
    io::{self, Read},
};

/// Lines kept per file by [`read_masked_lines`].
const LINES_PER_FILE: usize = 200;
/// Bytes of a line kept as hit text.
pub(crate) const TEXT_BYTES: usize = 240;
/// Compiled size of one query's patterns, and of each thread's match cache.
const REGEX_SIZE_LIMIT: usize = 8 << 20;
const REGEX_CACHE_LIMIT: usize = 2 << 20;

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
    /// Empty for ASCII text, which is compared byte by byte.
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
            chars: if text.is_ascii() {
                Vec::new()
            } else {
                lower_chars(&text)
            },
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

/// A line to look for patterns in. A plain pattern is looked for in the
/// line's bytes, lowercased in place; any other in its chars as written and
/// lowercased, position for position.
pub(crate) struct LineText<'t> {
    line: &'t str,
    /// `None` when a char of the line lowercases to a plain letter, which
    /// bytes cannot show.
    lower: OnceCell<Option<String>>,
    wide: OnceCell<(Vec<char>, Vec<char>)>,
}

impl<'t> LineText<'t> {
    pub fn new(line: &'t str) -> Self {
        Self {
            line,
            lower: OnceCell::new(),
            wide: OnceCell::new(),
        }
    }

    /// Whether `pattern` occurs case-insensitively with token-split edges.
    pub fn contains(&self, pattern: &Pattern) -> bool {
        if pattern.text.is_empty() {
            return false;
        }
        let lower = self.lower.get_or_init(|| {
            // The Kelvin sign and the dotted capital I.
            let folds = |c| matches!(c, '\u{212a}' | '\u{130}');
            (self.line.is_ascii() || !self.line.contains(folds))
                .then(|| self.line.to_ascii_lowercase())
        });
        match lower {
            Some(lower) if pattern.chars.is_empty() => self.contains_ascii(lower, &pattern.text),
            _ => self.contains_wide(pattern),
        }
    }

    fn contains_ascii(&self, lower: &str, needle: &str) -> bool {
        let first = needle.split(' ').next().unwrap_or_default();
        let mut from = 0usize;
        while let Some(rest) = lower.get(from..)
            && let Some(at) = rest.find(first)
        {
            let start = from + at;
            let ends = rest.get(at..).and_then(|found| spans(found, needle));
            if ends.is_some_and(|len| self.splits(start) && self.splits(start + len)) {
                return true;
            }
            // A plain needle starts with one byte.
            from = start + 1;
        }
        false
    }

    /// Whether the tokenizer would split the line at byte `at`.
    fn splits(&self, at: usize) -> bool {
        let Some((before, after)) = self.line.split_at_checked(at) else {
            return false;
        };
        let mut after = after.chars();
        match (before.chars().next_back(), after.next()) {
            (Some(previous), Some(current)) => split_between(previous, current, after.next()),
            _ => true,
        }
    }

    fn contains_wide(&self, pattern: &Pattern) -> bool {
        let (original, lower) = self
            .wide
            .get_or_init(|| (self.line.chars().collect(), lower_chars(self.line)));
        let plain: Vec<char>;
        let needle = if pattern.chars.is_empty() {
            plain = pattern.text.chars().collect();
            &plain
        } else {
            &pattern.chars
        };
        let splits = |at: usize| match (at.checked_sub(1), original.get(at)) {
            (Some(left), Some(&current)) => {
                split_between(original[left], current, original.get(at + 1).copied())
            }
            _ => true,
        };
        (0..lower.len()).any(|start| {
            match_at(lower, start, needle).is_some_and(|end| splits(start) && splits(end))
        })
    }
}

/// How many bytes of `text` spell `needle`, which `text` starts with; a space
/// in it stands for any run of whitespace.
fn spans(text: &str, needle: &str) -> Option<usize> {
    let mut rest = text;
    for (at, word) in needle.split(' ').enumerate() {
        if at > 0 {
            let next = rest.trim_start();
            if next.len() == rest.len() {
                return None;
            }
            rest = next;
        }
        rest = rest.strip_prefix(word)?;
    }
    Some(text.len() - rest.len())
}

/// Where a match of `needle` starting at `start` ends; a space in it stands
/// for any run of whitespace.
fn match_at(text: &[char], start: usize, needle: &[char]) -> Option<usize> {
    let mut at = start;
    for &want in needle {
        if want == ' ' {
            let rest = text.get(at..)?;
            let run = rest.iter().take_while(|c| c.is_whitespace()).count();
            if run == 0 {
                return None;
            }
            at += run;
        } else if *text.get(at)? == want {
            at += 1;
        } else {
            return None;
        }
    }
    Some(at)
}

/// Whether a token may end at `previous` and another start at `current`.
fn split_between(previous: char, current: char, next: Option<char>) -> bool {
    !(previous.is_alphanumeric() && current.is_alphanumeric()) || boundary(previous, current, next)
}

fn lower_chars(text: &str) -> Vec<char> {
    text.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// Finds the lines of a file that may answer the query.
pub(crate) struct Lines {
    matcher: RegexMatcher,
    /// The expression names a line break, so it runs over whole files.
    across: bool,
    /// CRLF line ends are read as LF, so that `$` matches before them. Off
    /// for an expression that names a carriage return itself.
    plain_ends: bool,
}

/// A case-insensitive matcher for lines holding any of `patterns`.
pub(crate) fn prefilter(patterns: &[Pattern]) -> Result<Lines> {
    let mut alternatives: Vec<String> = patterns.iter().map(Pattern::prefilter).collect();
    alternatives.sort_unstable();
    alternatives.dedup();
    let matcher = limited()
        .case_insensitive(true)
        .line_terminator(Some(b'\n'))
        .build(&alternatives.join("|"))
        .map_err(|_| IndexError::Invalid("search patterns do not compile"))?;
    Ok(Lines {
        matcher,
        across: false,
        plain_ends: false,
    })
}

/// A matcher for a regex query as written. `^` and `$` match at every line,
/// whether it ends in LF or CRLF. An expression that names a line break
/// matches across lines; every other one stays within a line.
pub(crate) fn regex(pattern: &str) -> Result<Lines> {
    let mut within = limited();
    within.multi_line(true).line_terminator(Some(b'\n'));
    let (matcher, across) = match within.build(pattern) {
        Ok(matcher) => (matcher, false),
        // Only a named line break, or its size, stops a pattern that parses.
        Err(_) => match limited().multi_line(true).build(pattern) {
            Ok(matcher) => (matcher, true),
            Err(_) => {
                return Err(IndexError::Invalid(
                    "regex query is too large once expanded; shorten its repetitions",
                ));
            }
        },
    };
    Ok(Lines {
        matcher,
        across,
        plain_ends: !pattern.contains("\\r") && !pattern.contains('\r'),
    })
}

fn limited() -> RegexMatcherBuilder {
    let mut builder = RegexMatcherBuilder::new();
    builder
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_CACHE_LIMIT);
    builder
}

impl Lines {
    pub fn searcher(&self) -> Searcher {
        SearcherBuilder::new()
            .line_number(true)
            .multi_line(self.across)
            .build()
    }

    /// Offer every matching line of `text` to `on_line` as `(line number,
    /// text)`. A match across lines is offered at its first line.
    pub fn each(
        &self,
        searcher: &mut Searcher,
        text: &[u8],
        on_line: impl FnMut(u32, &str),
    ) -> io::Result<()> {
        let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
        let folded = (self.plain_ends && text.contains(&b'\r')).then(|| plain_ends(text));
        let text = folded.as_deref().unwrap_or(text);
        if self.across {
            self.each_across(searcher, text, on_line)
        } else {
            self.each_within(searcher, text, on_line)
        }
    }

    fn each_within(
        &self,
        searcher: &mut Searcher,
        text: &[u8],
        mut on_line: impl FnMut(u32, &str),
    ) -> io::Result<()> {
        let sink = Lossy(|number, line: &str| {
            on_line(line_number(number), line.trim_end_matches(['\r', '\n']));
            Ok(true)
        });
        searcher.search_slice(&self.matcher, text, sink)
    }

    fn each_across(
        &self,
        searcher: &mut Searcher,
        text: &[u8],
        mut on_line: impl FnMut(u32, &str),
    ) -> io::Result<()> {
        let (mut rest, mut before) = (text, 0u64);
        while !rest.is_empty() {
            let mut found = None;
            let sink = Lossy(|number, lines: &str| {
                let first = lines.split('\n').next().unwrap_or_default();
                let first = first.trim_end_matches('\r');
                on_line(line_number(before + number), first);
                found = Some(number);
                Ok(false)
            });
            searcher.search_slice(&self.matcher, rest, sink)?;
            let Some(number) = found else {
                break;
            };
            // Go on after the line just offered.
            let lines = usize::try_from(number).unwrap_or(usize::MAX);
            let mut ends = rest.iter().enumerate().filter(|(_, byte)| **byte == b'\n');
            let Some((end, _)) = ends.nth(lines.saturating_sub(1)) else {
                break;
            };
            rest = rest.get(end + 1..).unwrap_or_default();
            before += number;
        }
        Ok(())
    }
}

/// `text` with every CRLF as LF; a lone carriage return stays.
fn plain_ends(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        if byte != b'\r' || bytes.peek() != Some(&b'\n') {
            out.push(byte);
        }
    }
    out
}

fn line_number(number: u64) -> u32 {
    u32::try_from(number).unwrap_or(u32::MAX)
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
    let mut file = match root.open_guarded_file(path) {
        Ok(GuardedOpen::File(f)) => f,
        Ok(GuardedOpen::Absent) => return FileRead::Absent,
        Ok(GuardedOpen::Denied | GuardedOpen::Refused) => return FileRead::Refused,
        Err(_) => return FileRead::Failed,
    };
    let (size, mut buf) = (file.opened_revision().size, Vec::new());
    if (&mut file)
        .take(FULL_READ_LIMIT)
        .read_to_end(&mut buf)
        .is_err()
    {
        return FileRead::Failed;
    }
    let (bytes, mut partial) = (buf.len() as u64, size > FULL_READ_LIMIT);
    if buf[..buf.len().min(8 * 1024)].contains(&0) {
        return FileRead::Done { bytes, partial };
    }
    let lossy = String::from_utf8_lossy(&buf);
    let raw = lossy.strip_prefix('\u{feff}').unwrap_or(&lossy);
    let (grammar, mut kept) = (Grammar::detect(path), 0usize);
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
    if bytes[..bytes.len().min(8 * 1024)].contains(&0) {
        return None;
    }
    let raw = String::from_utf8_lossy(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes));
    Some(lex::mask_for(Grammar::detect(path), &raw))
}

/// The trimmed text of a line as shown in a hit.
pub fn hit_text(line: &str) -> String {
    char_prefix(line.trim(), TEXT_BYTES).to_owned()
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
}
