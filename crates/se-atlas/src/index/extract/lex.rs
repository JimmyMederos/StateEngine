//! The shared lexical pass. It returns a copy of the text of identical byte
//! length in which comments and string contents are blanked to spaces, so the
//! delimiter scanner and outline rules never mistake a quoted brace for code.
//! Newlines survive, so offsets and line numbers stay aligned with the source.
mod jsx;
pub(super) use jsx::ends_element;
mod scripting;

use super::{Grammar, generic::embed};
use std::cell::Cell;

/// Lexical features a language enables.
pub(crate) mod feature {
    /// Block comments nest.
    pub const NESTED: u32 = 1;
    /// Simple strings may span lines; otherwise a newline ends them.
    pub const MULTILINE: u32 = 1 << 1;
    /// `"""` and `'''` strings.
    pub const TRIPLE: u32 = 1 << 2;
    /// Raw backtick strings that may span lines, with no escapes (Go).
    pub const BACKTICK: u32 = 1 << 3;
    /// Raw strings `r#"..."#`, `br"..."`, `cr"..."` and the
    /// character-literal/lifetime split.
    pub const RUST: u32 = 1 << 4;
    /// Regular-expression literals after an operator.
    pub const REGEX: u32 = 1 << 5;
    /// `#` starts a comment only at line start or after whitespace.
    pub const HASH_AFTER_SPACE: u32 = 1 << 6;
    /// Template literals: escapes, and `${...}` code that may nest strings
    /// and templates of its own.
    pub const TEMPLATE: u32 = 1 << 7;
    /// `'` opens a character literal (`'a'`, `'\n'`) and nothing else: in
    /// `foldl'`, `'a list`, `X'First` and `'quoted` it is code.
    pub const CHAR: u32 = 1 << 8;
    /// A backslash inside a string is an ordinary character.
    pub const NO_ESCAPE: u32 = 1 << 9;
    /// Regular expressions may also follow a word such as `if` or `split`.
    pub const REGEX_AFTER_WORD: u32 = 1 << 10;
    /// Here-documents: `<<EOS`, `<<~EOS`, `<<-"EOS"`, `<<<EOS`.
    pub const HEREDOC: u32 = 1 << 11;
    /// Perl's `q{}`, `qw()`, `m//`, `s///`, `tr///`.
    pub const PERL_QUOTES: u32 = 1 << 12;
    /// Ruby's `%w[]` and `%q()`.
    pub const PERCENT_QUOTES: u32 = 1 << 13;
    /// Elixir's `~r/../` and `~s(..)`, and its character `?x`.
    pub const SIGILS: u32 = 1 << 14;
    /// Lua's `[[..]]` and `[==[..]==]`, also behind a comment marker.
    pub const LONG_BRACKETS: u32 = 1 << 15;
    /// One quoted character: `#\(`, `\(` and `?(`.
    pub const LISP_CHAR: u32 = 1 << 16;
    /// Erlang's `$x` character.
    pub const DOLLAR_CHAR: u32 = 1 << 17;
    /// A comment marker behind a backslash is text (TeX `\%`).
    pub const ESCAPED_MARKER: u32 = 1 << 18;
    /// A backtick, not a backslash, escapes inside strings (PowerShell).
    pub const BACKTICK_ESCAPE: u32 = 1 << 19;
    /// `'` is a transpose after a value and opens a string elsewhere.
    pub const TRANSPOSE: u32 = 1 << 20;
    /// Single-quoted strings know no escape, double-quoted ones do.
    pub const RAW_SINGLE: u32 = 1 << 21;
    /// Elements of markup may stand where a value may (JSX).
    pub const JSX: u32 = 1 << 22;
}

/// Interpolations nested deeper than this blank the rest of the file.
const MAX_TEMPLATE_DEPTH: usize = 32;
use feature::*;

#[derive(Clone, Copy)]
pub(crate) struct LexSpec {
    /// Markers of a comment that runs to the end of its line.
    pub line: &'static [&'static str],
    /// The same, only as the first thing on a line, in any case. A leading
    /// `|` asks for the first column, a leading `7` for the seventh.
    pub start: &'static [&'static str],
    /// Block comment delimiters. One written `^=begin` opens and closes only
    /// at the start of a line and takes whole lines; an empty closer means
    /// the end of the file.
    pub blocks: &'static [(&'static str, &'static str)],
    pub quotes: &'static [u8],
    /// Raw strings that may span lines, such as `{|` and `|}`.
    pub raw: &'static [(&'static str, &'static str)],
    /// What opens code inside a double-quoted string, such as `#{`.
    pub interpolation: &'static str,
    pub features: u32,
}

impl LexSpec {
    /// No comments and no strings.
    pub const PLAIN: Self = Self {
        line: &[],
        start: &[],
        blocks: &[],
        quotes: b"",
        raw: &[],
        interpolation: "",
        features: 0,
    };
    pub const C_LIKE: Self = Self {
        line: &["//"],
        blocks: &[("/*", "*/")],
        quotes: b"\"'",
        features: TRIPLE,
        ..Self::PLAIN
    };
    pub const HASH_LIKE: Self = Self {
        line: &["#"],
        quotes: b"\"'",
        features: HASH_AFTER_SPACE,
        ..Self::PLAIN
    };

    pub(super) fn has(&self, feature: u32) -> bool {
        self.features & feature != 0
    }
}

const C_LIKE: LexSpec = LexSpec::C_LIKE;
const HASH_LIKE: LexSpec = LexSpec::HASH_LIKE;

pub(super) fn spec_for(grammar: Grammar) -> Option<LexSpec> {
    Some(match grammar {
        Grammar::Rust => LexSpec {
            quotes: b"\"",
            features: NESTED | MULTILINE | RUST,
            ..C_LIKE
        },
        Grammar::TypeScript | Grammar::JavaScript => LexSpec {
            features: TEMPLATE | REGEX | JSX,
            ..C_LIKE
        },
        Grammar::Go => LexSpec {
            features: BACKTICK,
            ..C_LIKE
        },
        Grammar::C | Grammar::Cpp | Grammar::Java | Grammar::CSharp | Grammar::Kotlin => C_LIKE,
        Grammar::Zig => LexSpec {
            blocks: &[],
            features: 0,
            ..C_LIKE
        },
        Grammar::Python => LexSpec {
            features: TRIPLE,
            ..HASH_LIKE
        },
        Grammar::Shell => LexSpec {
            features: HASH_AFTER_SPACE | MULTILINE,
            ..HASH_LIKE
        },
        Grammar::Toml => LexSpec {
            features: HASH_AFTER_SPACE | TRIPLE,
            ..HASH_LIKE
        },
        Grammar::Yaml | Grammar::Makefile | Grammar::Dockerfile => HASH_LIKE,
        Grammar::Sql => LexSpec {
            line: &["--"],
            features: 0,
            ..C_LIKE
        },
        Grammar::Json => LexSpec {
            quotes: b"\"",
            features: 0,
            ..C_LIKE
        },
        Grammar::Listed(spec) => spec.lex,
        Grammar::Markdown | Grammar::Text => return None,
    })
}

/// Mask comments and string contents for the grammar; prose formats are
/// returned unchanged.
pub(crate) fn mask_for(grammar: Grammar, text: &str) -> String {
    masked(grammar, text, true)
}

/// Mask only comments for the grammar while respecting string boundaries so
/// comment delimiters inside string literals are left untouched.
pub(crate) fn mask_comments_for(grammar: Grammar, text: &str) -> String {
    masked(grammar, text, false)
}

/// What opens a comment in the grammar's own code.
pub(crate) fn comment_marks(grammar: Grammar) -> Vec<&'static str> {
    let Some(spec) = spec_for(grammar.base()) else {
        return Vec::new();
    };
    let starts = spec
        .start
        .iter()
        .map(|mark| mark.trim_start_matches(['|', '7']));
    let blocks = spec
        .blocks
        .iter()
        .map(|(open, _)| open.trim_start_matches('^'));
    spec.line
        .iter()
        .copied()
        .chain(starts)
        .chain(blocks)
        .collect()
}

fn masked(grammar: Grammar, text: &str, mask_strings: bool) -> String {
    if let Some(composed) = embed::mask(grammar, text, mask_strings) {
        return composed;
    }
    match spec_for(grammar.base()) {
        Some(spec) => mask_with(text, &spec, mask_strings),
        None => text.to_owned(),
    }
}

/// Bytes that can open a comment or a string, so every other byte is code
/// at the cost of one lookup.
fn openers(spec: &LexSpec) -> [bool; 256] {
    let mut table = [false; 256];
    let texts = spec
        .line
        .iter()
        .chain(spec.blocks.iter().map(|(open, _)| open));
    let texts = texts.chain(spec.raw.iter().map(|(open, _)| open));
    // One that must start its line is looked for there.
    for text in texts.filter(|text| !text.starts_with('^')) {
        if let Some(byte) = text.as_bytes().first() {
            table[usize::from(*byte)] = true;
        }
    }
    for byte in spec.quotes {
        table[usize::from(*byte)] = true;
    }
    for (feature, bytes) in [
        (BACKTICK | TEMPLATE, &b"`"[..]),
        (RUST, b"r'"),
        (REGEX, b"/"),
        (CHAR | TRANSPOSE, b"'"),
        (HEREDOC, b"<"),
        (PERL_QUOTES, b"qmsty$"),
        (PERCENT_QUOTES, b"%"),
        (SIGILS, b"~?"),
        (LONG_BRACKETS, b"["),
        (LISP_CHAR, b"#\\?"),
        (DOLLAR_CHAR, b"$"),
    ] {
        if spec.has(feature) {
            for byte in bytes {
                table[usize::from(*byte)] = true;
            }
        }
    }
    table
}

/// How one text is read.
struct Reading<'a> {
    spec: &'a LexSpec,
    mask_strings: bool,
    /// The end of the last line in which a regular expression never closed.
    unclosed: Cell<usize>,
}

pub(super) fn mask_with(text: &str, spec: &LexSpec, mask_strings: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let opens = openers(spec);
    let how = &Reading {
        spec,
        mask_strings,
        unclosed: Cell::new(0),
    };
    let mut heredocs = scripting::Heredocs::new(bytes);
    let mut markup = spec.has(JSX).then(|| jsx::Markup::of(bytes)).flatten();
    let (mut i, mut previous, mut leading) = (0, b'\n', true);
    while i < bytes.len() {
        if let Some(end) = markup
            .as_mut()
            .and_then(|markup| markup.step(bytes, i, previous))
        {
            // A closed tag ends a value, as a closing quote does.
            previous = match bytes[end - 1] {
                b'>' => b'"',
                byte => byte,
            };
            i = end;
            continue;
        }
        if leading
            && !bytes[i].is_ascii_whitespace()
            && let Some(end) = leading_comment_end(bytes, i, spec)
        {
            blank(&mut out, i, end);
            i = end;
            continue;
        }
        if bytes[i] == b'\n' {
            leading = true;
            i += 1;
            if let Some(end) = heredocs.body_end(i) {
                if mask_strings {
                    blank(&mut out, i, end);
                }
                i = end;
            }
            continue;
        }
        if !opens[usize::from(bytes[i])] {
            if !bytes[i].is_ascii_whitespace() {
                previous = bytes[i];
                leading = false;
            }
            i += 1;
            continue;
        }
        if let Some(end) = comment_end(bytes, i, spec) {
            blank(&mut out, i, end);
            i = end;
            continue;
        }
        leading = false;
        if spec.has(HEREDOC)
            && let Some(end) = heredocs.opened(i)
        {
            previous = b'"';
            i = end;
            continue;
        }
        if spec.has(TEMPLATE) && bytes[i] == b'`' {
            let end = mask_template(bytes, &mut out, i, how);
            previous = b'"';
            i = end;
            continue;
        }
        if !spec.interpolation.is_empty() && bytes[i] == b'"' {
            let end = scripting::interpolated(bytes, &mut out, i, how);
            previous = b'"';
            i = end;
            continue;
        }
        if let Some((inner, end)) = string_span(bytes, i, how, previous) {
            if mask_strings {
                blank(&mut out, inner.0, inner.1);
            }
            previous = b'"';
            i = end;
            continue;
        }
        if !bytes[i].is_ascii_whitespace() {
            previous = bytes[i];
        }
        i += 1;
    }
    // Every blanked span starts and ends at ASCII delimiters, so the bytes
    // stay valid UTF-8; the lossy path only guards that invariant.
    String::from_utf8(out)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

fn blank(out: &mut [u8], start: usize, end: usize) {
    let end = end.min(out.len());
    for byte in &mut out[start.min(end)..end] {
        if *byte != b'\n' {
            *byte = b' ';
        }
    }
}

/// The end of a comment that must be the first thing on its line.
fn leading_comment_end(bytes: &[u8], i: usize, spec: &LexSpec) -> Option<usize> {
    if spec.start.is_empty() && !spec.blocks.iter().any(|(open, _)| open.starts_with('^')) {
        return None;
    }
    // No marker stands further in than the seventh column.
    let before = bytes[..i].iter().rev().take(8);
    let column = before.take_while(|b| **b != b'\n').count();
    let begins = |marker: &str| {
        let head = bytes.get(i..i + marker.len());
        let bounded = !marker.ends_with(|c: char| c.is_ascii_alphabetic())
            || !bytes.get(i + marker.len()).copied().is_some_and(is_ident);
        bounded && head.is_some_and(|head| head.eq_ignore_ascii_case(marker.as_bytes()))
    };
    let line_end = || find_from(bytes, i, b"\n").unwrap_or(bytes.len());
    for marker in spec.start {
        let (marker, at) = match (marker.strip_prefix('|'), marker.strip_prefix('7')) {
            (Some(marker), _) => (marker, Some(0)),
            (_, Some(marker)) => (marker, Some(6)),
            _ => (*marker, None),
        };
        if at.is_none_or(|at| at == column) && begins(marker) {
            return Some(line_end());
        }
    }
    for (open, close) in spec.blocks {
        let Some(open) = open.strip_prefix('^') else {
            continue;
        };
        let word = open != "=" || bytes.get(i + 1).is_some_and(u8::is_ascii_alphabetic);
        if column != 0 || !word || !begins(open) {
            continue;
        }
        let Some(close) = close.strip_prefix('^') else {
            return Some(bytes.len());
        };
        let needle = [b"\n", close.as_bytes()].concat();
        return Some(find_from(bytes, i, &needle).map_or(bytes.len(), |at| {
            find_from(bytes, at + 1, b"\n").unwrap_or(bytes.len())
        }));
    }
    None
}

fn comment_end(bytes: &[u8], i: usize, spec: &LexSpec) -> Option<usize> {
    let rest = &bytes[i..];
    if spec.has(ESCAPED_MARKER) && i > 0 && bytes[i - 1] == b'\\' {
        return None;
    }
    for (open, close) in spec.blocks {
        if rest.starts_with(open.as_bytes()) {
            let nested = spec.has(NESTED);
            return Some(block_end(bytes, i + open.len(), open, close, nested));
        }
    }
    for marker in spec.line {
        if !rest.starts_with(marker.as_bytes()) {
            continue;
        }
        if spec.has(HASH_AFTER_SPACE)
            && *marker == "#"
            && i > 0
            && !bytes[i - 1].is_ascii_whitespace()
        {
            continue;
        }
        if spec.has(LONG_BRACKETS)
            && let Some((_, end)) = scripting::long_bracket(bytes, i + marker.len())
        {
            return Some(end);
        }
        return Some(find_from(bytes, i, b"\n").unwrap_or(bytes.len()));
    }
    None
}

fn block_end(bytes: &[u8], mut i: usize, open: &str, close: &str, nested: bool) -> usize {
    let mut depth = 1;
    while i < bytes.len() {
        if bytes[i..].starts_with(close.as_bytes()) {
            depth -= 1;
            i += close.len();
            if depth == 0 {
                return i;
            }
        } else if nested && bytes[i..].starts_with(open.as_bytes()) {
            depth += 1;
            i += open.len();
        } else {
            i += 1;
        }
    }
    bytes.len()
}

type Span = ((usize, usize), usize);

/// The blanked interior and the resume offset of a string starting at `i`.
fn string_span(bytes: &[u8], i: usize, how: &Reading<'_>, previous: u8) -> Option<Span> {
    let spec = how.spec;
    let b = bytes[i];
    if let Some(span) = scripting::quote_like(bytes, i, spec) {
        return Some(span);
    }
    if spec.has(RUST) {
        if let Some(span) = rust_raw(bytes, i) {
            return Some(span);
        }
        if b == b'\'' {
            return rust_char(bytes, i);
        }
    }
    if spec.has(TRIPLE) && spec.quotes.contains(&b) && bytes[i..].starts_with(&[b, b, b]) {
        // The delimiters are blanked too, so a closing quote line never
        // reads as code at column zero.
        let escapes = !spec.has(NO_ESCAPE);
        let close = find_escaped(bytes, i + 3, &[b, b, b], escapes).unwrap_or(bytes.len());
        let end = (close + 3).min(bytes.len());
        return Some(((i, end), end));
    }
    if spec.has(BACKTICK) && b == b'`' {
        let close = find_from(bytes, i + 1, b"`").unwrap_or(bytes.len());
        return Some(((i + 1, close), (close + 1).min(bytes.len())));
    }
    if spec.quotes.contains(&b) {
        let raw = spec.has(RAW_SINGLE) && b == b'\'';
        return Some(if raw || spec.has(NO_ESCAPE | BACKTICK_ESCAPE) {
            scripting::quoted_without_backslash(bytes, i, spec)
        } else {
            quoted(bytes, i, b, spec.has(MULTILINE))
        });
    }
    if spec.has(REGEX) && b == b'/' {
        let after_word = spec.has(REGEX_AFTER_WORD) && scripting::regex_word_before(bytes, i);
        if after_word || regex_may_start(bytes, i, previous) {
            return regex(bytes, i, &how.unclosed);
        }
    }
    None
}

fn quoted(bytes: &[u8], i: usize, quote: u8, multiline: bool) -> Span {
    let mut j = i + 1;
    while j < bytes.len() {
        match bytes[j] {
            b'\\' => j += 2,
            b'\n' if !multiline => return ((i + 1, j), j),
            c if c == quote => return ((i + 1, j), j + 1),
            _ => j += 1,
        }
    }
    ((i + 1, bytes.len()), bytes.len())
}

/// Scan a JS/TS template literal starting at the opening backtick `i`.
/// When strings are masked, blanks static text chunks and the `${` / `}`
/// delimiters while preserving code inside `${...}` interpolations (recursively
/// masking comments, strings, regexes, and nested templates inside them).
fn mask_template(bytes: &[u8], out: &mut [u8], i: usize, how: &Reading<'_>) -> usize {
    match template_close(bytes, out, i + 1, 0, how) {
        Some(close) => (close + 1).min(bytes.len()),
        None => {
            if how.mask_strings {
                blank(out, i + 1, bytes.len());
            }
            bytes.len()
        }
    }
}

/// Offset of the backtick closing a template whose body starts at `j`.
fn template_close(
    bytes: &[u8],
    out: &mut [u8],
    mut j: usize,
    depth: usize,
    how: &Reading<'_>,
) -> Option<usize> {
    let mask_strings = how.mask_strings;
    let mut chunk_start = j;
    while j < bytes.len() {
        match bytes[j] {
            b'\\' => j += 2,
            b'`' => {
                if mask_strings {
                    blank(out, chunk_start, j);
                }
                return Some(j);
            }
            b'$' if bytes.get(j + 1) == Some(&b'{') => {
                if mask_strings {
                    blank(out, chunk_start, j + 2);
                }
                let end = interpolation_end(bytes, out, j + 2, depth, how)?;
                if mask_strings {
                    blank(out, end - 1, end);
                }
                j = end;
                chunk_start = j;
            }
            _ => j += 1,
        }
    }
    None
}

/// Offset just past the `}` that closes an interpolation starting at `j`.
/// Masks comments (always) and strings/regexes/nested-template text (when
/// strings are masked) so `}` or backticks inside them never desynchronize
/// the enclosing template while real code inside `${...}` remains visible.
fn interpolation_end(
    bytes: &[u8],
    out: &mut [u8],
    mut j: usize,
    depth: usize,
    how: &Reading<'_>,
) -> Option<usize> {
    if depth >= MAX_TEMPLATE_DEPTH {
        return None;
    }
    let (spec, mask_strings) = (how.spec, how.mask_strings);
    let mut braces = 0usize;
    let mut previous = b'{';
    while j < bytes.len() {
        if let Some(end) = comment_end(bytes, j, spec) {
            blank(out, j, end);
            j = end;
            continue;
        }
        match bytes[j] {
            b'{' => {
                braces += 1;
                previous = b'{';
            }
            b'}' if braces == 0 => return Some(j + 1),
            b'}' => {
                braces -= 1;
                previous = b'}';
            }
            b'`' => {
                j = template_close(bytes, out, j + 1, depth + 1, how)? + 1;
                previous = b'"';
                continue;
            }
            quote @ (b'"' | b'\'') => {
                let (inner, end) = quoted(bytes, j, quote, false);
                if mask_strings {
                    blank(out, inner.0, inner.1);
                }
                j = end;
                previous = b'"';
                continue;
            }
            b'/' if spec.has(REGEX) && regex_may_start(bytes, j, previous) => {
                if let Some((inner, end)) = regex(bytes, j, &how.unclosed) {
                    if mask_strings {
                        blank(out, inner.0, inner.1);
                    }
                    j = end;
                    previous = b'"';
                    continue;
                }
                previous = b'/';
            }
            b if !b.is_ascii_whitespace() => {
                previous = b;
            }
            _ => {}
        }
        j += 1;
    }
    None
}

fn find_escaped(bytes: &[u8], mut i: usize, needle: &[u8], escapes: bool) -> Option<usize> {
    while i < bytes.len() {
        if escapes && bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i..].starts_with(needle) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_from(bytes: &[u8], i: usize, needle: &[u8]) -> Option<usize> {
    find_escaped(bytes, i, needle, false)
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// `r"..."`, `r#"..."#`, `br"..."` and `cr"..."`, with no escapes inside.
fn rust_raw(bytes: &[u8], i: usize) -> Option<Span> {
    if bytes[i] != b'r' {
        return None;
    }
    let before = i.checked_sub(1).map(|p| bytes[p]);
    let prefix_ok = match before {
        None => true,
        Some(b'b' | b'c') => i < 2 || !is_ident(bytes[i - 2]),
        Some(c) => !is_ident(c),
    };
    if !prefix_ok {
        return None;
    }
    let hashes = bytes[i + 1..].iter().take_while(|b| **b == b'#').count();
    let open = i + 1 + hashes;
    if bytes.get(open) != Some(&b'"') {
        return None;
    }
    let mut close = vec![b'"'];
    close.extend(std::iter::repeat_n(b'#', hashes));
    let end = find_from(bytes, open + 1, &close).unwrap_or(bytes.len());
    Some(((open + 1, end), (end + close.len()).min(bytes.len())))
}

/// A character literal such as `'a'`, `'\n'` or `'\u{1F600}'`; a lifetime
/// such as `'a` is code and is left alone.
fn rust_char(bytes: &[u8], i: usize) -> Option<Span> {
    let next = *bytes.get(i + 1)?;
    if next == b'\\' {
        // The escaped character itself may be a quote, as in `'\''`.
        let close = bytes
            .get(i + 3..)?
            .iter()
            .take(12)
            .position(|b| *b == b'\'')?;
        let end = i + 3 + close;
        return Some(((i + 1, end), end + 1));
    }
    let width = match next {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    };
    (bytes.get(i + 1 + width) == Some(&b'\'')).then_some(((i + 1, i + 1 + width), i + 2 + width))
}

fn regex_may_start(bytes: &[u8], i: usize, previous: u8) -> bool {
    // `</Tag>` and `prop={value} />` close JSX elements.
    let closes_tag = i.checked_sub(1).and_then(|at| bytes.get(at)) == Some(&b'<')
        || (previous == b'}' && bytes.get(i + 1) == Some(&b'>'));
    if closes_tag {
        return false;
    }
    if b"(,=:[!&|?{};+-*%<>~^\n".contains(&previous) {
        return true;
    }
    let end = bytes[..i]
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(0, |p| p + 1);
    let start = bytes[..end]
        .iter()
        .rposition(|b| !is_ident(*b))
        .map_or(0, |p| p + 1);
    matches!(
        &bytes[start..end],
        b"return"
            | b"case"
            | b"throw"
            | b"in"
            | b"of"
            | b"typeof"
            | b"void"
            | b"yield"
            | b"await"
            | b"delete"
            | b"new"
            | b"else"
            | b"do"
    )
}

/// Whether the `/` at `close` in masked JS/TS source is the closing delimiter
/// of a regular-expression literal rather than a division operator.
pub(crate) fn closes_regex(raw: &str, masked: &str, close: usize) -> bool {
    let (rbytes, mbytes) = (raw.as_bytes(), masked.as_bytes());
    if rbytes.len() != mbytes.len() || mbytes.get(close) != Some(&b'/') {
        return false;
    }
    // `mask_for` blanks a regex literal's interior to spaces on one line.
    let mut i = close;
    while i > 0 && mbytes[i - 1] == b' ' {
        i -= 1;
    }
    let Some(open) = i.checked_sub(1).filter(|&p| mbytes[p] == b'/') else {
        return false;
    };
    let prev_end = mbytes[..open]
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(0, |p| p + 1);
    let previous = prev_end.checked_sub(1).map_or(b'\n', |p| mbytes[p]);
    regex_may_start(mbytes, open, previous)
        && regex(rbytes, open, &Cell::new(0)).is_some_and(|(_, end)| end == close + 1)
}

/// The regular expression at `i`. When one ran to the end of its line
/// unclosed, up to `unclosed`, every `/` past the next bracket was seen to
/// close nothing, so a later one on that line looks no further than that.
fn regex(bytes: &[u8], i: usize, unclosed: &Cell<usize>) -> Option<Span> {
    let next = *bytes.get(i + 1)?;
    if next == b'/' || next == b'*' {
        return None;
    }
    let mut j = i + 1;
    let mut class = false;
    while j < bytes.len() {
        match bytes[j] {
            b'\\' => j += 2,
            b'\n' => break,
            b'[' | b']' if i < unclosed.get() => return None,
            b'[' => {
                class = true;
                j += 1;
            }
            b']' => {
                class = false;
                j += 1;
            }
            b'/' if !class => return Some(((i + 1, j), j + 1)),
            _ => j += 1,
        }
    }
    unclosed.set(j.min(bytes.len()));
    None
}
