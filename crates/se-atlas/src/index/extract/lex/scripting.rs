//! String forms beyond plain quotes: interpolation, here-documents, quote
//! operators, sigils, long brackets and single quoted characters.
use super::{
    BACKTICK_ESCAPE, CHAR, DOLLAR_CHAR, LISP_CHAR, LONG_BRACKETS, LexSpec, MAX_TEMPLATE_DEPTH,
    MULTILINE, NO_ESCAPE, PERCENT_QUOTES, PERL_QUOTES, REGEX, Reading, SIGILS, Span, TRANSPOSE,
    TRIPLE, blank, find_escaped, find_from, is_ident, regex, rust_char,
};
use std::collections::HashMap;

/// A here-document's end tag is at most this long.
const MAX_TAG: usize = 64;

/// Here-documents opened on the current line, whose bodies start on the next.
pub(super) struct Heredocs<'t> {
    bytes: &'t [u8],
    tags: Vec<&'t [u8]>,
    /// Where each word that leads a line does so, read once a tag needs it.
    leads: Option<HashMap<&'t [u8], Vec<usize>>>,
}

impl<'t> Heredocs<'t> {
    pub(super) fn new(bytes: &'t [u8]) -> Self {
        Self {
            bytes,
            tags: Vec::new(),
            leads: None,
        }
    }

    /// The end of the `<<TAG` at `i`. The tag is quoted, dashed or uppercase:
    /// `list <<item` appends and `1 <<n` shifts.
    pub(super) fn opened(&mut self, i: usize) -> Option<usize> {
        let bytes = self.bytes;
        let rest = bytes.get(i..)?.strip_prefix(b"<<")?;
        let mut at = i + 2 + usize::from(rest.first() == Some(&b'<'));
        let php = at == i + 3;
        let dashed = matches!(bytes.get(at), Some(b'~' | b'-'));
        at += usize::from(dashed);
        if php {
            at += bytes[at..].iter().take_while(|b| **b == b' ').count();
        }
        let quote = bytes.get(at).copied().filter(|b| b"\"'`".contains(b));
        at += usize::from(quote.is_some());
        let len = bytes[at..]
            .iter()
            .take(MAX_TAG)
            .take_while(|b| is_ident(**b))
            .count();
        let tag = &bytes[at..at + len];
        let first = *tag.first()?;
        let named = dashed || quote.is_some() || php || first.is_ascii_uppercase();
        if !named || first.is_ascii_digit() {
            return None;
        }
        at += len;
        if let Some(quote) = quote {
            if bytes.get(at) != Some(&quote) {
                return None;
            }
            at += 1;
        }
        self.tags.push(tag);
        Some(at)
    }

    /// Where the lines holding every opened body end, given that a new line
    /// starts at `i`. A tag that never closes takes nothing.
    pub(super) fn body_end(&mut self, i: usize) -> Option<usize> {
        if self.tags.is_empty() {
            return None;
        }
        let leads = self.leads.get_or_insert_with(|| line_leads(self.bytes));
        let mut end = None;
        for tag in self.tags.drain(..) {
            let from = end.unwrap_or(i);
            let close = leads.get(tag).and_then(|at| {
                let next = at.partition_point(|at| *at < from);
                at.get(next)
            });
            // The tag stays blanked; what follows it is code.
            end = close.map(|at| at + tag.len()).or(end);
        }
        end
    }
}

/// Each word that leads a line, with the offsets it stands at.
fn line_leads(bytes: &[u8]) -> HashMap<&[u8], Vec<usize>> {
    let mut leads: HashMap<&[u8], Vec<usize>> = HashMap::new();
    let mut start = 0;
    for line in bytes.split(|b| *b == b'\n') {
        let body = line.trim_ascii_start();
        let end = body.iter().position(|b| !is_ident(*b));
        let word = &body[..end.unwrap_or(body.len())];
        if !word.is_empty() {
            let at = start + line.len() - body.len();
            leads.entry(word).or_default().push(at);
        }
        start += line.len() + 1;
    }
    leads
}

/// Mask the double-quoted string at `i`, leaving the code of each
/// interpolation visible, and return the offset after it.
pub(super) fn interpolated(bytes: &[u8], out: &mut [u8], i: usize, how: &Reading<'_>) -> usize {
    string_end(bytes, out, i, how, 0)
}

fn string_end(bytes: &[u8], out: &mut [u8], i: usize, how: &Reading<'_>, depth: usize) -> usize {
    let triple = how.spec.has(TRIPLE) && bytes[i..].starts_with(b"\"\"\"");
    let close: &[u8] = if triple { b"\"\"\"" } else { b"\"" };
    let open = how.spec.interpolation.as_bytes();
    let escape = if how.spec.has(BACKTICK_ESCAPE) {
        b'`'
    } else {
        b'\\'
    };
    let multiline = triple || how.spec.has(MULTILINE);
    let (mut j, mut chunk) = (i + close.len(), i + if triple { 0 } else { 1 });
    while j < bytes.len() {
        if bytes[j..].starts_with(open) && depth < MAX_TEMPLATE_DEPTH {
            let end = code_end(bytes, out, j + open.len(), how, depth + 1);
            if how.mask_strings {
                blank(out, chunk, j + open.len());
                if bytes[end - 1].is_ascii_punctuation() {
                    blank(out, end - 1, end);
                }
            }
            chunk = end;
            j = end;
        } else if bytes[j] == escape && !how.spec.has(NO_ESCAPE) {
            j += 2;
        } else if bytes[j..].starts_with(close) {
            if how.mask_strings {
                blank(out, chunk, if triple { j + close.len() } else { j });
            }
            return j + close.len();
        } else if bytes[j] == b'\n' && !multiline {
            if how.mask_strings {
                blank(out, chunk, j);
            }
            return j;
        } else {
            j += 1;
        }
    }
    if how.mask_strings {
        blank(out, chunk, bytes.len());
    }
    bytes.len()
}

/// The offset after the bracket closing the interpolation whose code starts
/// at `j`; strings inside it are masked in turn.
fn code_end(bytes: &[u8], out: &mut [u8], mut j: usize, how: &Reading<'_>, depth: usize) -> usize {
    let mut nested = 0usize;
    while j < bytes.len() {
        match bytes[j] {
            b'"' => {
                j = string_end(bytes, out, j, how, depth);
                continue;
            }
            // A pattern may hold a quote that ends nothing.
            b'/' if how.spec.has(REGEX) && bytes[..j].ends_with(b"(") => {
                if let Some(((from, to), end)) = regex(bytes, j, &how.unclosed) {
                    if how.mask_strings {
                        blank(out, from, to);
                    }
                    j = end;
                    continue;
                }
            }
            b'{' | b'(' | b'[' => nested += 1,
            b'}' | b')' | b']' if nested == 0 => return j + 1,
            b'}' | b')' | b']' => nested -= 1,
            _ => {}
        }
        j += 1;
    }
    bytes.len()
}

/// `'..'` or `".."` whose escape is a backtick, or which has none: a doubled
/// quote is two strings side by side, which masks the same.
pub(super) fn quoted_without_backslash(bytes: &[u8], i: usize, spec: &LexSpec) -> Span {
    let quote = bytes[i];
    let escape = spec.has(BACKTICK_ESCAPE) && quote == b'"';
    let mut j = i + 1;
    while j < bytes.len() {
        match bytes[j] {
            b'`' if escape => j += 2,
            b'\n' if !spec.has(MULTILINE) => return ((i + 1, j), j),
            c if c == quote => return ((i + 1, j), j + 1),
            _ => j += 1,
        }
    }
    ((i + 1, bytes.len()), bytes.len())
}

/// The literal at `i` that no quote byte introduces.
pub(super) fn quote_like(bytes: &[u8], i: usize, spec: &LexSpec) -> Option<Span> {
    for (open, close) in spec.raw {
        if bytes[i..].starts_with(open.as_bytes()) {
            let from = i + open.len();
            let end = find_from(bytes, from, close.as_bytes()).unwrap_or(bytes.len());
            // Delimiters are blanked: `{|` would otherwise open a block.
            let after = (end + close.len()).min(bytes.len());
            return Some(((i, after), after));
        }
    }
    let before = i.checked_sub(1).map(|p| bytes[p]);
    let after_name = before.is_some_and(is_ident);
    match bytes[i] {
        b'\'' if spec.has(CHAR) => {
            if after_name {
                return Some(((i, i), i + 1));
            }
            rust_char(bytes, i).or(Some(((i, i), i + 1)))
        }
        b'\'' if spec.has(TRANSPOSE) => {
            let value = after_name || before.is_some_and(|b| b")]}'.".contains(&b));
            value.then_some(((i, i), i + 1))
        }
        b'[' if spec.has(LONG_BRACKETS) => long_bracket(bytes, i),
        b'$' if spec.has(DOLLAR_CHAR) => {
            let escaped = bytes.get(i + 1) == Some(&b'\\');
            let end = (i + 2 + usize::from(escaped)).min(bytes.len());
            ascii_span(bytes, i + 1, end)
        }
        b'#' | b'\\' | b'?' if spec.has(LISP_CHAR) => lisp_char(bytes, i),
        b'?' if spec.has(SIGILS) => lisp_char(bytes, i),
        b'%' if spec.has(PERCENT_QUOTES) && !after_name && before != Some(b')') => {
            let letter = usize::from(bytes.get(i + 1).is_some_and(|b| b"wWiIqQrsx".contains(b)));
            let open = *bytes.get(i + 1 + letter)?;
            let lead = bytes[..i].iter().rfind(|b| !matches!(b, b' ' | b'\t'));
            let bare = letter == 0 && lead.is_none_or(|b| b"\n(,[{=|:".contains(b));
            let paired = b"([{<".contains(&open);
            (paired && (letter == 1 || bare) || letter == 1 && b"|!/".contains(&open))
                .then(|| delimited(bytes, i + 1 + letter))
        }
        b'~' if spec.has(SIGILS) && !after_name => {
            let letters = bytes[i + 1..]
                .iter()
                .take_while(|b| b.is_ascii_alphabetic())
                .count();
            let open = i + 1 + letters;
            (letters > 0 && bytes.get(open).is_some_and(|b| b"([{<|/\"'".contains(b))).then(|| {
                if bytes[open..].starts_with(b"\"\"\"") {
                    let end = find_from(bytes, open + 3, b"\"\"\"").unwrap_or(bytes.len());
                    ((open, end), (end + 3).min(bytes.len()))
                } else {
                    delimited(bytes, open)
                }
            })
        }
        // `$"`, `$'` and `$/` are variables.
        b'$' if spec.has(PERL_QUOTES) => {
            let quote = bytes.get(i + 1).is_some_and(|b| b"\"'`/".contains(b));
            quote.then_some(((i, i), i + 2))
        }
        b'q' | b'm' | b's' | b't' | b'y' if spec.has(PERL_QUOTES) => perl_quote(bytes, i),
        _ => None,
    }
}

/// `[[..]]` or `[==[..]==]` at `i`, delimiters included.
pub(super) fn long_bracket(bytes: &[u8], i: usize) -> Option<Span> {
    let rest = bytes.get(i..)?.strip_prefix(b"[")?;
    let level = rest.iter().take_while(|b| **b == b'=').count();
    if rest.get(level) != Some(&b'[') {
        return None;
    }
    let close = [&b"]"[..], &b"=".repeat(level), b"]"].concat();
    let end = find_from(bytes, i + level + 2, &close).map_or(bytes.len(), |at| at + close.len());
    Some(((i, end), end))
}

/// `start..end` when both ends sit on ASCII, so blanking keeps UTF-8 valid.
fn ascii_span(bytes: &[u8], start: usize, end: usize) -> Option<Span> {
    let boundary = |at: usize| bytes.get(at).is_none_or(|b| b & 0xC0 != 0x80);
    (start < end && boundary(start) && boundary(end)).then_some(((start, end), end))
}

fn lisp_char(bytes: &[u8], i: usize) -> Option<Span> {
    let before = i.checked_sub(1).map(|p| bytes[p]);
    let slash = match bytes[i] {
        b'#' if bytes.get(i + 1) == Some(&b'\\') => i + 1,
        b'\\' => i,
        b'?' if before.is_none_or(|b| b.is_ascii_whitespace() || b"('`,[".contains(&b)) => {
            if bytes.get(i + 1) != Some(&b'\\') {
                return ascii_span(bytes, i + 1, i + 2)
                    .filter(|_| !bytes.get(i + 2).copied().is_some_and(is_ident));
            }
            i + 1
        }
        _ => return None,
    };
    ascii_span(bytes, slash + 1, (slash + 2).min(bytes.len()))
}

/// The body of a literal opened by the delimiter at `open`; brackets nest.
fn delimited(bytes: &[u8], open: usize) -> Span {
    let left = bytes[open];
    let right = match left {
        b'(' => b')',
        b'[' => b']',
        b'{' => b'}',
        b'<' => b'>',
        other => other,
    };
    if left == right {
        let end = find_escaped(bytes, open + 1, &[right], true).unwrap_or(bytes.len());
        return ((open + 1, end), (end + 1).min(bytes.len()));
    }
    let (mut depth, mut j) = (1usize, open + 1);
    while j < bytes.len() {
        match bytes[j] {
            b'\\' => j += 1,
            b if b == left => depth += 1,
            b if b == right => {
                depth -= 1;
                if depth == 0 {
                    return ((open, j + 1), j + 1);
                }
            }
            _ => {}
        }
        j += 1;
    }
    ((open, bytes.len()), bytes.len())
}

/// `q{..}`, `qq()`, `qw//`, `m{..}`, `s/../../`, `tr/../../` and `y///`.
fn perl_quote(bytes: &[u8], i: usize) -> Option<Span> {
    let before = i.checked_sub(1).map(|p| bytes[p]);
    if before.is_some_and(|b| is_ident(b) || b"$@%&*>{:-\\".contains(&b)) {
        return None;
    }
    let word = bytes[i..].iter().take_while(|b| is_ident(**b)).count();
    let two_part = matches!(&bytes[i..i + word], b"s" | b"tr" | b"y");
    if !two_part
        && !matches!(
            &bytes[i..i + word],
            b"q" | b"qq" | b"qw" | b"qr" | b"qx" | b"m"
        )
    {
        return None;
    }
    let gap = bytes[i + word..].iter().take_while(|b| **b == b' ').count();
    let open = i + word + gap;
    let delimiter = *bytes.get(open)?;
    let paired = b"([{<".contains(&delimiter);
    let plain = gap == 0 && delimiter.is_ascii_punctuation() && !b",;)=_".contains(&delimiter);
    if !(paired || plain) || delimiter == b'=' || bytes[open..].starts_with(b"=>") {
        return None;
    }
    let ((start, _), mut end) = delimited(bytes, open);
    if two_part {
        end = if paired {
            let gap = bytes[end..]
                .iter()
                .take_while(|b| b.is_ascii_whitespace())
                .count();
            match bytes.get(end + gap) {
                Some(b) if b.is_ascii_punctuation() => delimited(bytes, end + gap).1,
                _ => end,
            }
        } else {
            delimited(bytes, end.saturating_sub(1).max(open)).1
        };
    }
    Some(((start, end), end))
}

/// Whether the word before the `/` at `i` expects a value, so a regular
/// expression starts there.
pub(super) fn regex_word_before(bytes: &[u8], i: usize) -> bool {
    let head = bytes[..i].trim_ascii_end();
    let start = head
        .iter()
        .rposition(|b| !is_ident(*b))
        .map_or(0, |at| at + 1);
    matches!(
        &head[start..],
        b"if"
            | b"unless"
            | b"and"
            | b"or"
            | b"not"
            | b"when"
            | b"while"
            | b"until"
            | b"split"
            | b"grep"
            | b"print"
            | b"puts"
            | b"match"
            | b"then"
    )
}
