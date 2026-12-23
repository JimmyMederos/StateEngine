//! Where a declaration's header stops and its body ends, for each way a
//! language closes one.
use super::{
    Form, Shape, Spec, listed,
    source::{self, Line, MAX_HEADER, MAX_HEADER_LINES, Source},
    trait_of,
};

/// Offsets just past the header and just past the whole declaration.
#[derive(Clone, Copy, Debug)]
pub(super) struct Extent {
    pub header: usize,
    pub end: usize,
}

impl Extent {
    fn statement(end: usize) -> Self {
        Self { header: end, end }
    }
}

/// Words that keep a declaration open on its own column.
const HANGING: &str = "where then else elif except finally with in deriving end done begin";
/// Words that open a block somewhere in a body written without indentation.
const OPENERS: &str = "class module def if unless while until case begin do for function try let quote struct \
    macro sub procedure loop record task package select switch";
/// The kinds of end [`Source::end_at`] keeps.
const END_OF_STATEMENT: usize = 0;
const END_OF_BLOCK: usize = 1;
const FULL_STOP: usize = 2;
pub(super) const CLAUSE_STOP: usize = 3;
pub(super) const ARROW: usize = 4;
/// Header lines looked at for the word that opens a body.
const MAX_OPENING_LINES: usize = 6;

pub(super) struct Declared<'a> {
    pub form: &'a Form,
    /// The line it starts on.
    pub line: usize,
    /// Where its text starts, and just past its name.
    pub start: usize,
    pub after: usize,
    pub name: &'a str,
}

pub(super) fn extent(spec: &Spec, source: &Source<'_>, of: &Declared<'_>) -> Extent {
    match of.form.shape.unwrap_or(spec.shape) {
        Shape::Braces => braces(source, of.line, of.after),
        Shape::Indent => {
            let last = source.statement_end(of.line);
            Extent {
                header: line_end(source, last),
                end: indented(spec, source, last, indent(source, of.line)),
            }
        }
        Shape::End {
            close,
            middle,
            needs,
        } => Ending {
            spec,
            source,
            close,
            middle,
            needs,
        }
        .find(of),
        Shape::Parens => parens(source, of),
        Shape::Dot => full_stop(source, of),
        Shape::Semicolon => semicolon(source, of),
        Shape::Until(text) => until(source, of, text),
        Shape::Line | Shape::Section => {
            Extent::statement(line_end(source, source.statement_end(of.line)))
        }
    }
}

fn line_end(source: &Source<'_>, index: usize) -> usize {
    source.lines.get(index).map_or(0, |line| line.end)
}

fn indent(source: &Source<'_>, index: usize) -> usize {
    source.lines.get(index).map_or(0, |line| line.indent)
}

/// A `{...}` body, which may open on a later line; without one, the
/// statement and the lines indented under it.
fn braces(source: &Source<'_>, index: usize, from: usize) -> Extent {
    let own = indent(source, index);
    let whole = source.masked.len();
    let mut at = from;
    // Lines it ran on into that stand no further in than its own.
    let mut level = 0;
    while at < whole {
        match source.byte(at) {
            // One that never closes holds nothing.
            b'(' | b'[' => {
                let close = source.close_of(at).filter(|close| *close < whole);
                at = close.unwrap_or(at);
            }
            b'{' => {
                let close = source.close_of(at).unwrap_or(whole);
                // `proc name {args} {body}`: the last group is the body.
                let next = source.skip_blank(close + 1);
                if source.byte(next) != b'{' {
                    return Extent {
                        header: at,
                        end: (close + 1).min(whole),
                    };
                }
                at = next;
                continue;
            }
            b';' => {
                return Extent {
                    header: at,
                    end: at + 1,
                };
            }
            b'}' | b')' | b']' => return Extent::statement(at),
            b'\n' => {
                let line = source.line_at(at);
                let current = &source.lines[line];
                let next = source.next_line(line).map(|next| &source.lines[next]);
                let within = |next: &Line| source.byte(next.body) == b'{' || next.indent > own;
                let Some(next) = next.filter(|next| {
                    let runs_on = level < MAX_HEADER_LINES && continues(source, current, next);
                    at - from < MAX_HEADER && (within(next) || runs_on)
                }) else {
                    return Extent::statement(current.end.max(from));
                };
                level += usize::from(!within(next));
                at = next.body;
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    Extent::statement(from + source.slice(from, whole).trim_end().len())
}

/// Whether a header line runs on into the next one.
fn continues(source: &Source<'_>, line: &Line, next: &Line) -> bool {
    let last = line.end.checked_sub(1).map_or(0, |at| source.byte(at));
    b",=:>|&+(".contains(&last)
        || b":)".contains(&source.byte(next.body))
        || source.slice(next.body, next.end).starts_with("->")
        || listed(
            "where extends implements with throws returns override const noexcept",
            source.word(next.body),
        )
}

/// The end of the last line indented under `own` after `last`.
pub(super) fn indented(spec: &Spec, source: &Source<'_>, last: usize, own: usize) -> usize {
    let mut end = line_end(source, last);
    for (index, line) in source.lines.iter().enumerate().skip(last + 1) {
        if line.is_blank() {
            // The lines of a string are masked, yet belong to the body.
            let next = source.lines.get(index + 1).map(|next| next.start);
            let raw = source.raw_slice(line.start, next.unwrap_or(source.raw.len()));
            let text = raw.trim();
            let comment = spec.lex.line.iter().any(|marker| text.starts_with(marker));
            let deeper = raw.len() - raw.trim_start().len() > own;
            if !text.is_empty() && !comment && deeper {
                end = line.start + raw.trim_end().len();
            }
            continue;
        }
        let first = source.byte(line.body);
        let hangs = line.indent == own
            && (b")]}|".contains(&first) || listed(HANGING, source.word(line.body)));
        if line.indent <= own && !hangs {
            break;
        }
        end = line.end;
    }
    end
}

/// To the `;` that ends the statement, or to a bracket that closes around it.
fn semicolon(source: &Source<'_>, of: &Declared<'_>) -> Extent {
    let header = line_end(source, of.line);
    let whole = source.masked.len();
    let key = (END_OF_STATEMENT, source.holder(of.after));
    let at = source.end_at(key, of.after, || {
        let mut at = of.after;
        while at < whole && !b";)]}".contains(&source.byte(at)) {
            if b"([{".contains(&source.byte(at)) {
                at = source.close_of(at).unwrap_or(whole);
            }
            at += 1;
        }
        at.min(whole)
    });
    if source.byte(at) == b';' {
        return Extent {
            header: header.min(at),
            end: at + 1,
        };
    }
    let end = source.slice(of.after, at).trim_end().len() + of.after;
    Extent {
        header: header.min(end),
        end,
    }
}

fn until(source: &Source<'_>, of: &Declared<'_>, text: &str) -> Extent {
    let header = line_end(source, of.line);
    let lines = &source.lines;
    let key = (END_OF_BLOCK, text.as_ptr() as usize);
    let closing = source.end_at(key, of.line + 1, || {
        let mut below = lines.iter().skip(of.line + 1);
        let found = below.position(|line| source.slice(line.body, line.end).starts_with(text));
        found.map_or(lines.len(), |at| of.line + 1 + at)
    });
    let end = lines.get(closing).map_or(header, |line| line.end);
    Extent { header, end }
}

fn parens(source: &Source<'_>, of: &Declared<'_>) -> Extent {
    let first = line_end(source, of.line);
    let close = source.close_of(of.start).unwrap_or(first);
    let end = (close + 1).min(source.masked.len());
    Extent {
        header: first.min(end),
        end,
    }
}

/// To a `.` that ends a line or a word; headers stop at the arrow.
fn full_stop(source: &Source<'_>, of: &Declared<'_>) -> Extent {
    let bytes = source.masked.as_bytes();
    let first = line_end(source, of.line);
    let stop = source.end_at((FULL_STOP, 0), of.after, || {
        let stops = |at: &usize| {
            bytes[*at] == b'.'
                && at.checked_sub(1).is_none_or(|p| bytes[p] != b'.')
                && bytes.get(at + 1).is_none_or(u8::is_ascii_whitespace)
        };
        (of.after..bytes.len()).find(stops).unwrap_or(bytes.len())
    });
    let end = if stop < bytes.len() { stop + 1 } else { first };
    let header = source.slice(of.start, first);
    let header = header.find("->").or_else(|| header.find(":-"));
    Extent {
        header: header
            .map_or(first, |at| of.start + at)
            .min(end.max(of.start)),
        end: end.max(of.after),
    }
}

/// A body closed by a word: `end`, `End Sub`, `endfunction`.
struct Ending<'a, 't> {
    spec: &'a Spec,
    source: &'a Source<'t>,
    close: &'static str,
    middle: &'static str,
    needs: &'static str,
}

impl Ending<'_, '_> {
    fn find(&self, of: &Declared<'_>) -> Extent {
        let mut last = self.source.statement_end(of.line);
        if !self.needs.is_empty() {
            match self.opening(of, last) {
                Some(line) => last = line,
                None => return Extent::statement(line_end(self.source, last)),
            }
        }
        let header = line_end(self.source, last);
        let rest = self.source.slice(of.after, header);
        let elsewhere = self.spec.is(trait_of::FOLDS_CASE)
            && words(rest).any(|(_, word)| self.among("forward external", word));
        // `TBell = class` has its `=` before the body.
        let one_line = assigned(rest) && !of.form.pattern.contains('=');
        if self.closes_within(rest) || one_line || elsewhere {
            return Extent::statement(header);
        }
        let end = self
            .typed(of, last)
            .or_else(|| self.aligned(of.line, last))
            .or_else(|| self.counted(of.line, last))
            .unwrap_or(header);
        Extent { header, end }
    }

    fn same(&self, a: &str, b: &str) -> bool {
        if self.spec.is(trait_of::FOLDS_CASE) {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    }

    fn among(&self, list: &str, word: &str) -> bool {
        !word.is_empty() && list.split(' ').any(|entry| self.same(entry, word))
    }

    /// The line whose text holds the word that opens the body.
    fn opening(&self, of: &Declared<'_>, last: usize) -> Option<usize> {
        let mut index = last;
        for _ in 0..MAX_OPENING_LINES {
            let line = self.source.lines.get(index)?;
            let from = of.after.max(line.start);
            let text = self.source.slice(from.min(line.end), line.end);
            let opens = words(text).find(|(at, word)| {
                self.among(self.needs, word) && !text[at + word.len()..].starts_with(':')
            });
            if let Some((at, word)) = opens {
                // `is (expression)`, `is new Generic(..)`, `is abstract`.
                let value = text[at + word.len()..].trim_start();
                let bodiless = value.starts_with('(')
                    || self.among(
                        "new abstract null separate tagged limited range array access mod digits delta",
                        source::first_word(value),
                    ) && !words(value).any(|(_, word)| self.among("record", word));
                return (!bodiless).then_some(index);
            }
            if text.trim_end().ends_with(';') || text.contains(" do:") || text.contains(",do:") {
                return None;
            }
            let next = self.source.next_line(index)?;
            let follows = &self.source.lines[next];
            let deeper = follows.indent > indent(self.source, of.line);
            if !deeper && !self.among(self.needs, self.source.word(follows.body)) {
                return None;
            }
            index = next;
        }
        None
    }

    fn closes_within(&self, text: &str) -> bool {
        words(text).any(|(at, word)| {
            self.among(self.close, word) && !text[..at].ends_with(['.', ':', '@', '_', '-'])
        })
    }

    /// The first `end` that names this declaration's keyword or its name,
    /// counting declarations of the same keyword opened on the way.
    fn typed(&self, of: &Declared<'_>, last: usize) -> Option<usize> {
        if !self.spec.is(trait_of::TYPED_ENDS) {
            return None;
        }
        let keyword = keyword(of.form.pattern, self, self.source.slice(of.start, of.after))?;
        let mut depth = 1usize;
        for line in self.source.lines.iter().skip(last + 1) {
            if !self.source.spend() {
                return None;
            }
            let text = self.source.slice(line.body, line.end);
            if let Some(what) = self.ended(text) {
                if self.same(what, keyword) || self.same(what, of.name) {
                    depth -= 1;
                    if depth == 0 {
                        return Some(line.end);
                    }
                }
            } else if self.begins(text, keyword) {
                depth += 1;
            }
        }
        None
    }

    /// What an `end` line ends: `Sub` in `End Sub`, `module` in `endmodule`.
    fn ended<'x>(&self, text: &'x str) -> Option<&'x str> {
        let (_, word) = words(text).next()?;
        for close in self.close.split(' ') {
            if self.same(word, close) {
                return Some(
                    words(&text[word.len()..])
                        .next()
                        .map_or("", |(_, next)| next),
                );
            }
            if let Some(head) = word.get(..close.len())
                && self.same(head, close)
            {
                return Some(&word[close.len()..]);
            }
        }
        None
    }

    fn begins(&self, text: &str, keyword: &str) -> bool {
        words(text)
            .take(4)
            .take_while(|(_, word)| self.same(word, keyword) || self.among(self.spec.mods, word))
            .any(|(_, word)| self.same(word, keyword))
    }

    /// The first closing word on the declaration's own column, with nothing
    /// but the body between them.
    fn aligned(&self, index: usize, last: usize) -> Option<usize> {
        let own = indent(self.source, index);
        for line in self.source.lines.iter().skip(last + 1) {
            if !self.source.spend() || !line.is_blank() && line.indent < own {
                return None;
            }
            if line.is_blank() || line.indent > own {
                continue;
            }
            let word = self.source.word(line.body);
            if self.among(self.close, word) {
                return Some(line.end);
            }
            if !self.among(self.middle, word) {
                return None;
            }
        }
        None
    }

    /// Openers against closers, for a body written on its own margin.
    fn counted(&self, index: usize, last: usize) -> Option<usize> {
        let own = indent(self.source, index);
        let first = self.source.next_line(last)?;
        if self.source.lines[first].indent != own {
            return None;
        }
        let mut depth = 1usize;
        for line in self.source.lines.iter().skip(first) {
            if !self.source.spend() {
                return None;
            }
            let text = self.source.slice(line.body, line.end);
            let Some((_, word)) = words(text).next() else {
                continue;
            };
            if self.among(self.close, word) {
                depth -= 1;
                if depth == 0 {
                    return Some(line.end);
                }
                continue;
            }
            let opens = self.among(OPENERS, word) || self.among("do", last_word(text));
            depth += usize::from(opens && !self.closes_within(text));
        }
        None
    }
}

fn last_word(text: &str) -> &str {
    let text = text.trim_end();
    let text = text.rsplit_once(" |").map_or(text, |(head, _)| head);
    words(text).last().map_or("", |(_, word)| word)
}

/// `def name(args) = value` has no body to close.
fn assigned(rest: &str) -> bool {
    let rest = rest.trim_start();
    let rest = match rest.strip_prefix('(') {
        Some(inner) => inner.split_once(')').map_or("", |(_, after)| after),
        None => rest,
    };
    let rest = rest.trim_start();
    rest.starts_with("= ") && rest.len() > 2
}

/// The declaring keyword a pattern matched in `text`.
fn keyword<'x>(pattern: &str, how: &Ending<'_, '_>, text: &'x str) -> Option<&'x str> {
    let token = pattern
        .split(' ')
        .find(|token| token.starts_with(|c: char| c.is_ascii_alphabetic()))?;
    words(text)
        .find(|(_, word)| token.split('|').any(|entry| how.same(entry, word)))
        .map(|(_, word)| word)
}

/// Every word of `text` with its offset.
pub(super) fn words(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
        .map(move |word| (word.as_ptr() as usize - text.as_ptr() as usize, word))
}
