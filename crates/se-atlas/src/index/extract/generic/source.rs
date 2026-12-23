//! One file's lines and brackets, read once for every rule.
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
};

/// Longest header a declaration may have.
pub(super) const MAX_HEADER: usize = 4096;
pub(super) const MAX_HEADER_LINES: usize = 64;

#[derive(Clone, Copy, Debug)]
pub(super) struct Line {
    pub start: usize,
    /// Where the text ends, before trailing blanks and the line break.
    pub end: usize,
    /// The first character that is not blank; `end` on an empty line.
    pub body: usize,
    /// Columns before `body`, a tab counting four.
    pub indent: usize,
    /// The bracket the line starts inside, or 0.
    pub inside: u8,
}

impl Line {
    pub fn is_blank(&self) -> bool {
        self.body >= self.end
    }
}

/// Lines read while looking for closing words, for each line of the file and
/// for the file itself. Bodies nest and repeat, so without a bound a file of
/// headers would be read once for each.
const LOOKS_PER_LINE: usize = 32;
const LOOKS: usize = 50_000;

pub(super) struct Source<'t> {
    pub raw: &'t str,
    pub masked: &'t str,
    pub lines: Vec<Line>,
    /// Bracket pairs by opening offset; an unclosed one ends with the text.
    pairs: Vec<(usize, usize)>,
    /// The pair around each pair.
    around: Vec<Option<usize>>,
    looks: Cell<usize>,
    /// The last stretch looked through for each kind of end; see [`Self::end_at`].
    ends: RefCell<HashMap<(usize, usize), (usize, usize)>>,
}

/// The first word of `text`.
pub(crate) fn first_word(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    &text[..end]
}

impl<'t> Source<'t> {
    pub fn new(raw: &'t str, masked: &'t str) -> Self {
        let mut source = Self {
            raw,
            masked,
            lines: Vec::new(),
            pairs: Vec::new(),
            around: Vec::new(),
            looks: Cell::new(0),
            ends: RefCell::default(),
        };
        let mut open: Vec<(u8, usize)> = Vec::new();
        // The pair around each pair, and around the start of each line.
        let (mut outer, mut holders) = (Vec::new(), Vec::new());
        let mut start = 0;
        for text in masked.split_inclusive('\n') {
            let end = start + text.trim_end().len();
            let body = start + (text.len() - text.trim_start().len());
            source.lines.push(Line {
                start,
                end,
                body: body.min(end).max(start),
                indent: text
                    .bytes()
                    .take_while(u8::is_ascii_whitespace)
                    .map(|b| if b == b'\t' { 4 } else { 1 })
                    .sum(),
                inside: 0,
            });
            holders.push(open.last().map(|(_, pair)| *pair));
            for (at, byte) in text.trim_end().bytes().enumerate() {
                let holder = open.last().map(|(_, pair)| *pair);
                source.bracket(byte, start + at, &mut open);
                if source.pairs.len() > outer.len() {
                    outer.push(holder);
                }
            }
            start += text.len();
        }
        source.settle(&mut outer, &holders);
        source
    }

    /// Tell each line the bracket it starts inside. One that never closes
    /// is a slip or a quoting rule not known here, and holds nothing: the
    /// rest of the file still reads as code.
    fn settle(&mut self, outer: &mut [Option<usize>], holders: &[Option<usize>]) {
        self.around = outer.to_vec();
        let unclosed = |pair: usize| self.pairs[pair].1 >= self.masked.len();
        for at in 0..outer.len() {
            outer[at] = if unclosed(at) {
                outer[at].and_then(|up| outer[up])
            } else {
                Some(at)
            };
        }
        for (at, holder) in holders.iter().enumerate() {
            let mut holder = holder.and_then(|pair| outer[pair]);
            // A line further out than the one that opened `(` has left it,
            // whatever closed it in the end.
            for _ in 0..MAX_HEADER_LINES {
                let Some(pair) = holder else { break };
                let open = self.pairs[pair].0;
                let round = self.byte(open) != b'{';
                let outside = self.lines[self.line_at(open)].indent > self.lines[at].indent;
                if !(round && outside && self.byte(self.lines[at].body).is_ascii_alphabetic()) {
                    break;
                }
                holder = self.around[pair].and_then(|up| outer[up]);
            }
            self.lines[at].inside = holder.map_or(0, |pair| self.byte(self.pairs[pair].0));
        }
    }

    fn bracket(&mut self, byte: u8, at: usize, open: &mut Vec<(u8, usize)>) {
        let left = match byte {
            b'(' | b'[' | b'{' => {
                open.push((byte, self.pairs.len()));
                self.pairs.push((at, self.masked.len()));
                return;
            }
            b')' => b'(',
            b']' => b'[',
            b'}' => b'{',
            _ => return,
        };
        // A closer that fits an outer bracket drops the unclosed ones inside
        // it; one that fits none is ignored.
        let near = open.len().saturating_sub(64);
        let Some(found) = open[near..].iter().rposition(|(byte, _)| *byte == left) else {
            return;
        };
        open.truncate(near + found + 1);
        if let Some((_, pair)) = open.pop() {
            self.pairs[pair].1 = at;
        }
    }

    pub fn byte(&self, at: usize) -> u8 {
        self.masked.as_bytes().get(at).copied().unwrap_or(0)
    }

    pub fn slice(&self, start: usize, end: usize) -> &'t str {
        self.masked.get(start..end).unwrap_or("")
    }

    pub fn raw_slice(&self, start: usize, end: usize) -> &'t str {
        self.raw.get(start..end).unwrap_or("")
    }

    /// The offset of the bracket closing the one at `open`.
    pub fn close_of(&self, open: usize) -> Option<usize> {
        let at = self.pairs.binary_search_by_key(&open, |pair| pair.0).ok()?;
        Some(self.pairs[at].1)
    }

    /// `{`-pairs in order.
    pub fn braces(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.pairs
            .iter()
            .copied()
            .filter(|(open, _)| self.byte(*open) == b'{')
    }

    /// The index of the line holding `offset`.
    pub fn line_at(&self, offset: usize) -> usize {
        self.lines
            .partition_point(|line| line.start <= offset)
            .saturating_sub(1)
    }

    /// The first non-blank line after `index`.
    pub fn next_line(&self, index: usize) -> Option<usize> {
        let rest = self.lines.get(index + 1..)?;
        Some(index + 1 + rest.iter().position(|line| !line.is_blank())?)
    }

    /// The last line of the statement starting on `index`: brackets opened
    /// on it are closed first. One that never closes holds nothing here
    /// either, or every such statement would run to the end of the file.
    pub fn statement_end(&self, index: usize) -> usize {
        let Some(first) = self.lines.get(index) else {
            return index;
        };
        let (mut at, mut last) = (first.body, index);
        let from = self.pairs.partition_point(|pair| pair.0 < at);
        for (open, close) in self.pairs.iter().skip(from) {
            if *open >= self.lines[last].end || last - index > MAX_HEADER_LINES {
                break;
            }
            if *open < at || *close >= self.masked.len() {
                continue;
            }
            at = *close;
            last = self.line_at(*close).max(last);
        }
        last
    }

    /// The word starting at `at`: letters, digits and `_`.
    pub fn word(&self, at: usize) -> &'t str {
        first_word(self.masked.get(at..).unwrap_or(""))
    }

    /// The bracket pair `offset` stands in, counted from one; zero outside all.
    pub fn holder(&self, offset: usize) -> usize {
        let before = self.pairs.partition_point(|pair| pair.0 < offset);
        let mut at = before.checked_sub(1);
        while let Some(pair) = at.filter(|pair| self.pairs[*pair].1 < offset) {
            at = self.around[pair];
        }
        at.map_or(0, |pair| pair + 1)
    }

    /// Where `scan` finds the end it looks for from `from` on. What it finds
    /// is the same from every place up to that end that shares its `key`, so
    /// a file of declarations without their end mark is not read once for
    /// each.
    pub fn end_at(&self, key: (usize, usize), from: usize, scan: impl FnOnce() -> usize) -> usize {
        let known = self.ends.borrow().get(&key).copied();
        if let Some((_, end)) = known.filter(|(start, end)| (*start..=*end).contains(&from)) {
            return end;
        }
        let end = scan();
        self.ends.borrow_mut().insert(key, (from, end));
        end
    }

    /// Count one more line read; `false` once the file's share is used up.
    pub fn spend(&self) -> bool {
        self.looks.set(self.looks.get() + 1);
        self.looks.get() <= LOOKS + LOOKS_PER_LINE * self.lines.len()
    }

    /// Past blanks on the same line.
    pub fn skip_blank(&self, mut at: usize) -> usize {
        while matches!(self.byte(at), b' ' | b'\t') {
            at += 1;
        }
        at
    }
}
