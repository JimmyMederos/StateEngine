//! Whose code each byte of a file is. The index keeps the lines a declaration
//! spans; where several share a line, their places on it are read from the
//! text. Asked once per use, so the answer is looked up, never searched for.
use super::{
    bindings::{MAX_NESTED, expression_end},
    defs::script,
    patterns::{MAX_PATTERN, opener},
    site::is_use,
    source::{FileSymbol, holds, runs},
    text::{
        byte_at, byte_before, close_of, generic_end, skip_ws, trim_back, word_before, word_end,
    },
};
use crate::index::extract::Grammar;
use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashMap, HashSet},
};

/// The code of one read file and what the index says it declares.
#[derive(Clone, Copy)]
pub(super) struct Listing<'a> {
    pub grammar: Grammar,
    pub masked: &'a str,
    /// Byte offset of each line's start.
    pub starts: &'a [usize],
    /// In the order of their first lines.
    pub symbols: &'a [FileSymbol],
}

impl Listing<'_> {
    /// Where `line` starts, one-based; the end of the text past the last.
    fn start_of(&self, line: u32) -> usize {
        let index = (line as usize).saturating_sub(1);
        let start = self.starts.get(index).copied();
        start.unwrap_or(self.masked.len())
    }

    fn end_of(&self, line: u32) -> usize {
        self.start_of(line.saturating_add(1))
    }
}

/// The bytes up to the next stretch, all of the same declaration's code.
struct Stretch {
    from: usize,
    /// The innermost function around them.
    function: Option<usize>,
    /// The innermost constant or type.
    holder: Option<usize>,
}

pub(super) struct Spans {
    stretches: Vec<Stretch>,
    /// The end of each symbol's code, by its place in the listing.
    ends: Vec<usize>,
    /// Lines on which more than one declaration starts or ends.
    crowded: HashSet<u32>,
    /// Where such a line names what it declares.
    named: HashSet<usize>,
    /// The crowded lines whose declarations could not be told apart.
    blurred: HashSet<u32>,
}

impl Spans {
    pub fn read(listing: Listing<'_>) -> Self {
        let mut out = Self {
            stretches: Vec::new(),
            ends: Vec::new(),
            crowded: crowded(listing.symbols),
            named: HashSet::new(),
            blurred: HashSet::new(),
        };
        let extents = out.extents(listing);
        out.stretches = stretches(listing, &extents);
        out.ends = extents.into_iter().map(|(_, to)| to).collect();
        out
    }

    /// The symbol whose code runs at `at`: the innermost function, or the
    /// innermost constant or type when no function holds it.
    pub fn at(&self, at: usize) -> Option<usize> {
        let next = self.stretches.partition_point(|part| part.from <= at);
        let part = self.stretches.get(next.checked_sub(1)?)?;
        part.function.or(part.holder)
    }

    /// Where the code of a symbol ends.
    pub fn end(&self, symbol: usize) -> Option<usize> {
        self.ends.get(symbol).copied()
    }

    /// Whether the declarations on `line` could be told apart.
    pub fn clear(&self, line: u32) -> bool {
        !self.blurred.contains(&line)
    }

    /// On a crowded line that could be told apart, whether `at` is where one
    /// of its declarations is named.
    pub fn names(&self, at: usize, line: u32) -> Option<bool> {
        let known = self.crowded.contains(&line) && self.clear(line);
        known.then(|| self.named.contains(&at))
    }

    /// The bytes of every symbol's code, in the listing's order.
    fn extents(&mut self, listing: Listing<'_>) -> Vec<(usize, usize)> {
        let mut words: HashMap<u32, HashMap<&str, Vec<usize>>> = HashMap::new();
        let mut taken = HashSet::new();
        let mut out = Vec::with_capacity(listing.symbols.len());
        for symbol in listing.symbols {
            let whole = (
                listing.start_of(symbol.line),
                listing.end_of(symbol.end_line),
            );
            let starts = self.crowded.contains(&symbol.line);
            let ends = self.crowded.contains(&symbol.end_line);
            if !(starts || ends) || !(runs(symbol.kind) || holds(symbol.kind)) {
                out.push(whole);
                continue;
            }
            let on_line = words
                .entry(symbol.line)
                .or_insert_with(|| words_of(listing, symbol.line));
            let places = on_line.get(symbol.name.as_str());
            let places = places.map_or(&[][..], Vec::as_slice);
            let name = named_at(listing, places, &taken, symbol.name.len());
            let found = name.and_then(|name| {
                taken.insert(name);
                let from = name + symbol.name.len();
                // Of `const { a, b } = made(..)` one holds the lines of it.
                let to = match unpacked_end(listing, name) {
                    Some(end) if end > listing.end_of(symbol.line) => {
                        let alone = symbol.end_line == symbol.line;
                        if alone { from } else { end.min(whole.1) }
                    }
                    _ => code_end(listing, from, whole.1)?,
                };
                Some((name, to))
            });
            match found {
                Some((name, to)) => {
                    self.named.insert(name);
                    out.push((if starts { name } else { whole.0 }, to));
                }
                None => {
                    let lines = [(starts, symbol.line), (ends, symbol.end_line)];
                    let shared = lines.iter().filter(|(shared, _)| *shared);
                    self.blurred.extend(shared.map(|(_, line)| *line));
                    out.push(whole);
                }
            }
        }
        out
    }
}

/// Lines another declaration starts on than the one that starts or ends there.
fn crowded(symbols: &[FileSymbol]) -> HashSet<u32> {
    let mut starts: HashMap<u32, usize> = HashMap::new();
    let code = || symbols.iter().filter(|s| runs(s.kind) || holds(s.kind));
    for symbol in code() {
        *starts.entry(symbol.line).or_default() += 1;
    }
    let ends = code()
        .filter(|symbol| symbol.end_line > symbol.line && starts.contains_key(&symbol.end_line));
    let mut out: HashSet<u32> = ends.map(|symbol| symbol.end_line).collect();
    out.extend(
        starts
            .iter()
            .filter(|(_, count)| **count > 1)
            .map(|(line, _)| *line),
    );
    out
}

/// Every identifier of a line with the places it stands.
fn words_of<'a>(listing: Listing<'a>, line: u32) -> HashMap<&'a str, Vec<usize>> {
    let (mut at, end) = (listing.start_of(line), listing.end_of(line));
    let mut out: HashMap<&str, Vec<usize>> = HashMap::new();
    while at < end {
        let stop = word_end(listing.masked, at);
        if stop == at {
            at += 1;
            continue;
        }
        if let Some(word) = listing.masked.get(at..stop) {
            out.entry(word).or_default().push(at);
        }
        at = stop;
    }
    out
}

/// The first of `places` that declares the name rather than using it.
fn named_at(
    listing: Listing<'_>,
    places: &[usize],
    taken: &HashSet<usize>,
    length: usize,
) -> Option<usize> {
    if let [only] = places {
        return (!taken.contains(only)).then_some(*only);
    }
    let free = places.iter().copied().filter(|at| !taken.contains(at));
    let mut declared = free.filter(|at| !is_use(listing.grammar, listing.masked, *at, at + length));
    declared.next()
}

/// Where the value ends that the pattern naming something at `at` takes
/// apart: `const { a, b: name } = value`.
fn unpacked_end(listing: Listing<'_>, at: usize) -> Option<usize> {
    let (grammar, text) = (listing.grammar, listing.masked);
    if !script(grammar) {
        return None;
    }
    let mut place = at;
    for _ in 0..MAX_NESTED {
        let open = opener(text, place, MAX_PATTERN)?;
        if matches!(word_before(text, open).0, "const" | "let" | "var") {
            let next = skip_ws(text, close_of(text, open)? + 1);
            return (byte_at(text, next) == b'=').then(|| expression_end(grammar, text, next + 1));
        }
        place = open;
    }
    None
}

/// Where the code of a declaration ends whose name ends at `from`, looked
/// for up to `most`.
fn code_end(listing: Listing<'_>, from: usize, most: usize) -> Option<usize> {
    let (grammar, text) = (listing.grammar, listing.masked);
    if grammar == Grammar::Python {
        return Some(most);
    }
    let body = |from: usize| {
        let open = skip_ws(text, from);
        match byte_at(text, open) {
            b'{' => close_of(text, open).map(|close| close + 1),
            _ => Some(expression_end(grammar, text, from)),
        }
    };
    let mut at = from;
    while at < most.min(text.len()) {
        at = match byte_at(text, at) {
            b'(' | b'[' => close_of(text, at)? + 1,
            b'<' => generic_end(text, at).unwrap_or(at + 1),
            // `(): { a: string } {`: the first is a type.
            b'{' if script(grammar)
                && matches!(byte_before(text, trim_back(text, at)), b':' | b'|' | b'&') =>
            {
                close_of(text, at)? + 1
            }
            b'{' => return Some(close_of(text, at)? + 1),
            b'=' if byte_at(text, at + 1) == b'>' => return body(at + 2),
            b'=' if script(grammar) => return Some(expression_end(grammar, text, at + 1)),
            b'=' => return body(at + 1),
            b';' | b',' => return Some(at),
            _ => at + 1,
        };
    }
    None
}

/// Cut the file where a declaration's code starts or ends.
fn stretches(listing: Listing<'_>, extents: &[(usize, usize)]) -> Vec<Stretch> {
    let symbols = listing.symbols;
    let mut edges: Vec<(usize, bool, usize)> = Vec::new();
    for (index, (symbol, (from, to))) in symbols.iter().zip(extents).enumerate() {
        if from < to && (runs(symbol.kind) || holds(symbol.kind)) {
            edges.push((*from, true, index));
            edges.push((*to, false, index));
        }
    }
    edges.sort_unstable();
    // The shortest is the innermost; of two alike, the one declared last.
    let (mut functions, mut holders) = (BTreeSet::new(), BTreeSet::new());
    let mut out: Vec<Stretch> = Vec::new();
    for (at, opens, index) in edges {
        let (Some(symbol), Some((from, to))) = (symbols.get(index), extents.get(index)) else {
            continue;
        };
        let open = match runs(symbol.kind) {
            true => &mut functions,
            false => &mut holders,
        };
        let key = (to - from, Reverse(symbol.id), index);
        if opens {
            open.insert(key);
        } else {
            open.remove(&key);
        }
        let first = |open: &BTreeSet<(usize, Reverse<i64>, usize)>| open.first().map(|key| key.2);
        let stretch = Stretch {
            from: at,
            function: first(&functions),
            holder: first(&holders),
        };
        match out.last_mut() {
            Some(last) if last.from == at => *last = stretch,
            _ => out.push(stretch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::extract::SymbolKind;

    /// Which of `declared` holds each `?` of `text`, in order.
    fn owners(grammar: Grammar, text: &str, declared: &[(&str, u32, u32)]) -> Vec<String> {
        let symbols: Vec<FileSymbol> = declared
            .iter()
            .zip(1..)
            .map(|(&(name, line, end_line), id)| FileSymbol {
                id,
                parent: None,
                name: name.to_owned(),
                kind: SymbolKind::Function,
                line,
                end_line,
            })
            .collect();
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(at, _)| at + 1));
        let spans = Spans::read(Listing {
            grammar,
            masked: text,
            starts: &starts,
            symbols: &symbols,
        });
        let owner = |at| spans.at(at).and_then(|index| symbols.get(index));
        let places = text.match_indices('?').map(|(at, _)| owner(at));
        places
            .map(|symbol| symbol.map_or("-", |symbol| &symbol.name).to_owned())
            .collect()
    }

    #[test]
    fn declarations_on_one_line_each_hold_their_own_code() {
        for (grammar, text, declared, wanted) in [
            (
                Grammar::Rust,
                "fn a() { ? } ? fn b(x: u8) -> u8 { ? }\n?\n",
                &[("a", 1, 1), ("b", 1, 1)][..],
                &["a", "-", "b", "-"][..],
            ),
            (
                Grammar::TypeScript,
                "const a = () => ?; ? const b = (x) => { ? }\n",
                &[("a", 1, 1), ("b", 1, 1)],
                &["a", "-", "b"],
            ),
            (
                Grammar::TypeScript,
                "function a() {\n  ? } ? function b() { a(?)\n ? }\n?",
                &[("a", 1, 2), ("b", 2, 3)],
                &["a", "-", "b", "b", "-"],
            ),
            (
                Grammar::TypeScript,
                "function a() { const b = () => ?; ? }\n",
                &[("a", 1, 1), ("b", 1, 1)],
                &["b", "a"],
            ),
            (
                Grammar::Rust,
                "fn a() {\n  ?\n  fn b() {\n    ?\n  }\n  ?\n}\n",
                &[("a", 1, 7), ("b", 3, 5)],
                &["a", "b", "a"],
            ),
            (
                Grammar::TypeScript,
                "const { a: b, c } = make({\n  init: () => ?,\n})\n?",
                &[("b", 1, 3), ("c", 1, 1)],
                &["b", "-"],
            ),
        ] {
            assert_eq!(owners(grammar, text, declared), wanted, "{text}");
        }
    }
}
