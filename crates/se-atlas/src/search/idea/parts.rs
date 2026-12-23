//! One file cut into its definitions, and each definition into the parts a
//! description may speak about: its name, owner, comment, signature, text
//! and code.
//!
//! The shared lexer says which bytes are code, string text or comment. The
//! file is read once: words that may stand for a word of the description are
//! kept, the rest are only counted. A definition is then the kept words
//! between its first and last line, with the comment above it.
use super::words::{Kinship, stem};
use crate::index::extract::{Grammar, SymbolKind, generic::Shape, lex, tokens};
use std::{collections::HashMap, ops::Range};

/// Lines of one function, and of one type, whose words are weighed.
const FUNCTION_LINES: u32 = 400;
const TYPE_LINES: u32 = 60;
/// Comment and attribute lines looked at above a definition.
const COMMENT_LINES: usize = 40;
/// Lines a declaration may take before its body.
const HEADER_LINES: usize = 12;

/// The parts of a definition, in the order of the weights in `score.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Part {
    Name,
    Owner,
    Path,
    Signature,
    Doc,
    Comment,
    Text,
    Code,
}

pub(super) const PARTS: usize = 8;

/// A stored definition of one file.
#[derive(Clone, Debug)]
pub(super) struct Definition {
    pub line: u32,
    pub end: u32,
    pub kind: SymbolKind,
    /// As declared, with its case.
    pub name: String,
    pub header: String,
    /// The types it belongs to, outermost first.
    pub owners: Vec<String>,
    /// Inside a module named for tests.
    pub in_tests: bool,
}

/// What a word of the file stands for.
#[derive(Clone, Copy, Debug)]
pub(super) struct Meaning {
    pub term: usize,
    pub kinship: Kinship,
    pub share: f64,
}

/// The description's words by stem, and the first letters of those stems:
/// a word whose first letters are not among them needs no closer look.
#[derive(Debug, Default)]
pub(super) struct Meanings {
    by_stem: HashMap<String, Vec<Meaning>>,
    starts: Vec<bool>,
}

/// Letters of a stem that no ending changes.
const START: usize = 3;
const LETTERS: usize = 26;

fn start_of(word: &[u8]) -> Option<usize> {
    word.get(..START)?.iter().try_fold(0, |at, byte| {
        let letter = byte.to_ascii_lowercase();
        letter
            .is_ascii_lowercase()
            .then(|| at * LETTERS + usize::from(letter - b'a'))
    })
}

impl Meanings {
    pub fn add(&mut self, stem: &str, meaning: Meaning) {
        self.starts.resize(LETTERS.pow(START as u32), false);
        if let Some(start) = start_of(stem.as_bytes()) {
            self.starts[start] = true;
        }
        self.by_stem
            .entry(stem.to_owned())
            .or_default()
            .push(meaning);
    }

    fn may_hold(&self, word: &str) -> bool {
        start_of(word.as_bytes()).is_none_or(|start| self.starts.get(start) == Some(&true))
    }
}

/// The distinct words one worker has looked up, each with its meanings.
#[derive(Default)]
pub(super) struct Dictionary {
    places: HashMap<String, Option<usize>>,
    words: Vec<(String, Vec<Meaning>)>,
    lower: String,
}

impl Dictionary {
    /// The entry of `word`, when it stands for a word of the description.
    fn place(&mut self, word: &str, meanings: &Meanings) -> Option<usize> {
        if !meanings.may_hold(word) {
            return None;
        }
        self.lower.clear();
        self.lower.extend(word.chars().flat_map(char::to_lowercase));
        if let Some(place) = self.places.get(&self.lower) {
            return *place;
        }
        let place = meanings.by_stem.get(&stem(&self.lower)).map(|found| {
            self.words.push((self.lower.clone(), found.clone()));
            self.words.len() - 1
        });
        self.places.insert(self.lower.clone(), place);
        place
    }

    pub fn word(&self, place: usize) -> &str {
        self.words.get(place).map_or("", |(word, _)| word)
    }

    pub fn meanings(&self, place: usize) -> &[Meaning] {
        self.words.get(place).map_or(&[], |(_, meanings)| meanings)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layer {
    Code,
    Text,
    Comment,
}

/// What opens a comment in most languages, whichever one a file carries; the
/// file's own language adds its marks.
const COMMENT_MARKS: &[&str] = &["//", "/*", "#", "--", "<!--", "(*", "{-", ";", "%"];

/// Tells the layer of each word in turn, from the text and its code alone.
struct Layers<'t> {
    raw: &'t str,
    code: &'t [u8],
    marks: Vec<&'static str>,
    /// Where the last word ended.
    end: usize,
    last: Layer,
}

impl<'t> Layers<'t> {
    fn new(raw: &'t str, code: &'t str, grammar: Grammar) -> Self {
        let mut marks = lex::comment_marks(grammar);
        marks.extend(COMMENT_MARKS);
        Self {
            raw,
            code: code.as_bytes(),
            marks,
            end: 0,
            last: Layer::Code,
        }
    }

    fn of(&mut self, at: usize, length: usize) -> Layer {
        let hidden = self.code.get(at) != self.raw.as_bytes().get(at);
        self.last = if hidden { self.hidden(at) } else { Layer::Code };
        self.end = at + length;
        self.last
    }

    /// Text the lexer blanked goes on being what the word before it was until
    /// code comes in between. After code it is a comment when a comment mark
    /// opens it, and otherwise a string, whose opening quote may show as code.
    fn hidden(&self, at: usize) -> Layer {
        let between = self.code.get(self.end..at).unwrap_or(&[]);
        let shown = between.iter().rposition(|byte| !byte.is_ascii_whitespace());
        if shown.is_none() && self.last != Layer::Code {
            return self.last;
        }
        let opening = self.end + shown.map_or(0, |last| last + 1);
        let lead = self.raw.get(opening..at).unwrap_or("");
        let quoted = shown.is_some_and(|last| matches!(between[last], b'"' | b'\'' | b'`'))
            && !lead.starts_with(char::is_whitespace);
        // A mark may end in letters, as `=begin` does, so it is looked for in
        // what follows too.
        let rest = self.raw.get(opening..).unwrap_or("").trim_start();
        let marked = self.marks.iter().any(|mark| rest.starts_with(mark));
        if marked && !quoted {
            Layer::Comment
        } else {
            Layer::Text
        }
    }
}

/// A word that stands for a word of the description.
#[derive(Clone, Copy, Debug)]
struct Mark {
    at: usize,
    layer: Layer,
    /// Its place among the words of its layer.
    order: usize,
    place: usize,
}

/// A file's words, and its lines as code alone.
pub(super) struct Page<'t> {
    raw: &'t str,
    code: String,
    lines: Vec<usize>,
    /// Where each word starts, by layer.
    words: [Vec<usize>; 3],
    marks: Vec<Mark>,
    path: Vec<Option<usize>>,
    grammar: Grammar,
}

/// One word of a definition that stands for a word of the description.
#[derive(Clone, Copy, Debug)]
pub(super) struct Said {
    pub part: Part,
    /// Its place among the words of its part.
    pub order: usize,
    pub place: usize,
}

/// What one definition says, part by part.
#[derive(Debug, Default)]
pub(super) struct Parts {
    pub said: Vec<Said>,
    /// Words of each part, whether or not they say anything.
    pub lengths: [usize; PARTS],
    /// Distinct words of the name.
    pub name_words: usize,
    /// Marked as a test by an attribute.
    pub test: bool,
    /// A function, or a value that is one: `const save = useCallback(() => ..`.
    pub function: bool,
}

impl Parts {
    fn short(&mut self, part: Part, words: impl Iterator<Item = Option<usize>>) {
        for place in words {
            let order = self.lengths[part as usize];
            self.lengths[part as usize] += 1;
            self.said
                .extend(place.map(|place| Said { part, order, place }));
        }
    }
}

impl<'t> Page<'t> {
    pub fn read(
        path: &str,
        raw: &'t str,
        meanings: &Meanings,
        dictionary: &mut Dictionary,
    ) -> Self {
        let grammar = Grammar::detect_in(path, raw);
        let code = lex::mask_for(grammar, raw);
        let mut layers = Layers::new(raw, &code, grammar);
        let lines = std::iter::once(0)
            .chain(raw.match_indices('\n').map(|(at, _)| at + 1))
            .collect();
        let mut words: [Vec<usize>; 3] = Default::default();
        let mut marks = Vec::new();
        each_word(raw, |at, word| {
            let layer = layers.of(at, word.len());
            let known = &mut words[layer as usize];
            if let Some(place) = dictionary.place(word, meanings) {
                marks.push(Mark {
                    at,
                    layer,
                    order: known.len(),
                    place,
                });
            }
            known.push(at);
        });
        let name = path.rsplit('/').next().unwrap_or(path);
        let extension = name.rfind('.').map_or(0, |dot| name.len() - dot);
        let stem = path.get(..path.len() - extension).unwrap_or(path);
        let mut folders = Vec::new();
        each_word(stem, |_, word| {
            folders.push(dictionary.place(word, meanings));
        });
        Self {
            raw,
            code,
            lines,
            words,
            marks,
            path: folders,
            grammar,
        }
    }

    /// Where line `line` starts, counting from zero; the end past the last.
    fn start(&self, line: usize) -> usize {
        self.lines.get(line).copied().unwrap_or(self.raw.len())
    }

    fn line_of<'a>(&self, text: &'a str, line: usize) -> &'a str {
        let range = self.start(line)..self.start(line + 1);
        text.get(range).unwrap_or("").trim_end()
    }

    /// Whether the stored definition is still where the index says: its
    /// first lines name it. An edit since then moves lines, and a moved range
    /// would describe the wrong code.
    pub fn holds(&self, definition: &Definition) -> bool {
        let first = (definition.line as usize).saturating_sub(1);
        let named = |line: usize| self.line_of(self.raw, line).contains(&definition.name);
        (first..first + HEADER_LINES).any(named) || {
            let name = definition.name.to_lowercase();
            (first..first + HEADER_LINES)
                .any(|line| self.line_of(self.raw, line).to_lowercase().contains(&name))
        }
    }

    /// Whether a named value is a function wrapped in a call, which its kind
    /// does not say.
    fn holds_function(&self, definition: &Definition) -> bool {
        let first = (definition.line as usize).saturating_sub(1);
        let last = (definition.end as usize).min(first + HEADER_LINES);
        matches!(definition.kind, SymbolKind::Const | SymbolKind::Variable)
            && self
                .code
                .get(self.start(first)..self.start(last))
                .is_some_and(|code| code.contains("=>") || code.contains("function"))
    }

    /// The first line of the comment and attributes above line `first`, and
    /// whether an attribute there marks a test.
    fn above(&self, first: usize) -> (usize, bool) {
        let (mut top, mut test) = (first, false);
        while top > 0 && first - top < COMMENT_LINES {
            let raw = self.line_of(self.raw, top - 1).trim_start();
            let code = self.line_of(&self.code, top - 1).trim();
            let attribute = code.starts_with("#[") || code.starts_with('@');
            if raw.is_empty() || !(code.is_empty() || attribute) {
                break;
            }
            test |= attribute && (code.contains("test]") || code.starts_with("@Test"));
            top -= 1;
        }
        (top, test)
    }

    /// Where the declaration on line `first` ends and its body begins.
    fn body_start(&self, first: usize, function: bool) -> usize {
        let start = self.start(first);
        let header = self.code.get(start..self.start(first + HEADER_LINES));
        let bytes = header.unwrap_or("").as_bytes();
        // Without braces the declaration ends with its line.
        let by_line = self
            .grammar
            .listed()
            .is_some_and(|spec| spec.shape != Shape::Braces);
        let mut depth = 0usize;
        for (at, byte) in bytes.iter().enumerate() {
            let rest = bytes.get(at + 1..).unwrap_or(&[]);
            let ends_line = || {
                let next = rest.iter().find(|b| !matches!(b, b' ' | b'\t' | b'\r'));
                next.is_none_or(|b| *b == b'\n')
            };
            match byte {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                _ if depth > 0 => {}
                b'{' | b';' => return start + at,
                b'\n' if by_line => return start + at,
                b':' if ends_line() => return start + at,
                b'=' if rest.first() == Some(&b'>') => return start + at,
                b'=' if !function && rest.first() != Some(&b'=') => return start + at,
                _ => {}
            }
        }
        start + self.line_of(&self.code, first).len()
    }

    fn count(&self, layer: Layer, range: &Range<usize>) -> usize {
        let words = &self.words[layer as usize];
        let before = |end: usize| words.partition_point(|at| *at < end);
        before(range.end).saturating_sub(before(range.start))
    }

    /// What `definition` says, each word under the part it belongs to.
    pub fn parts(
        &self,
        definition: &Definition,
        meanings: &Meanings,
        dictionary: &mut Dictionary,
    ) -> Parts {
        let first = (definition.line as usize).saturating_sub(1);
        let function = is_function(definition.kind) || self.holds_function(definition);
        let (top, test) = self.above(first);
        let mut out = Parts {
            test,
            function,
            ..Parts::default()
        };
        let mut names = Vec::new();
        each_word(&definition.name, |_, word| names.push(word));
        let name_length = names.len();
        out.short(
            Part::Name,
            names.iter().map(|word| dictionary.place(word, meanings)),
        );
        names.sort_unstable();
        names.dedup();
        out.name_words = names.len();
        for owner in &definition.owners {
            each_word(owner, |_, word| {
                out.short(
                    Part::Owner,
                    std::iter::once(dictionary.place(word, meanings)),
                );
            });
        }
        out.short(Part::Path, self.path.iter().copied());

        let cap = if function { FUNCTION_LINES } else { TYPE_LINES };
        let last = definition.end.min(definition.line.saturating_add(cap));
        let (above, start) = (self.start(top), self.start(first));
        let end = self.start(last as usize).max(start);
        let body = self.body_start(first, function).clamp(start, end);
        let own_name = self
            .raw
            .get(start..body)
            .and_then(|header| header.find(&definition.name))
            .map_or(0..0, |at| start + at..start + at + definition.name.len());
        // A Python docstring is the text a body opens with.
        let code = &self.words[Layer::Code as usize];
        let opening = if self.grammar == Grammar::Python {
            let first_code = code.partition_point(|at| *at < body);
            body..code.get(first_code).copied().unwrap_or(end).min(end)
        } else {
            body..body
        };
        for (part, layer, range) in [
            (Part::Doc, Layer::Comment, above..start),
            (Part::Doc, Layer::Text, opening.clone()),
            (Part::Signature, Layer::Code, start..body),
            (Part::Signature, Layer::Text, start..body),
            (Part::Signature, Layer::Comment, start..body),
            (Part::Text, Layer::Text, opening.end..end),
            (Part::Comment, Layer::Comment, body..end),
            (Part::Code, Layer::Code, body..end),
        ] {
            out.lengths[part as usize] += self.count(layer, &range);
        }
        if !own_name.is_empty() {
            let signature = &mut out.lengths[Part::Signature as usize];
            *signature = signature.saturating_sub(name_length);
        }
        let from = self.marks.partition_point(|mark| mark.at < above);
        for mark in self.marks.iter().skip(from) {
            if mark.at >= end {
                break;
            }
            let part = match mark.layer {
                Layer::Comment if mark.at < start => Part::Doc,
                Layer::Code | Layer::Text if mark.at < start => continue,
                _ if own_name.contains(&mark.at) => continue,
                _ if mark.at < body => Part::Signature,
                Layer::Text if opening.contains(&mark.at) => Part::Doc,
                Layer::Text => Part::Text,
                Layer::Comment => Part::Comment,
                Layer::Code => Part::Code,
            };
            out.said.push(Said {
                part,
                order: mark.order,
                place: mark.place,
            });
        }
        out
    }
}

fn is_function(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Function | SymbolKind::Method | SymbolKind::Test
    )
}

/// Every word of `text` with its byte offset: identifiers are split where the
/// index splits them (`_`, camelCase, digits).
pub(super) fn each_word<'t>(text: &'t str, mut on_word: impl FnMut(usize, &'t str)) {
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let start = at;
        while bytes.get(at).is_some_and(u8::is_ascii_alphanumeric) {
            at += 1;
        }
        if bytes.get(at).is_some_and(|byte| !byte.is_ascii()) {
            at = each_wide_word(text, start, &mut on_word);
            continue;
        }
        let run = bytes.get(start..at).unwrap_or(&[]);
        let mut from = start;
        for (next, pair) in (start + 1..).zip(run.windows(2)) {
            let &[before, here] = pair else { continue };
            let following = bytes.get(next + 1..at).and_then(<[u8]>::first);
            let following = following.map(|byte| char::from(*byte));
            if tokens::boundary(char::from(before), char::from(here), following) {
                on_word(from, text.get(from..next).unwrap_or(""));
                from = next;
            }
        }
        if from < at {
            on_word(from, text.get(from..at).unwrap_or(""));
        }
        at += usize::from(at == start || at < bytes.len());
    }
}

/// The run of letters from `start` that holds some outside ASCII, split like
/// any other; returns where the search goes on.
fn each_wide_word<'t>(
    text: &'t str,
    start: usize,
    on_word: &mut impl FnMut(usize, &'t str),
) -> usize {
    let rest = text.get(start..).unwrap_or("");
    let end = rest
        .find(|c: char| !c.is_alphanumeric())
        .unwrap_or(rest.len());
    let (run, after) = rest.split_at(end);
    let mut at = start;
    for part in tokens::split_parts(run) {
        on_word(at, part);
        at += part.len();
    }
    let skipped = after.chars().next().map_or(0, char::len_utf8);
    start + end + skipped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<(usize, &str)> {
        let mut out = Vec::new();
        each_word(text, |at, word| out.push((at, word)));
        out
    }

    #[test]
    fn words_split_where_the_index_splits_them() {
        assert_eq!(
            words("fn delete_session(HTTPServer2go)"),
            [
                (0, "fn"),
                (3, "delete"),
                (10, "session"),
                (18, "HTTP"),
                (22, "Server"),
                (28, "2"),
                (29, "go")
            ]
        );
        assert_eq!(
            words("a—b caf\u{e9}Latte x"),
            [
                (0, "a"),
                (4, "b"),
                (6, "caf\u{e9}"),
                (11, "Latte"),
                (17, "x")
            ]
        );
        assert_eq!(words("…"), []);
        assert_eq!(words("end"), [(0, "end")]);
    }

    #[test]
    fn comments_and_strings_are_told_apart() {
        let layers = |path: &str, text: &str| {
            let grammar = Grammar::detect_in(path, text);
            let code = lex::mask_for(grammar, text);
            let mut layers = Layers::new(text, &code, grammar);
            let mut out = String::new();
            each_word(text, |at, word| {
                out.push(match layers.of(at, word.len()) {
                    Layer::Code => 'c',
                    Layer::Text => 't',
                    Layer::Comment => 'n',
                });
            });
            out
        };
        assert_eq!(
            layers(
                "a.rs",
                "// one two\nlet x = \"y # z\"; // w \"v\"\n/* u */ s"
            ),
            "nncctt nnnc".replace(' ', "")
        );
        assert_eq!(
            layers(
                "a.py",
                "def f():\n    \"\"\"Say it.\"\"\"\n    return 'a b' # c\n"
            ),
            "ccttcttn"
        );
        assert_eq!(layers("a.ts", "f(`a ${b} c`, '#d') // e\n"), "ctcttn");
        assert_eq!(layers("a.lua", "-- a\nx = 'b' --[[ c ]]\n"), "nctn");
        assert_eq!(layers("a.rb", "=begin\na\n=end\nx = 'b' # c\n"), "nnnctn");
        assert_eq!(layers("a.vb", "' a b\nDim x = \"c\"\n"), "nncct");
    }
}
