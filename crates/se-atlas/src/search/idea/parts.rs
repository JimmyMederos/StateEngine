//! One file cut into its definitions, and each definition into the parts a
//! description may speak about: its name, owner, comment, signature, text
//! and code.
//!
//! One pass over the file keeps the words that may stand for a word of the
//! description. The shared lexer says which bytes are code, string text or
//! comment, and every word from the comment above a definition to its last
//! line is counted under its part.
use super::words::{Kinship, stem};
use crate::index::extract::{Grammar, SymbolKind, lex, tokens};
use std::{cell::OnceCell, collections::HashMap};

/// Lines of one function, and of one type, whose words are weighed.
const FUNCTION_LINES: u32 = 400;
const TYPE_LINES: u32 = 60;
/// Comment and attribute lines looked at above a definition.
const COMMENT_LINES: usize = 40;
/// Lines a declaration may take before its name.
const HEADER_LINES: usize = 12;

/// The parts of a definition, in the order of the weights in `score.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Part {
    Name,
    Owner,
    Doc,
    Comment,
    Text,
    Code,
}

pub(super) const PARTS: usize = 6;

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
    /// For the words from `start` on, where text of layer `last` goes on.
    fn from(raw: &'t str, code: &'t str, grammar: Grammar, start: usize, last: Layer) -> Self {
        let mut marks = lex::comment_marks(grammar);
        marks.extend(COMMENT_MARKS);
        Self {
            raw,
            code: code.as_bytes(),
            marks,
            end: start,
            last,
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
    place: usize,
}

/// A file with the words of the description found in it.
pub(super) struct Page<'t> {
    raw: &'t str,
    /// The text as code alone, once a definition needs it.
    code: OnceCell<String>,
    lines: Vec<usize>,
    marks: Vec<Mark>,
    grammar: Grammar,
}

/// One word of a definition that stands for a word of the description.
#[derive(Clone, Copy, Debug)]
pub(super) struct Said {
    pub part: Part,
    pub place: usize,
}

/// What one definition says, part by part.
#[derive(Debug, Default)]
pub(super) struct Parts {
    pub said: Vec<Said>,
    /// Words of each part, whether or not they say anything.
    pub lengths: [usize; PARTS],
    /// Marked as a test by an attribute.
    pub test: bool,
}

impl Parts {
    fn add(&mut self, part: Part, place: Option<usize>) {
        self.lengths[part as usize] += 1;
        self.said.extend(place.map(|place| Said { part, place }));
    }
}

impl<'t> Page<'t> {
    pub fn read(
        path: &str,
        raw: &'t str,
        meanings: &Meanings,
        dictionary: &mut Dictionary,
    ) -> Self {
        let (lines, marks) = scan(raw, meanings, dictionary);
        Self {
            raw,
            code: OnceCell::new(),
            lines,
            marks,
            grammar: Grammar::detect_in(path, raw),
        }
    }

    fn code(&self) -> &str {
        self.code
            .get_or_init(|| lex::mask_for(self.grammar, self.raw))
    }

    /// Whether the lines of `definition` and those above it say `least` of the
    /// description: `shares` is how much of it each word is.
    pub fn may_cover(
        &self,
        definition: &Definition,
        shares: &[f64],
        least: f64,
        dictionary: &Dictionary,
    ) -> bool {
        let first = (definition.line as usize).saturating_sub(COMMENT_LINES + 1);
        let (start, end) = (self.start(first), self.start(definition.end as usize));
        let from = self.marks.partition_point(|mark| mark.at < start);
        let inside = self.marks.iter().skip(from);
        let inside = inside.take_while(|mark| mark.at < end);
        let mut left = shares.to_vec();
        let mut covered = 0.0;
        for place in inside.map(|mark| mark.place) {
            for meaning in dictionary.meanings(place) {
                covered += left.get_mut(meaning.term).map_or(0.0, std::mem::take);
            }
        }
        covered >= least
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

    /// The first line of the comment and attributes above line `first`, and
    /// whether an attribute there marks a test.
    fn above(&self, first: usize) -> (usize, bool) {
        let (mut top, mut test) = (first, false);
        while top > 0 && first - top < COMMENT_LINES {
            let raw = self.line_of(self.raw, top - 1).trim_start();
            let code = self.line_of(self.code(), top - 1).trim();
            let attribute = code.starts_with("#[") || code.starts_with('@');
            if raw.is_empty() || !(code.is_empty() || attribute) {
                break;
            }
            test |= attribute && (code.contains("test]") || code.starts_with("@Test"));
            top -= 1;
        }
        (top, test)
    }

    /// What `definition` says, each word under the part it belongs to.
    pub fn parts(
        &self,
        definition: &Definition,
        meanings: &Meanings,
        dictionary: &mut Dictionary,
    ) -> Parts {
        let first = (definition.line as usize).saturating_sub(1);
        let function = is_function(definition.kind);
        let (top, test) = self.above(first);
        let mut out = Parts {
            test,
            ..Parts::default()
        };
        each_word(&definition.name, |_, word| {
            out.add(Part::Name, dictionary.place(word, meanings));
        });
        for owner in &definition.owners {
            each_word(owner, |_, word| {
                out.add(Part::Owner, dictionary.place(word, meanings));
            });
        }

        let cap = if function { FUNCTION_LINES } else { TYPE_LINES };
        let last = definition.end.min(definition.line.saturating_add(cap));
        let (above, start) = (self.start(top), self.start(first));
        let end = self.start(last as usize).max(start);
        let own_name = self
            .raw
            .get(start..self.start(first + 1))
            .and_then(|line| line.find(&definition.name))
            .map_or(0..0, |at| start + at..start + at + definition.name.len());
        // A Python docstring is the text a body opens with.
        let mut opening = self.grammar == Grammar::Python;
        let code = self.code().get(start..end).unwrap_or("");
        let body = start + code.find(":\n").unwrap_or(0);
        let from = self.marks.partition_point(|mark| mark.at < above);
        let mut marks = self.marks.iter().skip(from).peekable();
        let last = if above < start {
            Layer::Comment
        } else {
            Layer::Code
        };
        let mut layers = Layers::from(self.raw, self.code(), self.grammar, above, last);
        // The words of the header are no body, however short that is.
        let mut header = 0;
        each_word(&definition.header, |_, _| header += 1);
        each_word(self.raw.get(above..end).unwrap_or(""), |at, word| {
            let at = above + at;
            let layer = layers.of(at, word.len());
            let mark = marks.next_if(|mark| mark.at == at);
            opening &= at < body || layer != Layer::Code;
            let part = match layer {
                Layer::Comment if at < start => Part::Doc,
                Layer::Code | Layer::Text if at < start => return,
                Layer::Text if opening => Part::Doc,
                Layer::Text => Part::Text,
                Layer::Comment => Part::Comment,
                Layer::Code => Part::Code,
            };
            let said = mark.filter(|_| !own_name.contains(&at));
            out.add(part, said.map(|mark| mark.place));
            if part == Part::Code && header > 0 {
                header -= 1;
                out.lengths[part as usize] -= 1;
            }
        });
        out
    }
}

pub(super) fn is_function(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Function | SymbolKind::Method | SymbolKind::Test
    )
}

/// Where each line of `raw` starts, and its words that may stand for a word of
/// the description.
fn scan(raw: &str, meanings: &Meanings, dictionary: &mut Dictionary) -> (Vec<usize>, Vec<Mark>) {
    let ends = raw.match_indices('\n').map(|(at, _)| at + 1);
    let mut marks = Vec::new();
    each_word(raw, |at, word| {
        let place = dictionary.place(word, meanings);
        marks.extend(place.map(|place| Mark { at, place }));
    });
    (std::iter::once(0).chain(ends).collect(), marks)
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
            let mut layers = Layers::from(text, &code, grammar, 0, Layer::Code);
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
