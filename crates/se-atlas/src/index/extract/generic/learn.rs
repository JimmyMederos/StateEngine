//! A language nobody listed, read by its own shape.
//!
//! Text is first weighed as code against prose and records. Code then gets
//! the spec that fits its comments, its quotes and the way its bodies close,
//! and declarations are the lines many languages would write one as.
use super::{
    Shape, Spec, body, flow, listed,
    outline::Found,
    pattern,
    sniff::SAMPLE,
    source::{Source, first_word},
    trait_of,
};
use crate::index::extract::{
    MAX_SYMBOLS, SymbolKind, char_prefix,
    lex::{LexSpec, feature},
};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

const MARKERS: &[&str] = &["//", "#", "--", ";", "%", "!", "'", "(*"];

const SHAPES: &[Shape] = &[
    Shape::Braces,
    Shape::End {
        close: "end endfunction endfunc endproc endprocedure endmodule endclass endsub endif fin done esac END End",
        middle: "begin else elif elsif elseif rescue ensure catch finally when then is var private public BEGIN Begin",
        needs: "",
    },
    Shape::Parens,
    Shape::Indent,
];

/// One spec for each way an unlisted language may write comments, bodies and
/// character strings.
static UNLISTED: LazyLock<Vec<Spec>> = LazyLock::new(|| {
    let mut specs = Vec::with_capacity(MARKERS.len() * SHAPES.len() * 2);
    for marker in MARKERS {
        for shape in SHAPES {
            for quotes in [&b"\""[..], b"\"'"] {
                specs.push(unlisted(marker, *shape, quotes));
            }
        }
    }
    specs
});

fn unlisted(marker: &'static str, shape: Shape, quotes: &'static [u8]) -> Spec {
    let (line, blocks): (&'static [&'static str], &'static [(&str, &str)]) = match marker {
        "//" => (&["//"], &[("/*", "*/")]),
        "#" => (&["#"], &[]),
        "--" => (&["--"], &[("{-", "-}"), ("/*", "*/")]),
        ";" => (&[";"], &[("#|", "|#")]),
        "%" => (&["%"], &[]),
        "!" => (&["!"], &[]),
        "'" => (&["'"], &[]),
        _ => (&[], &[("(*", "*)")]),
    };
    // Where `'` opens a comment or is no quote it may still be a character.
    let character = if quotes.len() == 1 && marker != "'" {
        feature::CHAR
    } else {
        0
    };
    let quotes = if marker == "'" { b"\"" } else { quotes };
    // A Lisp documents in strings that run over lines.
    let documented = if shape == Shape::Parens {
        feature::MULTILINE
    } else {
        0
    };
    Spec {
        tag: "code",
        lex: LexSpec {
            line,
            blocks,
            quotes,
            features: feature::HASH_AFTER_SPACE | feature::TRIPLE | character | documented,
            ..LexSpec::PLAIN
        },
        name_chars: if shape == Shape::Parens {
            "-?!*+/<>="
        } else {
            ""
        },
        shape,
        mods: "pub public private protected export static async abstract final override open internal inline \
            extern external sealed partial virtual local global shared pure unsafe default unit",
        traits: trait_of::LEARNED
            | trait_of::DECORATORS
            | trait_of::ENUM_BODY
            | trait_of::SHARES_FOLDER
            | trait_of::BARE_CALLS,
        imports: &[
            "import|include|require|use|using|source|load|open ~( @\"",
            "from @* import|use",
            "... from @\"",
            "import|include|require|use|using|open @.",
        ],
        ..Spec::NONE
    }
}

/// What a sample of lines looks like.
#[derive(Default)]
struct Look {
    lines: usize,
    code: usize,
    prose: usize,
    records: usize,
    braces: usize,
    ends: usize,
    parens: usize,
    margin: usize,
    /// Lines that open a Lisp definition: `(def`, `(defun`.
    forms: usize,
    paired: usize,
    odd: usize,
    /// Hunk headers: the code here is quoted from elsewhere.
    quoted: usize,
    comments: [usize; 8],
}

/// The spec that reads `text`, when it looks like code.
pub(super) fn learned(text: &str) -> Option<&'static Spec> {
    let look = Look::read(char_prefix(text, SAMPLE));
    if look.lines == 0 || !look.is_code() {
        return None;
    }
    let shape = look.shape();
    let marker = look.marker(shape);
    let quotes = usize::from(look.paired > look.odd);
    UNLISTED.get((marker * SHAPES.len() + shape) * 2 + quotes)
}

/// A comment or a documentation string that runs over lines, which would
/// otherwise count as prose.
#[derive(Default)]
struct Remark {
    until: Option<&'static str>,
}

impl Remark {
    const BLOCKS: &[(&str, &str)] = &[
        ("/*", "*/"),
        ("--[[", "]]"),
        ("(*", "*)"),
        ("{-", "-}"),
        ("#|", "|#"),
        ("<#", "#>"),
        ("```", "```"),
        ("=pod", "=cut"),
        ("=head", "=cut"),
        ("\"\"\"", "\"\"\""),
        ("'''", "'''"),
    ];

    /// Whether this line is, or starts in, such a text.
    fn holds(&mut self, body: &str) -> bool {
        if let Some(close) = self.until {
            if body.contains(close) {
                self.until = None;
            }
            return true;
        }
        for (open, close) in Self::BLOCKS {
            let Some((before, after)) = body.split_once(open) else {
                continue;
            };
            let named = open.starts_with(['=', '`']) && !before.is_empty();
            if !named && !after.contains(close) {
                self.until = Some(close);
                return before.trim().is_empty();
            }
            if before.is_empty() && after.trim_end().ends_with(close) {
                return true;
            }
        }
        false
    }
}

impl Look {
    fn read(text: &str) -> Self {
        let mut look = Self::default();
        let mut columns = 0;
        let mut remark = Remark::default();
        for line in text.lines() {
            let body = line.trim();
            if body.is_empty() || remark.holds(body) {
                continue;
            }
            let marker = MARKERS.iter().position(|marker| {
                body.strip_prefix(marker).is_some_and(|rest| {
                    rest.is_empty()
                        || !rest.starts_with(|c: char| {
                            c.is_ascii_punctuation() && c != '-' && c != '/' && c != '*' && c != '!'
                        })
                })
            });
            if let Some(marker) = marker {
                look.comments[marker] += 1;
                continue;
            }
            look.lines += 1;
            let hunk = body.starts_with("@@ -") || body.starts_with("diff --git ");
            look.quoted += usize::from(hunk);
            look.line(line, &unquoted(body), &mut columns);
        }
        look
    }

    fn line(&mut self, line: &str, body: &str, columns: &mut usize) {
        let words: Vec<&str> = body.split_whitespace().collect();
        let plain = words
            .iter()
            .filter(|word| {
                let word = word.trim_end_matches([',', '.', ';', ':', '!', '?', ')', '"']);
                let word = word.trim_start_matches(['(', '"']);
                !word.is_empty()
                    && word
                        .chars()
                        .all(|c| c.is_alphabetic() || c == '\'' || c == '-')
            })
            .count();
        let cells = body.matches([',', '\t', '|', ';']).count();
        let same = cells >= 2 && cells == *columns && !body.contains(['(', '{', '=']);
        *columns = cells;
        let numbered = body.starts_with(|c: char| c.is_ascii_digit());
        let stamped = body.starts_with('[') && body[1..].starts_with(|c: char| c.is_ascii_digit());
        if same || numbered || stamped {
            self.records += 1;
        }
        let closed = body.ends_with(['{', '}', ';']);
        let sentence = words.len() >= 6 && plain * 10 >= words.len() * 7 && !closed;
        let short_sentence = words.len() >= 4 && plain == words.len() && body.ends_with('.');
        if sentence || short_sentence {
            self.prose += 1;
        } else if !numbered && !stamped && codelike(body) {
            self.code += 1;
        }
        let last = body.as_bytes().last().copied().unwrap_or(0);
        self.braces += usize::from(last == b'{' || body == "}" || body == "};");
        self.ends += usize::from(
            first_word(body).to_ascii_lowercase().starts_with("end") && words.len() <= 3,
        );
        if !line.starts_with([' ', '\t']) {
            self.margin += 1;
            self.parens += usize::from(body.starts_with('('));
            self.forms += usize::from(body.starts_with("(def"));
        }
        match body.matches('\'').count() {
            0 => {}
            n if n % 2 == 0 => self.paired += 1,
            _ => self.odd += 1,
        }
    }

    /// Whether definitions open with `(def`, whatever their documentation says.
    fn lisp(&self) -> bool {
        self.forms > 0 && self.parens * 100 >= self.margin * 30
            || self.forms > 1 && self.forms * 100 >= self.margin * 3
    }

    fn is_code(&self) -> bool {
        // Documentation inside Lisp strings reads as prose, line by line.
        self.quoted == 0
            && (self.lisp()
                || self.code * 100 >= self.lines * 34
                    && self.prose * 100 <= self.lines * 22
                    && self.records * 100 <= self.lines * 40
                    && self.braces + self.ends + self.parens + self.code >= 2.min(self.lines))
    }

    fn shape(&self) -> usize {
        if self.lisp() || self.parens * 100 >= self.margin * 40 && self.parens > 1 {
            2
        } else if self.braces >= self.ends && self.braces > 0 {
            0
        } else if self.ends > 0 {
            1
        } else {
            3
        }
    }

    fn marker(&self, shape: usize) -> usize {
        let best = self
            .comments
            .iter()
            .enumerate()
            .max_by_key(|(at, count)| (**count, std::cmp::Reverse(*at)));
        match best {
            Some((at, count)) if *count > 0 => at,
            _ => match shape {
                0 => 0,
                2 => 3,
                _ => 1,
            },
        }
    }
}

/// A line without what its double quotes hold: a message inside code is not
/// a sentence of the file.
fn unquoted(body: &str) -> Cow<'_, str> {
    if body.matches('"').count() < 2 {
        return Cow::Borrowed(body);
    }
    let mut parts = body.split('"');
    let mut out = parts.next().unwrap_or("").to_owned();
    while let Some(held) = parts.next() {
        out.push('"');
        match parts.next() {
            Some(after) => {
                out.push('"');
                out.push_str(after);
            }
            None => out.push_str(held),
        }
    }
    Cow::Owned(out)
}

/// Whether one line reads as a statement of some programming language.
fn codelike(body: &str) -> bool {
    let bytes = body.as_bytes();
    let last = bytes.last().copied().unwrap_or(0);
    if matches!(last, b'{' | b'}' | b';' | b'(' | b'[' | b'\\')
        || matches!(body, ")" | "]" | ")," | "],")
    {
        return true;
    }
    let operator = [
        " = ", ":=", "==", "->", "=>", "::", "&&", "||", "+=", "!=", " <- ", " |> ",
    ]
    .iter()
    .any(|sign| body.contains(sign));
    let call = body.match_indices('(').any(|(at, _)| {
        at.checked_sub(1)
            .and_then(|before| bytes.get(before))
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    });
    // `(say x)`: a form, not an aside.
    let form = body.strip_prefix('(').is_some_and(|rest| {
        rest.starts_with(|c: char| c.is_alphabetic()) && !body.ends_with(['.', ','])
    });
    if form && (body.ends_with(')') || body.matches('(').count() > 1) {
        return true;
    }
    let word = first_word(body);
    let keyword = kind_of(word).is_some()
        || listed(
            "if else elif end begin return import use require include for while do then loop match",
            word,
        );
    operator
        || call
        || (keyword && !body.ends_with(['.', ',']) && body.split_whitespace().count() <= 6)
}

const FUNCTIONS: &str = "function func fun fn def define defn defun proc procedure sub subroutine method routine macro \
    task rule action handler hook operation op predicate theorem lemma test command query mutation event \
    entrypoint kernel word flow job step stage target recipe";
const TYPES: &str = "class struct structure record union interface trait protocol type data newtype object entity message \
    contract component actor service schema model table widget template concept signature variant typedef \
    typealias enum enumeration role mixin resource circuit";
const MODULES: &str = "module namespace package library program scope app application agent machine workflow pipeline";
const VALUES: &str = "const let var val constant static global param parameter field property attribute input output \
    signal port state local";

fn kind_of(word: &str) -> Option<SymbolKind> {
    let lower = word.to_ascii_lowercase();
    // `Class Foo` and `CLASS FOO` are declarations; `cLass` is not.
    let written = word == lower
        || word == word.to_ascii_uppercase()
        || word.get(1..).is_some_and(|rest| lower.ends_with(rest));
    if !written || word.is_empty() {
        return None;
    }
    let word = lower.as_str();
    // `defn-`, `defp`, `defmodule`, `deftest`: `def` and what it defines.
    if let Some(what) = word
        .strip_prefix("def")
        .filter(|_| !listed(FUNCTIONS, word))
    {
        let ends = |list: &str| {
            list.split(' ')
                .any(|end| what.trim_end_matches('*').ends_with(end))
        };
        return Some(if ends("macro macrop syntax") {
            SymbolKind::Macro
        } else if ends("test") {
            SymbolKind::Test
        } else if ends("module package system") {
            SymbolKind::Module
        } else if ends("var custom const constant parameter once face group global") {
            SymbolKind::Variable
        } else if ends("protocol interface behaviour") {
            SymbolKind::Interface
        } else if ends("struct record class type exception") {
            SymbolKind::Class
        } else if ends("impl") {
            SymbolKind::Impl
        } else if matches!(what, "" | "n" | "n-" | "p" | "un" | "un*")
            || ends("subst routine method generic alias delegate guard guardp")
        {
            SymbolKind::Function
        } else {
            return None;
        });
    }
    Some(if word == "test" {
        SymbolKind::Test
    } else if word == "macro" {
        SymbolKind::Macro
    } else if word == "enum" || word == "enumeration" {
        SymbolKind::Enum
    } else if listed("interface trait protocol", word) {
        SymbolKind::Interface
    } else if listed("struct structure record union message table", word) {
        SymbolKind::Struct
    } else if listed("impl extension extend instance", word) {
        SymbolKind::Impl
    } else if listed(FUNCTIONS, word) {
        SymbolKind::Function
    } else if listed(TYPES, word) {
        SymbolKind::Class
    } else if listed(MODULES, word) {
        SymbolKind::Module
    } else if listed("const constant", word) {
        SymbolKind::Const
    } else if listed(VALUES, word) {
        SymbolKind::Variable
    } else {
        return None;
    })
}

/// Whether `word` right before a name declares it.
pub(super) fn declaring(word: &str) -> bool {
    kind_of(word).is_some()
}

/// What follows a name that may be declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Follow {
    /// A parameter list and then a body.
    Function,
    /// A parameter list alone.
    Parameters,
    /// `{`, `is`, `do`, `begin`, or lines indented under it.
    Body,
    Value,
    Nothing,
}

struct Guess {
    index: usize,
    start: usize,
    word: (usize, usize),
    name: (usize, usize),
    follow: Follow,
}

const FORM: super::Form = super::def("", SymbolKind::Function);

/// Declarations of a language nobody listed.
///
/// A line declares something when a word many languages declare with leads a
/// name and what follows fits; when it is `name(args)` with a body; or when
/// it opens like several others in the file: `widget Clock {`, `widget Tray
/// {`.
pub(super) fn recognise(spec: &Spec, source: &Source<'_>) -> Vec<Found> {
    let mut found = Vec::new();
    let mut unknown: HashMap<&str, Vec<Guess>> = HashMap::new();
    let mut leads: HashMap<&str, usize> = HashMap::new();
    for (index, line) in source.lines.iter().enumerate() {
        let argument = matches!(line.inside, b'(' | b'[') && spec.shape != Shape::Parens;
        if line.is_blank() || argument || found.len() >= MAX_SYMBOLS {
            continue;
        }
        let lead = super::outline::Lead::read(spec, source, line.body, line.end);
        let opens = usize::from(spec.shape == Shape::Parens && source.byte(lead.at()) == b'(');
        let at = source.skip_blank(lead.at() + opens);
        let word = match spec.shape {
            // `define-record-type` and `defn-` are one word.
            Shape::Parens => pattern::name_end(spec, source, at, line.end)
                .map_or("", |end| source.slice(at, end)),
            _ => source.word(at),
        };
        if word.is_empty() {
            continue;
        }
        if line.indent == 0 {
            *leads.entry(word).or_insert(0) += 1;
        }
        if let Some(guess) = guess(spec, source, index, at, word) {
            if let Some(kind) = kind_of(word) {
                let quoted = source.slice(guess.name.0, guess.name.1).trim().is_empty();
                if fits(kind, guess.follow) || quoted && guess.follow == Follow::Body {
                    // `let area = (r) => {` names a function.
                    let value = matches!(kind, SymbolKind::Const | SymbolKind::Variable);
                    let function = value
                        .then(|| bare_function(spec, source, index, guess.name.0))
                        .flatten();
                    found.push(
                        function.unwrap_or_else(|| declare(spec, source, &guess, kind, &lead)),
                    );
                    continue;
                }
            }
            let strong = matches!(guess.follow, Follow::Function | Follow::Body);
            if strong && line.indent == 0 && !runs(word, source, at) {
                unknown.entry(word).or_default().push(guess);
                continue;
            }
        }
        if let Some(one) = bare_function(spec, source, index, at) {
            found.push(one);
        } else if let Some(one) = flow::typed_function(
            spec,
            source,
            super::outline::Statement {
                line: index,
                start: line.body,
                end: line.end,
            },
            &lead,
        )
        // `read: async func(..)` types a value.
        .filter(|one| one.name != "func")
        {
            found.push(one);
        }
    }
    for (word, guesses) in unknown {
        let names: HashSet<&str> = guesses
            .iter()
            .map(|guess| source.slice(guess.name.0, guess.name.1))
            .collect();
        let all = leads.get(word).copied().unwrap_or(usize::MAX);
        if found.len() + guesses.len() > MAX_SYMBOLS {
            continue;
        }
        let repeated = names.len() > 1 && guesses.len() * 10 >= all * 7;
        for guess in &guesses {
            if !repeated && !titled(source, guess) {
                continue;
            }
            let kind = if guess.follow == Follow::Function {
                SymbolKind::Function
            } else {
                SymbolKind::Class
            };
            let lead = super::outline::Lead::read(spec, source, guess.start, guess.word.0);
            found.push(declare(spec, source, guess, kind, &lead));
        }
    }
    found
}

/// Words that open a block of statements and may stand before a capital.
const CONTROL: &str = "do loop repeat forever always initial parallel sync synchronized atomic critical unsafe \
    default otherwise fallthrough after before select receive guard defer autoreleasepool finally ensure rescue";

/// `shape Capsule {`: one block with a capitalised name says it declares
/// something, whatever the word before the name is.
fn titled(source: &Source<'_>, guess: &Guess) -> bool {
    let line = &source.lines[guess.index];
    let word = source.slice(guess.word.0, guess.word.1);
    let name = source.slice(guess.name.0, guess.name.1);
    let block = source.slice(guess.name.1, line.end).trim() == "{";
    block
        && name.starts_with(char::is_uppercase)
        && name.contains(char::is_lowercase)
        && word.len() > 2
        && word.chars().all(|c| c.is_ascii_lowercase() || c == '_')
        && !listed(CONTROL, word)
}

fn fits(kind: SymbolKind, follow: Follow) -> bool {
    match kind {
        SymbolKind::Const | SymbolKind::Variable => {
            matches!(follow, Follow::Value | Follow::Body)
        }
        SymbolKind::Module => follow != Follow::Parameters,
        SymbolKind::Function | SymbolKind::Macro | SymbolKind::Test => follow != Follow::Nothing,
        _ => matches!(follow, Follow::Body | Follow::Value | Follow::Function),
    }
}

/// `word name` and what follows, at the start of a statement.
fn guess(spec: &Spec, source: &Source<'_>, index: usize, at: usize, word: &str) -> Option<Guess> {
    let line = &source.lines[index];
    let after = at + word.len();
    let from = source.skip_blank(after);
    if from == after {
        return None;
    }
    // Lisps wrap the name with its parameters: `(define (area r)`.
    let lisp = spec.shape == Shape::Parens;
    let from = from + usize::from(lisp && source.byte(from) == b'(');
    let known = kind_of(word).is_some();
    // `func (q *Queue) push(x)`, `proc ::a::b`, `resource "kind" "name"`.
    let forms = ["@.", "~:: @.", "() @. (", "@\" @\"", "@\""];
    let forms = if known { &forms[..] } else { &forms[..1] };
    let mut found = forms
        .iter()
        .find_map(|form| pattern::find(form, spec, source, from, line.end))
        .or_else(|| pattern::find("@\"", spec, source, from, line.end))?;
    if known && !lisp {
        // `function show-usage {` and `def ready?(x)`.
        while source.byte(found.name.1) == b'-' && !source.word(found.name.1 + 1).is_empty() {
            found.name.1 += 1 + source.word(found.name.1 + 1).len();
        }
        found.name.1 += usize::from(matches!(source.byte(found.name.1), b'?' | b'!'));
        found.end = found.end.max(found.name.1);
    }
    let name = source.slice(found.name.0, found.name.1);
    let word = if known {
        flow::is_word(spec, "def", name)
    } else {
        flow::is_reserved(spec, name)
    };
    if word {
        return None;
    }
    Some(Guess {
        index,
        start: line.body,
        word: (at, after),
        name: found.name,
        follow: if spec.shape == Shape::Parens {
            Follow::Function
        } else {
            follow(spec, source, index, found.end)
        },
    })
}

fn follow(spec: &Spec, source: &Source<'_>, index: usize, at: usize) -> Follow {
    let line = &source.lines[index];
    let mut at = source.skip_blank(at);
    if matches!(source.byte(at), b'<' | b'[')
        && let Some(found) = pattern::find("~<> ~[]", spec, source, at, line.end)
    {
        at = source.skip_blank(found.end);
    }
    let parameters = source.byte(at) == b'(';
    if parameters {
        let Some(close) = source.close_of(at) else {
            return Follow::Nothing;
        };
        at = source.skip_blank(close + 1);
    }
    let last = source.line_at(at);
    let last = if at > line.end { last } else { index };
    let end = source.lines[last].end;
    let rest = source.slice(at, end);
    let deeper = source
        .next_line(last)
        .map(|next| source.lines[next])
        .is_some_and(|next| next.indent > line.indent || source.byte(next.body) == b'{');
    let word = first_word(rest);
    // `static struct clk main_clk = {` sets a value of that type.
    let (header, _) = rest.split_once('{').unwrap_or((rest, ""));
    if !parameters && header.contains('=') && !rest.starts_with(['=', ':', '<']) {
        return Follow::Nothing;
    }
    let block = rest.contains('{')
        || listed(
            "is do begin where then extends implements with of for inherits",
            word,
        )
        || rest.ends_with([':', '=']) && deeper;
    let body = block || deeper;
    let value = !parameters && (rest.starts_with('=') || rest.starts_with(':'));
    match (parameters, body) {
        (true, true) => Follow::Function,
        (true, false) if rest.starts_with(['=', '-', ':']) => Follow::Function,
        (true, false) => Follow::Parameters,
        (false, _) if value && !block => Follow::Value,
        // Words between a name and its body are a sentence, not a header.
        (false, true) if block || rest.is_empty() => Follow::Body,
        _ => Follow::Nothing,
    }
}

/// Words that lead a statement in one language and name a function in
/// another: `open "a"` and `my ($x) = @_` run, `open(path) {` declares.
const LEADING: &str = "my our local set val var let use open source load";

/// Whether the `word` at `at`, first on its line, runs something rather than
/// declares it.
fn runs(word: &str, source: &Source<'_>, at: usize) -> bool {
    let called = source.byte(at + word.len()) == b'(' && !matches!(word, "my" | "our");
    flow::is_statement(word) || !called && listed(LEADING, word)
}

/// `name(args) {`, `name := func(args)`, `name = function(args)` and
/// `name = (args) => ...`.
fn bare_function(spec: &Spec, source: &Source<'_>, index: usize, at: usize) -> Option<Found> {
    let line = &source.lines[index];
    let assigned = [
        "@. :=|=|: function|func|fn|fun|proc|lambda|macro",
        "@. :=|= () =>|->",
        "@. () {",
        "@. () : <eol>",
        "@. () =>|->|do|=",
    ];
    if runs(source.word(at), source, at) || line.indent > 0 && line.inside == 0 {
        return None;
    }
    let found = assigned
        .iter()
        .find_map(|form| pattern::find(form, spec, source, at, line.end))?;
    // `Prop("name") {` passes a value; parameters are names. `Err(e) =>` is
    // an arm of a match.
    let open = source.skip_blank(found.name.1);
    // `f = fn;` gives a value that is there already.
    if source.slice(found.end, line.end).trim() == ";" {
        return None;
    }
    if source.byte(open) == b'(' {
        let arrow = source.slice(found.end.saturating_sub(2), found.end);
        if matches!(arrow, "=>" | "->")
            && source
                .slice(found.name.0, found.name.1)
                .starts_with(char::is_uppercase)
        {
            return None;
        }
        let first = source.byte(source.skip_blank(open + 1));
        let close = source.close_of(open).unwrap_or(open);
        let given = source.raw_slice(open, close);
        if b"\"'.".contains(&first)
            || first.is_ascii_digit()
            || given.contains('"') && !given.contains('=')
        {
            return None;
        }
    }
    let guess = Guess {
        index,
        start: line.body,
        word: (at, at),
        name: found.name,
        follow: Follow::Function,
    };
    let lead = super::outline::Lead::read(spec, source, line.body, at);
    let name = source.slice(found.name.0, found.name.1);
    (!flow::is_reserved(spec, name))
        .then(|| declare(spec, source, &guess, SymbolKind::Function, &lead))
}

fn declare(
    spec: &Spec,
    source: &Source<'_>,
    guess: &Guess,
    kind: SymbolKind,
    lead: &super::outline::Lead,
) -> Found {
    let (from, to) = guess.name;
    let masked = source.slice(from, to);
    let quoted = masked.trim().is_empty();
    let name = if quoted {
        source.raw_slice(from, to).trim()
    } else {
        masked
    };
    let value = matches!(kind, SymbolKind::Const | SymbolKind::Variable);
    let line = super::one("", kind);
    let extent = body::extent(
        spec,
        source,
        &body::Declared {
            form: if value { &line } else { &FORM },
            line: guess.index,
            start: guess.start,
            after: to + usize::from(quoted),
            name,
        },
    );
    let mut one = Found::new(name, kind, guess.start, extent.header, extent.end);
    one.exported &= !lead.private;
    one
}
