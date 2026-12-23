//! Reading a file whose name says nothing, or not enough.
//!
//! In order: a `#!` line or an editor's mode line names the language; a
//! shared ending (`.m`, `.v`, `.pl`) is settled by words only one of its
//! languages uses; and text no row claims is read by a spec guessed from its
//! own shape, once it has shown that it is code and not prose or records.
use super::{
    Grammar, LOOKUP, Shape, Spec, body, by_tag, flow, listed,
    outline::Found,
    pattern,
    source::{Source, first_word},
    trait_of,
};
use crate::index::extract::{
    MAX_SYMBOLS, SymbolKind, char_prefix,
    lex::{LexSpec, feature},
};
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

/// Text read to judge a file.
const SAMPLE: usize = 64 * 1024;

/// A language named by another name than its tag.
const ALIASES: &[(&str, &str)] = &[
    ("sh", "shell"),
    ("bash", "shell"),
    ("zsh", "shell"),
    ("dash", "shell"),
    ("ksh", "shell"),
    ("ash", "shell"),
    ("bats", "shell"),
    ("node", "javascript"),
    ("nodejs", "javascript"),
    ("js", "javascript"),
    ("bun", "typescript"),
    ("deno", "typescript"),
    ("tsx", "typescript"),
    ("ts-node", "typescript"),
    ("c++", "cpp"),
    ("cs", "csharp"),
    ("objc", "objective-c"),
    ("elisp", "emacs-lisp"),
    ("lisp", "common-lisp"),
    ("make", "makefile"),
    ("tf", "terraform"),
    ("ir", "r"),
    ("systemverilog", "verilog"),
    ("dosbatch", "batch"),
    ("ps1", "powershell"),
];

/// The grammar a language name stands for: a tag, an alias or an interpreter.
pub(super) fn named(name: &str) -> Option<Grammar> {
    let name = name.to_ascii_lowercase();
    // `python3.12` and `lua5.4` run the language without the number.
    let bare = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    [name.as_str(), bare].into_iter().find_map(|name| {
        let name = ALIASES
            .iter()
            .find(|(alias, _)| *alias == name)
            .map_or(name, |(_, tag)| *tag);
        Grammar::built_in(name)
            .or_else(|| by_tag(name).map(Grammar::Listed))
            .or_else(|| LOOKUP.run.get(name).copied().map(Grammar::Listed))
    })
}

/// The language a file names itself, in its first or last lines.
pub(super) fn declared(text: &str) -> Option<Grammar> {
    let first = text.lines().next().unwrap_or("");
    if let Some(command) = first.strip_prefix("#!") {
        let mut words = command
            .split_whitespace()
            .map(|word| word.rsplit(['/', '\\']).next().unwrap_or(word))
            .skip_while(|word| *word == "env" || word.starts_with('-') || word.contains('='));
        if let Some(found) = words.next().and_then(named) {
            return Some(found);
        }
    }
    let head = char_prefix(text, 1024);
    if let Some(found) = head.lines().take(3).find_map(mode_line) {
        return Some(found);
    }
    let body = head.trim_start();
    let by_opening = [
        ("<?php", "php"),
        ("<?xml", "xml"),
        ("<!DOCTYPE html", "html"),
        ("<!doctype html", "html"),
        ("<html", "html"),
        ("FROM ", "dockerfile"),
    ];
    if let Some((_, tag)) = by_opening.iter().find(|(open, _)| body.starts_with(open))
        && (*tag != "dockerfile" || text.contains("\nRUN "))
    {
        return named(tag);
    }
    let object = body.starts_with('{') && body.contains("\":");
    let array = body.starts_with('[') && body.contains("{\"");
    (object || array).then_some(Grammar::Json)
}

/// `-*- mode: ruby -*-`, `-*- python -*-` and `vim: set ft=perl:`.
fn mode_line(line: &str) -> Option<Grammar> {
    if let Some((_, rest)) = line.split_once("-*-") {
        let inner = rest.split("-*-").next()?.trim();
        let mode = inner
            .split(';')
            .find_map(|part| part.trim().strip_prefix("mode:"))
            .unwrap_or(inner);
        return named(mode.trim());
    }
    let (_, rest) = line.split_once("vim:").or_else(|| line.split_once("vi:"))?;
    let kind = rest.split([' ', ':']).find_map(|part| {
        part.strip_prefix("ft=")
            .or_else(|| part.strip_prefix("filetype="))
    })?;
    named(kind)
}

/// Words that give a shared ending to another of its languages: the ending,
/// text of which any one must be there, text that rules it out, and the
/// language. The first row that fits wins.
type Sign = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    &'static str,
);

const SIGNS: &[Sign] = &[
    (
        "h",
        &["\n@interface ", "\n@protocol ", "\n@implementation "],
        &[],
        "objective-c",
    ),
    ("ts", &["<!DOCTYPE TS"], &[], "xml"),
    ("m", &["\n:- module", "\n:- interface"], &[], "prolog"),
    (
        "m",
        &[
            "\nfunction ",
            "function ",
            "\n%",
            "%",
            "\nend\n",
            "\nclassdef ",
        ],
        &[
            "@interface",
            "@implementation",
            "#import",
            "#include",
            "@protocol",
            "/*",
        ],
        "matlab",
    ),
    (
        "pl",
        &["\n:- ", ":- ", " :-\n"],
        &["use strict", "\nsub ", "my $", "#!/"],
        "prolog",
    ),
    ("t", &["{%", "{{"], &["use ", "ok("], "jinja"),
    (
        "v",
        &[
            "\nRequire Import",
            "Require Import",
            "\nTheorem ",
            "\nLemma ",
            "\nDefinition ",
            "\nInductive ",
        ],
        &["endmodule"],
        "coq",
    ),
    (
        "v",
        &["\nfn ", "fn main", "\npub fn ", "\nmodule main\n"],
        &["endmodule"],
        "vlang",
    ),
    (
        "fs",
        &["#version", "gl_FragColor", "gl_Position", "void main("],
        &[],
        "glsl",
    ),
    ("vs", &[";"], &["void", "#version", "gl_"], "text"),
    (
        "cl",
        &["__kernel", "kernel void", "__global", "#pragma OPENCL"],
        &[],
        "opencl",
    ),
    (
        "cls",
        &["\\ProvidesClass", "\\LoadClass", "\\NeedsTeXFormat"],
        &[],
        "latex",
    ),
    (
        "cls",
        &["{"],
        &["Attribute VB_", "End Sub", "VERSION 1.0"],
        "apex",
    ),
    ("inc", &["<?"], &[], "php"),
    (
        "inc",
        &["#define", "#ifdef", "#include", "/*", ");\n"],
        &[],
        "c",
    ),
    ("inc", &["procedure ", "begin\n"], &[], "pascal"),
    ("inc", &[""], &[], "assembly"),
    (
        "pp",
        &["=>", "\nclass ", "\nnode ", "\ninclude "],
        &["\nbegin", "\nunit ", "\nprogram ", "\nuses "],
        "puppet",
    ),
    (
        "d",
        &[".o:", ".o :", ".rlib:", ".rmeta:", ".d:"],
        &["import ", "module "],
        "text",
    ),
    ("config", &["="], &["<"], "ini"),
    ("s", &[""], &[], "assembly"),
    (
        "sc",
        &["\\", "SynthDef"],
        &["import ", "object ", "class ", "def "],
        "code",
    ),
    ("res", &["[gd_resource"], &[], "ini"),
    ("props", &["="], &["<"], "ini"),
    ("theme", &["{"], &["\n["], "text"),
    (
        "as",
        &["\n    mov", "\n\tmov", "SECTION"],
        &["class ", "function "],
        "assembly",
    ),
    ("html", &["{%"], &["<script"], "jinja"),
];

/// Settle an ending several languages share by what the text holds.
pub(super) fn settle(path: &str, known: Grammar, text: &str) -> Grammar {
    let Some((_, ext)) = path.rsplit_once('.') else {
        return known;
    };
    if ext.contains('/') || !SIGNS.iter().any(|sign| sign.0.eq_ignore_ascii_case(ext)) {
        return known;
    }
    let head = char_prefix(text, SAMPLE);
    let holds = |signs: &[&str]| signs.iter().any(|sign| head.contains(sign));
    let found = SIGNS
        .iter()
        .find(|(end, any, never, _)| end.eq_ignore_ascii_case(ext) && holds(any) && !holds(never));
    match found {
        Some((.., "text")) => Grammar::Text,
        Some((.., tag)) => named(tag).unwrap_or(known),
        None => known,
    }
}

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
    Spec {
        tag: "code",
        lex: LexSpec {
            line,
            blocks,
            quotes,
            features: feature::HASH_AFTER_SPACE | feature::TRIPLE | character,
            ..LexSpec::PLAIN
        },
        name_chars: if shape == Shape::Parens {
            "-?!*+/<>="
        } else {
            ""
        },
        shape,
        mods: "pub public private protected export static async abstract final override open internal inline \
            extern external sealed partial virtual local global shared pure unsafe default",
        traits: trait_of::LEARNED
            | trait_of::DECORATORS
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
    paired: usize,
    odd: usize,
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

impl Look {
    fn read(text: &str) -> Self {
        let mut look = Self::default();
        let mut columns = 0;
        for line in text.lines() {
            let body = line.trim();
            if body.is_empty() {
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
            look.line(line, body, &mut columns);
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
        let sentence = words.len() >= 6 && plain * 10 >= words.len() * 7;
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
        }
        match body.matches('\'').count() {
            0 => {}
            n if n % 2 == 0 => self.paired += 1,
            _ => self.odd += 1,
        }
    }

    fn is_code(&self) -> bool {
        self.code * 100 >= self.lines * 34
            && self.prose * 100 <= self.lines * 22
            && self.records * 100 <= self.lines * 40
            && self.braces + self.ends + self.parens + self.code >= 2.min(self.lines)
    }

    fn shape(&self) -> usize {
        if self.parens * 100 >= self.margin * 40 && self.parens > 1 {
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
    contract component actor service schema model table view widget template concept signature variant typedef \
    typealias enum enumeration role mixin resource circuit";
const MODULES: &str = "module namespace package library unit program scope app application agent machine workflow pipeline";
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
        let word = source.word(at);
        if word.is_empty() {
            continue;
        }
        if line.indent == 0 {
            *leads.entry(word).or_insert(0) += 1;
        }
        if let Some(guess) = guess(spec, source, index, at, word) {
            if let Some(kind) = kind_of(word) {
                if fits(kind, guess.follow) {
                    found.push(declare(spec, source, &guess, kind, &lead));
                }
                continue;
            }
            let strong = matches!(guess.follow, Follow::Function | Follow::Body);
            if strong && line.indent == 0 && !flow::is_statement(word) {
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
        ) {
            found.push(one);
        }
    }
    for (word, guesses) in unknown {
        let names: HashSet<&str> = guesses
            .iter()
            .map(|guess| source.slice(guess.name.0, guess.name.1))
            .collect();
        let all = leads.get(word).copied().unwrap_or(usize::MAX);
        if names.len() < 2
            || guesses.len() * 10 < all * 7
            || found.len() + guesses.len() > MAX_SYMBOLS
        {
            continue;
        }
        for guess in &guesses {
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

fn fits(kind: SymbolKind, follow: Follow) -> bool {
    match kind {
        SymbolKind::Const | SymbolKind::Variable => follow == Follow::Value,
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
    let from = from + usize::from(spec.shape == Shape::Parens && source.byte(from) == b'(');
    let found = pattern::find("@.", spec, source, from, line.end)
        .or_else(|| pattern::find("@\"", spec, source, from, line.end))?;
    let name = source.slice(found.name.0, found.name.1);
    if flow::is_reserved(spec, name) {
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
    if flow::is_statement(source.word(at)) || line.indent > 0 && line.inside == 0 {
        return None;
    }
    let found = assigned
        .iter()
        .find_map(|form| pattern::find(form, spec, source, at, line.end))?;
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
