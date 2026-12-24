//! Which language a file is written in, when its path does not say.
//!
//! A `#!` line or an editor's mode line names it; a shared ending (`.m`,
//! `.v`, `.pl`) is settled by words only one of its languages uses.
use super::{Grammar, LOOKUP, by_tag, learn};
use crate::index::extract::char_prefix;

/// Text read to judge a file.
pub(super) const SAMPLE: usize = 64 * 1024;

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
    ("jsx", "javascript"),
    ("ts", "typescript"),
    ("rs", "rust"),
    ("py", "python"),
    ("golang", "go"),
    ("kt", "kotlin"),
    ("rb", "ruby"),
    ("md", "markdown"),
    ("yml", "yaml"),
    ("docker", "dockerfile"),
    ("c#", "csharp"),
    ("f#", "fsharp"),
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
pub(crate) fn named(name: &str) -> Option<Grammar> {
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
    // What zsh looks for in a completion or a function file.
    if first.starts_with("#compdef") || first.starts_with("#autoload") {
        return Some(Grammar::Shell);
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
/// language, `code` for one without a row. The first row that fits wins.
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
    (
        "pro",
        &["SOURCES", "TEMPLATE", "CONFIG", "QT "],
        &[":-"],
        "ini",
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
        "code",
    ),
    (
        "v",
        &["\nfn ", "fn main", "\npub fn ", "\nmodule main\n"],
        &["endmodule"],
        "code",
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
        "code",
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
        &["=>", "\nclass ", "\nnode ", "\ninclude ", "\ndefine "],
        &["\nbegin", "\nunit ", "\nprogram ", "\nuses "],
        "code",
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

/// The ending of `path`, when several languages share it.
pub(super) fn shared(path: &str) -> Option<&str> {
    let (_, ext) = path.rsplit_once('.')?;
    let known = |sign: &(&str, _, _, _)| sign.0.eq_ignore_ascii_case(ext);
    (!ext.contains('/') && SIGNS.iter().any(known)).then_some(ext)
}

/// Settle an ending several languages share by what the text holds.
pub(super) fn settle(path: &str, known: Grammar, text: &str) -> Grammar {
    let Some(ext) = shared(path) else {
        return known;
    };
    // A sign that opens a line may stand on the first one.
    let head = format!("\n{}", char_prefix(text, SAMPLE));
    let holds = |signs: &[&str]| signs.iter().any(|sign| head.contains(sign));
    let found = SIGNS
        .iter()
        .find(|(end, any, never, _)| end.eq_ignore_ascii_case(ext) && holds(any) && !holds(never));
    match found {
        Some((.., "text")) => Grammar::Text,
        Some((.., "code")) => learn::learned(text).map_or(Grammar::Text, Grammar::Listed),
        Some((.., tag)) => named(tag).unwrap_or(known),
        None => known,
    }
}
