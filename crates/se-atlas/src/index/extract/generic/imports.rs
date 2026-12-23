//! Imports of the listed languages, read by the same patterns as their
//! declarations, and the modules code names outright without importing them.
use super::{Grammar, Spec, embed, pattern, source::Source, trait_of};
use std::collections::HashSet;

/// Import lines looked at, whatever they hold.
const MAX_SPELLINGS: usize = 1024;

/// Longest path looked for in running code.
const MAX_PATH: usize = 512;

/// Imports read from one line.
const MAX_PER_LINE: usize = 32;

/// Every import of `text`, as written, each once.
pub(crate) fn spellings(spec: &Spec, text: &str, masked: &str) -> Vec<String> {
    let mut out = Spellings::default();
    let source = Source::new(text, masked);
    for pattern in spec.imports {
        if *pattern == "./" {
            relative_paths(masked, &mut out);
        }
    }
    if !spec.imports.is_empty() {
        for index in 0..source.lines.len() {
            if out.list.len() >= MAX_SPELLINGS {
                break;
            }
            line(spec, &source, index, &mut out);
        }
    }
    if spec.is(trait_of::NAMES_MODULES) {
        named_modules(spec, masked, &mut out);
    }
    out.list
}

#[derive(Default)]
struct Spellings {
    list: Vec<String>,
    seen: HashSet<String>,
}

impl Spellings {
    fn add(&mut self, spelling: &str) {
        let spelling = spelling.trim().trim_matches(['"', '\'', '`']);
        let real = !spelling.is_empty() && spelling.len() <= 512 && !spelling.contains(['\n', '*']);
        if real && !self.seen.contains(spelling) {
            self.seen.insert(spelling.to_owned());
            self.list.push(spelling.to_owned());
        }
    }
}

/// Whether one line, as written and masked, imports something.
pub(crate) fn is_import(spec: &Spec, raw: &str, code: &str) -> bool {
    let mut found = Spellings::default();
    line(spec, &Source::new(raw, code), 0, &mut found);
    !found.list.is_empty()
}

fn line(spec: &Spec, source: &Source<'_>, index: usize, out: &mut Spellings) {
    let Some(line) = source.lines.get(index).filter(|line| !line.is_blank()) else {
        return;
    };
    for pattern in spec.imports {
        if *pattern == "./" || !may_match(pattern, spec, source.slice(line.body, line.end)) {
            continue;
        }
        let Some(found) = pattern::find(pattern, spec, source, line.body, line.end) else {
            continue;
        };
        if found.name == (0, 0) {
            return;
        }
        let mut found = found;
        for _ in 0..MAX_PER_LINE {
            let from = found.owner.map_or(found.name.0, |owner| owner.0);
            let spelling = source.raw_slice(from, found.name.1);
            members(source, spelling, found.end, line.end, out);
            // `(:require [a :as x] [b :as y])`.
            let more = pattern::find(pattern, spec, source, found.end, line.end);
            match more.filter(|more| pattern.starts_with("... ") && more.end > found.end) {
                Some(more) => found = more,
                None => break,
            }
        }
        if pattern.ends_with("~,") {
            list(source, found.end, out);
        }
        return;
    }
}

/// A pattern led by `...` is tried at every word of a line, so the line must
/// hold its first word at all.
fn may_match(pattern: &str, spec: &Spec, text: &str) -> bool {
    let Some(rest) = pattern.strip_prefix("... ") else {
        return true;
    };
    let word = rest
        .split(' ')
        .find(|token| !token.starts_with(['~', '@']))
        .unwrap_or("");
    word.split('|').any(|word| {
        if spec.is(trait_of::FOLDS_CASE) {
            text.to_ascii_lowercase().contains(word)
        } else {
            text.contains(word)
        }
    })
}

/// `A.{B, C}` and `A\{B, C}` import each member; anything else itself.
fn members(source: &Source<'_>, spelling: &str, at: usize, limit: usize, out: &mut Spellings) {
    let rest = source.slice(at, limit);
    let brace = [".{", "\\{", "::{", ".["]
        .iter()
        .find(|open| rest.starts_with(**open));
    let Some(open) = brace else {
        out.add(spelling);
        return;
    };
    let from = at + open.len();
    let Some(close) = source.close_of(from - 1) else {
        return;
    };
    let separator = &open[..open.len() - 1];
    for member in source.slice(from, close).split(',').take(MAX_SPELLINGS) {
        let member = member.trim();
        let name = member.split([' ', '=', '{']).next().unwrap_or("");
        match name {
            "" => {}
            "self" | "_" | "*" => out.add(spelling),
            name => out.add(&format!("{spelling}{separator}{name}")),
        }
    }
}

/// The rest of `uses A, B, C;`, which may run over lines.
fn list(source: &Source<'_>, mut at: usize, out: &mut Spellings) {
    let stop = (at + 4096).min(source.masked.len());
    let text = source.slice(at, stop);
    let end = text
        .find(';')
        .map_or(text.find('\n').unwrap_or(text.len()), |end| end);
    let text = &text[..end];
    at += text.len();
    let _ = at;
    if text.trim_start().starts_with(':') {
        return;
    }
    for item in text.split(',') {
        let name = item.split_whitespace().next().unwrap_or("");
        let plain = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | '/' | '-'));
        if plain {
            out.add(name);
        }
    }
}

/// `./x.nix` and `../lib/y` wherever they stand.
fn relative_paths(masked: &str, out: &mut Spellings) {
    for (at, _) in masked.match_indices("./") {
        let start = at - usize::from(masked[..at].ends_with('.'));
        let bounded = masked[..start]
            .chars()
            .next_back()
            .is_none_or(|c| c.is_whitespace() || "([{=,:".contains(c));
        if !bounded || out.list.len() >= MAX_SPELLINGS {
            continue;
        }
        let rest = crate::index::extract::char_prefix(&masked[start..], MAX_PATH);
        let end = rest.find(|c: char| c.is_whitespace() || ";,()[]{}\"'".contains(c));
        if let Some(end) = end.or(Some(rest.len()).filter(|len| *len < MAX_PATH)) {
            out.add(rest[..end].trim_end_matches('/'));
        }
    }
}

/// Modules named where they are used, such as `Billing.Invoice.total(x)`,
/// `Foo::Bar->new` and `billing:total(X)`. Only spellings a file of the
/// repository answers to become links, so a library's name costs nothing.
fn named_modules(spec: &Spec, masked: &str, out: &mut Spellings) {
    let bytes = masked.as_bytes();
    let erlang = spec.tag == "erlang";
    let part = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut at = 0;
    while at < bytes.len() && out.list.len() < MAX_SPELLINGS {
        let starts = part(bytes[at])
            && !(at > 0 && (part(bytes[at - 1]) || b".:$@>".contains(&bytes[at - 1])));
        if !starts {
            at += 1;
            continue;
        }
        let from = at;
        let mut parts = 0;
        let mut end = at;
        loop {
            let len = bytes[at..].iter().take_while(|b| part(**b)).count();
            let leads = bytes.get(at).is_some_and(|b| {
                if erlang {
                    b.is_ascii_lowercase()
                } else {
                    b.is_ascii_uppercase()
                }
            });
            if len == 0 || !leads {
                break;
            }
            at += len;
            end = at;
            parts += 1;
            let next = &masked[at..];
            let step = if erlang {
                break;
            } else if next.starts_with("::") {
                2
            } else {
                usize::from(next.starts_with(['.', '\\']))
            };
            if step == 0 {
                break;
            }
            at += step;
        }
        let used = if erlang {
            parts == 1
                && bytes.get(end) == Some(&b':')
                && bytes.get(end + 1).is_some_and(u8::is_ascii_lowercase)
        } else {
            let after = &masked[end..];
            let member = after.starts_with(['.', '('])
                || after.starts_with("::")
                || after.starts_with("->")
                || after.starts_with(" ");
            parts >= spec_parts(spec) && member
        };
        if used {
            out.add(&masked[from..end]);
        }
        at = at.max(end).max(from + 1);
        at += bytes[at.min(bytes.len())..]
            .iter()
            .take_while(|b| part(**b))
            .count();
    }
}

/// Parts a module's name needs to be told from any other capitalised word.
fn spec_parts(spec: &Spec) -> usize {
    if matches!(spec.tag, "ruby" | "ocaml") {
        1
    } else {
        2
    }
}

/// Files a script runs in place, `source lib/a.sh` and `. ./b.sh`, or a
/// makefile includes, by the words each uses for it.
pub(crate) fn sourced(text: &str, masked: &str, words: &str) -> Vec<String> {
    let mut out = Spellings::default();
    for (raw, code) in text.lines().zip(masked.lines()) {
        let code = code.trim_start();
        let word = code.split_whitespace().next().unwrap_or("");
        if !super::listed(words, word) || out.list.len() >= MAX_SPELLINGS {
            continue;
        }
        let rest = raw.trim_start().get(word.len()..).unwrap_or("");
        let every = word.ends_with("include");
        for path in arguments(rest)
            .into_iter()
            .take(if every { usize::MAX } else { 1 })
        {
            out.add(&path);
        }
    }
    out.list
}

/// The words of a command line, quotes taken off; blanks inside quotes and
/// parentheses part nothing.
fn arguments(text: &str) -> Vec<String> {
    let (mut words, mut word) = (Vec::new(), String::new());
    let (mut quote, mut depth) = (None, 0usize);
    for c in text.chars() {
        match c {
            '(' | '{' => depth += 1,
            ')' | '}' => depth = depth.saturating_sub(1),
            '"' | '\'' if quote.is_none() || quote == Some(c) || depth > 0 => {
                if depth == 0 {
                    quote = if quote.is_some() { None } else { Some(c) };
                }
                continue;
            }
            '#' | ';' | '&' | '|' if quote.is_none() && depth == 0 => break,
            c if c.is_whitespace() && quote.is_none() && depth == 0 => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                continue;
            }
            _ => {}
        }
        word.push(c);
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Imports of every language a file carries.
pub(crate) fn carried(
    grammar: Grammar,
    text: &str,
    mut each: impl FnMut(Grammar, &str, &str),
) -> bool {
    let layers = embed::layers(grammar, text);
    for layer in &layers {
        let masked = crate::index::extract::lex::mask_for(layer.grammar, &layer.text);
        each(layer.grammar, &layer.text, &masked);
    }
    !layers.is_empty()
}
