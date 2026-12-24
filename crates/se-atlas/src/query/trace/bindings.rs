//! How a name is given its value inside a function: the annotation or the
//! expression to read its type from, found in the text alone.
use super::{
    defs::script,
    patterns::{matched, opener, pattern_of},
    text::{
        byte_at, byte_before, close_of, generic_start, ident_byte, skip_ws, top_level, trim_back,
        word_before, word_end,
    },
    written::{head, listed, plain},
};
use crate::index::extract::Grammar;

/// Bytes back that the list or pattern holding a name is looked for in.
const MAX_LIST: usize = 2_000;
/// Brackets a pattern nests in at most.
pub(super) const MAX_NESTED: usize = 8;

/// How a name was given its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Binding {
    /// `name: Type`; the type's bytes.
    Typed(usize, usize),
    /// `name = expression`; where the expression ends.
    Assigned(usize),
    /// The name at this position of `(a, name) = expression`.
    Part(usize, usize),
    /// What the expression ending here holds: `Some(name) = expression` or
    /// `for name in expression`.
    Held(usize),
    /// Taken from the variant or struct whose path ends at the first, by the
    /// name at the second.
    Taken(usize, usize),
    /// Bound by something whose type is not written there.
    Opaque,
}

/// How the name at `at..end` is given a value there, if it is.
pub(super) fn binds(grammar: Grammar, text: &str, at: usize, end: usize) -> Option<Binding> {
    let before = trim_back(text, at);
    let last = byte_before(text, before);
    let (word, word_at) = word_before(text, at);
    let rest = script(grammar) && text.get(..before).is_some_and(|head| head.ends_with("..."));
    if last == b'.' && !rest || last == b':' && byte_before(text, before - 1) == b':' {
        return None;
    }
    let after = skip_ws(text, end);
    let next = byte_at(text, after);
    // `&mut name` lends it.
    let lent = word == "mut" && byte_before(text, trim_back(text, word_at)) == b'&';
    let led = !lent
        && matches!(
            word,
            "let" | "mut" | "const" | "var" | "val" | "ref" | "static"
        );
    // Python writes `name: Type` anywhere, and these write `Type name`.
    let anywhere = matches!(
        grammar,
        Grammar::Python | Grammar::Java | Grammar::CSharp | Grammar::Cpp | Grammar::C
    );
    // `{ a: 1, name: Value }` gives a field a value.
    let listed = matches!(last, b'(' | b',' | b'|' | b'*')
        && (!script(grammar)
            || opener(text, at, MAX_LIST).is_some_and(|open| byte_at(text, open) == b'('));
    if let Some((from, to)) = typed(grammar, text, at, end)
        && (led || anywhere || listed)
        && (grammar != Grammar::Rust || word.is_empty() || led)
    {
        return Some(Binding::Typed(from, to));
    }
    let walrus = next == b':' && byte_at(text, after + 1) == b'=';
    let single = next == b'=' && !matches!(byte_at(text, after + 1), b'=' | b'>') || walrus;
    let alone = grammar == Grammar::Go && last != b',';
    if walrus && (alone || grammar == Grammar::Python) {
        return Some(Binding::Assigned(expression_end(grammar, text, after + 2)));
    }
    let bare = matches!(grammar, Grammar::Python | Grammar::Go | Grammar::Shell)
        && !matches!(last, b'(' | b',' | b'[' | b'{')
        && !ident_byte(last);
    if single && (led || bare) {
        let from = after + 1 + usize::from(walrus);
        return Some(Binding::Assigned(expression_end(grammar, text, from)));
    }
    if let Some(part) = part(grammar, text, at) {
        return Some(part);
    }
    if grammar == Grammar::Rust
        && matches!(next, b')' | b',' | b'}')
        && (matches!(last, b'(' | b',' | b'{' | b':') || matches!(word, "ref" | "mut"))
        && let Some(path) = pattern_of(text, at)
    {
        return Some(Binding::Taken(path, at));
    }
    if grammar == Grammar::Rust
        && last == b'('
        && next == b')'
        && let Some(held) = unwraps(grammar, text, before, after)
    {
        return Some(held);
    }
    let stop = word_end(text, after);
    let of_list = matches!(text.get(after..stop), Some("in" | "of"));
    if word == "for" || (last == b'(' && word_before(text, before - 1).0 == "for") {
        return Some(match of_list {
            true => Binding::Held(loop_end(grammar, text, stop)),
            false => Binding::Opaque,
        });
    }
    if led && of_list && script(grammar) {
        return Some(Binding::Held(loop_end(grammar, text, stop)));
    }
    if word == "as" && grammar == Grammar::Python {
        return Some(Binding::Assigned(trim_back(text, word_at)));
    }
    if let Some(held) = each(grammar, text, before, after) {
        return Some(Binding::Held(held));
    }
    let untyped = next == b':'
        && byte_at(text, after + 1) != b':'
        && grammar == Grammar::Rust
        && (matches!(last, b'(' | b'|') || last == b',' && enclosing_list(text, at).is_some());
    let bare = led && (matches!(next, b';' | b',' | b')' | b'}' | b':') || word == "var");
    let bound = untyped
        || bare
        || destructured(grammar, text, at, next)
        || parameter(grammar, text, at, before, next);
    bound.then_some(Binding::Opaque)
}

/// Where the collection ends that hands its values to a function's first
/// parameter one by one: `items.iter().find(|name| ..)`, `items.map(name => ..)`.
fn each(grammar: Grammar, text: &str, before: usize, after: usize) -> Option<usize> {
    const TAKES_EACH: &str = "map filter find any all for_each filter_map find_map flat_map \
        position is_some_and take_while skip_while max_by_key min_by_key \
        forEach some every flatMap findIndex findLast then";
    let arrow = |at: usize| {
        text.get(skip_ws(text, at)..)
            .is_some_and(|rest| rest.starts_with("=>"))
    };
    let mut open = before.checked_sub(1)?;
    let piped =
        grammar == Grammar::Rust && byte_at(text, open) == b'|' && byte_at(text, after) == b'|';
    let listed_in = || close_of(text, open).is_some_and(|close| arrow(close + 1));
    if piped || script(grammar) && !arrow(after) && byte_at(text, open) == b'(' && listed_in() {
        open = trim_back(text, open).checked_sub(1)?;
    } else if !script(grammar) || !arrow(after) {
        return None;
    }
    let (method, start) = word_before(text, open);
    let dot = trim_back(text, start).checked_sub(1)?;
    let taken = byte_at(text, open) == b'(' && byte_at(text, dot) == b'.';
    (taken && listed(TAKES_EACH, method)).then_some(dot)
}

/// Whether the name stands in a pattern that takes a value apart, so it is
/// bound to something whose type is not written there.
fn destructured(grammar: Grammar, text: &str, at: usize, next: u8) -> bool {
    if grammar == Grammar::Python {
        return target(text, at);
    }
    let rust = grammar == Grammar::Rust;
    let before = byte_before(text, trim_back(text, at));
    let (word, word_at) = word_before(text, at);
    let before = match word {
        "ref" | "mut" if rust => byte_before(text, trim_back(text, word_at)),
        _ => before,
    };
    let ends = matches!(next, b',' | b'}' | b']' | b'=') || (rust && matches!(next, b')' | b'@'));
    let starts = matches!(before, b'{' | b',' | b'[' | b':' | b'.')
        || (rust && matches!(before, b'(' | b'&'));
    if !(rust || script(grammar)) || !ends || !starts {
        return false;
    }
    let mut place = at;
    for _ in 0..MAX_NESTED {
        let Some(open) = opener(text, place, MAX_LIST) else {
            return false;
        };
        let mut head = open;
        if rust {
            // The path of `Kind::Of(..)`.
            while ident_byte(byte_before(text, head)) || byte_before(text, head) == b':' {
                head -= 1;
            }
        }
        let word = word_before(text, head).0;
        if matches!(word, "let" | "const" | "var") || (rust && word == "for") {
            return true;
        }
        let Some(close) = close_of(text, open) else {
            return false;
        };
        if rust {
            let after = skip_ws(text, close + 1);
            let rest = text.get(after..).unwrap_or("");
            let guarded = byte_at(text, open) != b'{' && rest.starts_with("if ");
            let arm = rest.starts_with("=>") || rest.starts_with(": ") || guarded;
            if arm || rest.starts_with('|') && !rest.starts_with("||") {
                return true;
            }
        }
        place = open;
    }
    false
}

/// Whether a Python name is one of several a statement assigns or a loop
/// goes through: `a, name = pair` or `for a, name in pairs`.
fn target(text: &str, at: usize) -> bool {
    let line = text.get(..at).and_then(|head| head.rfind('\n'));
    let line = line.map_or(0, |newline| newline + 1);
    let plain = |c: char| c.is_alphanumeric() || "_,.*() \t".contains(c);
    let before = text.get(line..at).unwrap_or("");
    let rest = text.get(at..).unwrap_or("");
    let rest = rest.split('\n').next().unwrap_or("");
    let looped = before.rfind("for ").map(|cut| &before[cut + 4..]);
    let (names, end) = match looped {
        Some(names) => (names, rest.find(" in ")),
        None => (before.trim_start(), rest.find('=')),
    };
    let compared = looped.is_none() && end.is_some_and(|end| byte_at(rest, end + 1) == b'=');
    let several = names.contains(',') || rest.find(',').is_some_and(|comma| Some(comma) < end);
    let Some(others) = end.and_then(|end| rest.get(..end)) else {
        return false;
    };
    several
        && !compared
        && !names.ends_with('.')
        // `f(a, b) = ..` assigns nothing.
        && !others.contains('.')
        && names.chars().chain(others.chars()).all(plain)
        // `f(a, key=1)` passes one, on its own line too.
        && !calls(names)
        && !calls(others)
        && (looped.is_some() || !continued(text, line))
}

/// Whether a `(` there follows a name.
fn calls(text: &str) -> bool {
    let mut opens = text.match_indices('(');
    opens.any(|(open, _)| ident_byte(byte_before(text, trim_back(text, open))))
}

/// Whether the line starting at `line` goes on inside a bracket opened above.
fn continued(text: &str, line: usize) -> bool {
    let mut depth = 0usize;
    let above = text.as_bytes().get(line.saturating_sub(MAX_LIST)..line);
    for byte in above.unwrap_or_default().iter().rev() {
        match byte {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth == 0 => return true,
            b'(' | b'[' | b'{' => depth -= 1,
            _ => {}
        }
    }
    false
}

/// `let (a, name) = expression`, `const [name] = ..` or Go's `a, name := ..`.
fn part(grammar: Grammar, text: &str, at: usize) -> Option<Binding> {
    const MAX_NAMES: usize = 200;
    let line = text
        .get(..at)?
        .rfind(['\n', ';', '{'])
        .map_or(0, |cut| cut + 1);
    let (open, close) = match grammar {
        Grammar::Rust | Grammar::TypeScript | Grammar::JavaScript => {
            let open = line + text.get(line..at)?.rfind(['(', '['])?;
            let word = word_before(text, open).0;
            if !matches!(word, "let" | "const" | "var") {
                return None;
            }
            let close = close_of(text, open)?;
            // Past it stands the value: `let (a, b) = name()`.
            if close < at {
                return None;
            }
            (open + 1, close)
        }
        Grammar::Go => {
            let end = text.get(at..)?.find(":=")? + at;
            if end - at > MAX_NAMES || text.get(at..end)?.contains('\n') {
                return None;
            }
            let first = text
                .get(line..at)?
                .rfind("if ")
                .map_or(line, |cut| line + cut + 3);
            (first, end - 1)
        }
        _ => return None,
    };
    let index = text.get(open..at)?.matches(',').count();
    let equals = skip_ws(text, close + 1);
    let from = match grammar {
        Grammar::Go => close + 3,
        _ if byte_at(text, equals) == b'=' => equals + 1,
        _ => return None,
    };
    Some(Binding::Part(index, expression_end(grammar, text, from)))
}

/// `if let Some(name) = expression`, or another pattern holding the name.
fn unwraps(grammar: Grammar, text: &str, before: usize, close: usize) -> Option<Binding> {
    let (pattern, pattern_at) = word_before(text, before - 1);
    if !pattern.starts_with(|c: char| c.is_uppercase()) {
        return None;
    }
    let equals = skip_ws(text, close + 1);
    let (_, led_at) = word_before(text, pattern_at);
    let led = text.get(led_at..pattern_at).map(str::trim) == Some("let");
    let holds = matches!(pattern, "Some" | "Ok");
    let arm = text
        .get(equals..)
        .is_some_and(|rest| rest.starts_with("=>"));
    if led && byte_at(text, equals) == b'=' && holds {
        return Some(Binding::Held(loop_end(grammar, text, equals + 1)));
    }
    if arm
        && holds
        && let Some(end) = matched(text, pattern_at)
    {
        return Some(Binding::Held(end));
    }
    (led || arm).then_some(Binding::Opaque)
}

/// Whether the name is a parameter whose type is not written.
fn parameter(grammar: Grammar, text: &str, at: usize, before: usize, next: u8) -> bool {
    let last = byte_before(text, before);
    if grammar == Grammar::Rust {
        // A closure's `|name|` or `|name, other|`.
        let opened = last == b'|' && matches!(next, b'|' | b',');
        let later = last == b',' && next == b'|';
        return opened || later;
    }
    if script(grammar) {
        let arrow = |from: usize| {
            text.get(from..)
                .is_some_and(|rest| rest.trim_start().starts_with("=>"))
        };
        // `(a): Type => ..` ends in a type, not a parameter.
        let lone = arrow(word_end(text, at)) && !matches!(last, b':' | b'>' | b'|' | b'&' | b'.');
        return lone || named_in(text, at, next).is_some_and(|list| takes(text, list));
    }
    if grammar == Grammar::Go {
        let typed = ident_byte(next) || matches!(next, b'*' | b'[' | b'.' | b',' | b')');
        return typed
            && matches!(last, b'(' | b',')
            && enclosing_list(text, at).is_some_and(|(open, _)| {
                let (_, name_at) = word_before(text, open);
                word_before(text, open).0 == "func"
                    || word_before(text, name_at).0 == "func"
                    || byte_before(text, trim_back(text, name_at)) == b')'
            });
    }
    if grammar == Grammar::Python {
        let line = text.get(..at).and_then(|head| head.rsplit('\n').next());
        let lambda = line.and_then(|line| line.rsplit_once("lambda"));
        if lambda.is_some_and(|(_, names)| !names.contains([':', ')'])) {
            return matches!(next, b',' | b':' | b'=');
        }
        let Some((open, _)) = enclosing_list(text, at) else {
            return false;
        };
        let (_, name_at) = word_before(text, open);
        return matches!(last, b'(' | b',' | b'*') && word_before(text, name_at).0 == "def";
    }
    false
}

/// The brackets of the script list that takes a value under the name at `at`,
/// alone or in a pattern: not `(a: Name)` or `(a: { name: string })`.
fn named_in(text: &str, at: usize, next: u8) -> Option<(usize, usize)> {
    let (mut place, mut next) = (at, next);
    for _ in 0..MAX_NESTED {
        let open = opener(text, place, MAX_LIST)?;
        let before = byte_before(text, trim_back(text, place));
        let named = match byte_at(text, open) {
            b'(' => {
                matches!(before, b'(' | b',' | b'.')
                    && matches!(next, b')' | b',' | b'=' | b':' | b'?')
            }
            b'{' => {
                matches!(before, b'{' | b',' | b':' | b'.') && matches!(next, b',' | b'}' | b'=')
            }
            _ => matches!(before, b'[' | b',' | b'.') && matches!(next, b',' | b']' | b'='),
        };
        if !named {
            return None;
        }
        let close = close_of(text, open)?;
        if byte_at(text, open) == b'(' {
            return Some((open, close));
        }
        (place, next) = (open, byte_at(text, skip_ws(text, close + 1)));
    }
    None
}

/// Whether the brackets are a script function's parameter list, or hold what
/// a `catch` caught.
fn takes(text: &str, (open, close): (usize, usize)) -> bool {
    let (name, name_at) = word_before(text, open);
    let after = skip_ws(text, close + 1);
    let rest = text.get(after..).unwrap_or("");
    // `run().catch(name)` hands it over.
    let called = byte_before(text, trim_back(text, name_at)) == b'.';
    if rest.starts_with("=>") || (matches!(name, "function" | "catch") && !called) {
        return true;
    }
    if word_before(text, name_at).0 == "function" {
        return true;
    }
    let line = rest.split('\n').next().unwrap_or("");
    if rest.starts_with(':') {
        // `(..): Type => ..` or `name(..): Type {`.
        return line.contains("=>") || line.trim_end().ends_with('{');
    }
    // A method's `name(..) {`, not `if (..) {`.
    rest.starts_with('{')
        && !name.is_empty()
        && !matches!(name, "if" | "for" | "while" | "switch" | "with")
}

/// The brackets around `at`, looked for a short way back.
fn enclosing_list(text: &str, at: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for open in (at.saturating_sub(MAX_LIST)..at).rev() {
        match bytes.get(open)? {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            b'(' => return Some((open, close_of(text, open)?)),
            b'[' | b'{' => {
                // Destructured parameters sit one level deeper.
                let outer = trim_back(text, open);
                if matches!(byte_before(text, outer), b'(' | b',' | b':' | b'[') {
                    continue;
                }
                return None;
            }
            b';' => return None,
            _ => {}
        }
    }
    None
}

/// The bytes of a type written after the name ending at `end`.
pub(super) fn typed(grammar: Grammar, text: &str, at: usize, end: usize) -> Option<(usize, usize)> {
    match grammar {
        Grammar::Rust | Grammar::TypeScript | Grammar::Python | Grammar::Kotlin => {
            let mut colon = skip_ws(text, end);
            if matches!(byte_at(text, colon), b'?' | b'!') {
                colon += 1;
            }
            let written =
                byte_at(text, colon) == b':' && !matches!(byte_at(text, colon + 1), b':' | b'=');
            if !written {
                return None;
            }
            let from = skip_ws(text, colon + 1);
            let rest = text.get(from..)?;
            let rest = rest.get(..rest.floor_char_boundary(400)).unwrap_or(rest);
            let mut ends = vec![",", ")", "=", ";", "}", "]"];
            ends.extend(match grammar {
                Grammar::Python => ["\n", ":"],
                Grammar::TypeScript => ["\n", "}"],
                _ => ["|", "{"],
            });
            let to = ends
                .iter()
                .filter_map(|stop| top_level(rest, stop))
                .min()
                .unwrap_or(rest.len());
            // A slice or an array is told by what it holds.
            head(plain(&rest[..to]).trim_start_matches('['))
                .is_some_and(|name| name.starts_with(|c: char| c.is_uppercase()))
                .then_some((from, from + to))
        }
        Grammar::Go => {
            let from = skip_ws(text, end);
            let star = from + usize::from(byte_at(text, from) == b'*');
            let to = word_end(text, star);
            let gap = from > end && to > star;
            (gap && byte_at(text, star).is_ascii_uppercase()).then_some((star, to))
        }
        Grammar::Java | Grammar::CSharp | Grammar::Cpp | Grammar::C => {
            let mut to = trim_back(text, at);
            while matches!(byte_before(text, to), b'*' | b'&') {
                to = trim_back(text, to - 1);
            }
            let start = match byte_before(text, to) {
                b'>' => generic_start(text, to - 1)?,
                _ => to,
            };
            let (word, from) = word_before(text, start);
            let next = byte_at(text, skip_ws(text, end));
            let ends = matches!(next, b'=' | b';' | b',' | b')' | b':');
            (ends && word.starts_with(|c: char| c.is_uppercase())).then_some((from, to))
        }
        _ => None,
    }
}

/// Whether a typed name inside a type's body is a field, not a local.
pub(super) fn declares_field(grammar: Grammar, text: &str, at: usize) -> bool {
    let before = trim_back(text, at);
    let (word, _) = word_before(text, at);
    match grammar {
        Grammar::Go | Grammar::Java | Grammar::CSharp | Grammar::Cpp | Grammar::C => true,
        _ => {
            matches!(
                byte_before(text, before),
                b'{' | b',' | b';' | b'}' | b')' | b']' | b'(' | b':'
            ) || matches!(
                word,
                "pub"
                    | "readonly"
                    | "private"
                    | "public"
                    | "protected"
                    | "static"
                    | "val"
                    | "var"
                    | "declare"
                    | "override"
            ) || text.get(before..at).is_some_and(|gap| gap.contains('\n'))
        }
    }
}

/// The end of the expression starting at `from`.
pub(super) fn expression_end(grammar: Grammar, text: &str, from: usize) -> usize {
    let bytes = text.as_bytes();
    let by_line = grammar != Grammar::Rust;
    let mut chosen = false;
    let mut at = from;
    while at < bytes.len() {
        match bytes[at] {
            b';' | b')' | b']' | b'}' | b',' => return at,
            b'(' | b'[' | b'{' => match close_of(text, at) {
                Some(close) => at = close,
                None => return at,
            },
            b'\n' if by_line => {
                let next = byte_at(text, skip_ws(text, at));
                let started = trim_back(text, at) > from;
                if started && next != b'.' && next != b'?' {
                    return at;
                }
            }
            b'i' if !by_line && word_before(text, at + 2).0 == "if" => chosen = true,
            // Of `let .. else`, unless of `let x = if a { .. } else { .. }`.
            b'e' if !by_line
                && word_before(text, at + 4).0 == "else"
                && byte_at(text, skip_ws(text, at + 4)) == b'{'
                && !std::mem::take(&mut chosen) =>
            {
                return at;
            }
            _ => {}
        }
        at += 1;
    }
    bytes.len()
}

/// The end of a loop's or condition's expression: where its block opens.
pub(super) fn loop_end(grammar: Grammar, text: &str, from: usize) -> usize {
    let rest = text.get(from..).unwrap_or("");
    let rest = rest.get(..rest.floor_char_boundary(2_000)).unwrap_or(rest);
    let stops: &[&str] = match grammar {
        Grammar::Python => &[":", "\n"],
        Grammar::Rust => &["{", "&&", ";"],
        _ => &[")", "{", ";"],
    };
    let end = stops
        .iter()
        .filter_map(|stop| top_level(rest, stop))
        .min()
        .unwrap_or(rest.len());
    from + end
}
