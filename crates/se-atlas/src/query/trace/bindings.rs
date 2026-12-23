//! How a name is given its value inside a function: the annotation or the
//! expression to read its type from, found in the text alone.
use super::{
    defs::script,
    patterns::{matched, pattern_of},
    text::{
        byte_at, byte_before, close_of, generic_start, skip_ws, top_level, trim_back, word_before,
        word_end,
    },
    written::head,
};
use crate::index::extract::Grammar;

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
    if last == b'.' || last == b':' && byte_before(text, before - 1) == b':' {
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
    if let Some((from, to)) = typed(grammar, text, at, end)
        && (led || anywhere || matches!(last, b'(' | b',' | b'|' | b'*'))
        && (grammar != Grammar::Rust || word.is_empty() || led)
    {
        return Some(Binding::Typed(from, to));
    }
    let walrus = next == b':' && byte_at(text, after + 1) == b'=';
    let single = next == b'=' && !matches!(byte_at(text, after + 1), b'=' | b'>') || walrus;
    let bare = matches!(grammar, Grammar::Python | Grammar::Go | Grammar::Shell)
        && !matches!(last, b'(' | b',' | b'[' | b'{')
        && !super::text::ident_byte(last);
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
    if grammar == Grammar::Rust && last == b'(' && next == b')' {
        return unwraps(grammar, text, before, after);
    }
    if word == "for" || (last == b'(' && word_before(text, before - 1).0 == "for") {
        let list = skip_ws(text, end);
        let (keyword, stop) = (text.get(list..word_end(text, list))?, word_end(text, list));
        if matches!(keyword, "in" | "of") {
            return Some(Binding::Held(loop_end(grammar, text, stop)));
        }
        return Some(Binding::Opaque);
    }
    if word == "as" && grammar == Grammar::Python {
        return Some(Binding::Assigned(trim_back(text, word_at)));
    }
    let untyped = next == b':'
        && byte_at(text, after + 1) != b':'
        && grammar == Grammar::Rust
        && (last == b'(' || last == b',' && enclosing_list(text, at).is_some());
    if untyped {
        return Some(Binding::Opaque);
    }
    if led && matches!(next, b';' | b',' | b')' | b'}') {
        return Some(Binding::Opaque);
    }
    parameter(grammar, text, at, before, next).then_some(Binding::Opaque)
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
            (open + 1, close_of(text, open)?)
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
        let listed =
            matches!(last, b'(' | b',' | b'{') && matches!(next, b')' | b',' | b'}' | b'=');
        return lone
            || (listed
                && enclosing_list(text, at).is_some_and(|(open, close)| {
                    arrow(close + 1) || word_before(text, open).0 == "function" || {
                        let (_, name_at) = word_before(text, open);
                        word_before(text, name_at).0 == "function"
                    }
                }));
    }
    if grammar == Grammar::Python {
        let Some((open, _)) = enclosing_list(text, at) else {
            return false;
        };
        let (_, name_at) = word_before(text, open);
        return matches!(last, b'(' | b',' | b'*') && word_before(text, name_at).0 == "def"
            || last == b',' && word_before(text, before - 1).0 == "lambda";
    }
    false
}

/// The brackets around `at`, looked for a short way back.
fn enclosing_list(text: &str, at: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for open in (at.saturating_sub(2_000)..at).rev() {
        match bytes.get(open)? {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            b'(' => return Some((open, close_of(text, open)?)),
            b'[' | b'{' => {
                // Destructured parameters sit one level deeper.
                let outer = trim_back(text, open);
                if matches!(byte_before(text, outer), b'(' | b',') {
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
            head(&rest[..to])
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
            b'e' if grammar == Grammar::Rust
                && word_before(text, at + 4).0 == "else"
                && byte_at(text, skip_ws(text, at + 4)) == b'{' =>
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
fn loop_end(grammar: Grammar, text: &str, from: usize) -> usize {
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
