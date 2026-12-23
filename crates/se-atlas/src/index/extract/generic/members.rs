//! The values of an enum and the alternatives of a sum type.
use super::{Spec, outline::Found, source::Source, trait_of};
use crate::index::extract::{MAX_SYMBOLS, SymbolKind};

/// Values listed for one type.
const MAX_VALUES: usize = 1024;

pub(super) fn add(spec: &Spec, source: &Source<'_>, found: &mut Vec<Found>) {
    let mut added = Vec::new();
    for at in 0..found.len() {
        let Some(one) = found.get(at) else { break };
        let before = added.len();
        if added.len() + found.len() >= MAX_SYMBOLS {
            break;
        }
        match one.kind {
            SymbolKind::Enum if spec.is(trait_of::ENUM_BODY) => {
                values(spec, source, one, &mut added);
            }
            SymbolKind::Type | SymbolKind::Enum if spec.is(trait_of::SUM_TYPES) => {
                alternatives(spec, source, one, &mut added);
            }
            _ => {}
        }
        if added.len() > before
            && let Some(one) = found.get_mut(at)
        {
            one.kind = SymbolKind::Enum;
        }
    }
    found.append(&mut added);
}

/// The leading name of `text`, and what follows it.
fn leading(text: &str) -> Option<(&str, &str)> {
    let end = text
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    let name = &text[..end];
    let letter = name.starts_with(|c: char| c.is_alphabetic() || c == '_');
    letter.then(|| (name, text[end..].trim_start()))
}

fn push(source: &Source<'_>, name: &str, added: &mut Vec<Found>) {
    let start = name.as_ptr() as usize - source.masked.as_ptr() as usize;
    let line = source.lines[source.line_at(start)];
    let rest = source.slice(start, line.end);
    let stop = rest.find([',', ';', '}']).unwrap_or(rest.len());
    let end = start + rest[..stop].trim_end().len().max(name.len());
    added.push(Found::new(name, SymbolKind::Variant, start, end, end));
}

/// `case a, b(Int)` lines, or a list parted by commas, semicolons or lines.
fn values(spec: &Spec, source: &Source<'_>, one: &Found, added: &mut Vec<Found>) {
    let text = if one.end > one.header {
        source.slice(one.header, one.end)
    } else {
        // `enum Mode { WALK, RUN }` in a language of indented bodies.
        let whole = source.slice(one.start, one.end);
        &whole[whole.find('{').unwrap_or(whole.len())..]
    };
    let body = text.trim_start_matches(['{', ' ', '\n', '\r', '\t', ':']);
    let body = body.strip_suffix('}').unwrap_or(body);
    let cased = body
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("case "));
    let mut any = false;
    let first = added.len();
    for list in cased {
        any = true;
        for item in split_top(list, b",") {
            if let Some((name, _)) = leading(item.trim_start()) {
                push(source, name, added);
            }
        }
    }
    if any {
        return;
    }
    let commas = split_top(body, b";")
        .next()
        .is_some_and(|head| split_top(head, b",").count() > 1);
    let list = if commas {
        split_top(body, b";").next().unwrap_or("")
    } else {
        body
    };
    let separators: &[u8] = if commas { b"," } else { b";\n," };
    for item in split_top(list, separators) {
        let mut item = item.trim_start();
        while item.starts_with(['@', '[']) {
            item = item
                .split_once(char::is_whitespace)
                .map_or("", |(_, rest)| rest.trim_start());
        }
        let Some((name, rest)) = leading(item) else {
            continue;
        };
        // Some languages part values by blanks alone.
        if matches!(spec.tag, "graphql" | "vlang") && !rest.is_empty() {
            for name in item.split_whitespace().map_while(leading) {
                push(source, name.0, added);
            }
            continue;
        }
        let value = rest.is_empty() || rest.starts_with(['=', '(', ':', '{', '@', '[', '}']);
        if value
            && added.len() - first < MAX_VALUES
            && !super::listed("option reserved extensions end", name)
        {
            push(source, name, added);
        }
    }
}

/// `text` cut at any of `separators` outside brackets.
fn split_top<'x>(text: &'x str, separators: &'x [u8]) -> impl Iterator<Item = &'x str> {
    let mut rest = Some(text);
    std::iter::from_fn(move || {
        let text = rest?;
        let mut depth = 0i32;
        for (at, byte) in text.bytes().enumerate() {
            match byte {
                b'(' | b'[' | b'{' | b'<' => depth += 1,
                b')' | b']' | b'}' | b'>' => depth = (depth - 1).max(0),
                _ if depth == 0 && separators.contains(&byte) => {
                    rest = text.get(at + 1..);
                    return Some(&text[..at]);
                }
                _ => {}
            }
        }
        rest = None;
        Some(text)
    })
}

/// The constructors after `=`, each led by `|`, or listed in a `{...}` body.
fn alternatives(spec: &Spec, source: &Source<'_>, one: &Found, added: &mut Vec<Found>) {
    let text = source.slice(one.start, one.end);
    // Proof languages write constructors in lower case, after `|` or `:=`.
    let lower = matches!(spec.tag, "lean" | "coq");
    let bar = text.find('|').filter(|_| lower);
    let Some(equals) = text.find('=').or(bar) else {
        if let Some(open) = text.find('{') {
            for line in text[open + 1..].lines() {
                let named = leading(line.trim_start());
                if let Some((name, rest)) = named
                    && name.starts_with(char::is_uppercase)
                    && (rest.is_empty() || rest.starts_with(['(', '}']))
                {
                    push(source, name, added);
                }
            }
        }
        return;
    };
    let body = &text[equals + 1..];
    let parts = split_top(body, b"|");
    let mut names = Vec::new();
    for part in parts {
        let part = part.trim_start();
        if let Some((name, rest)) = leading(part) {
            // `type Id = String` names another type, `type P = P Int` its own.
            let constructor =
                lower || name.starts_with(char::is_uppercase) && !rest.starts_with(['.', '<', '*']);
            if constructor {
                names.push(name);
            }
        }
    }
    // `newtype Depth = Depth Int` wraps one value under its own name.
    if names == [one.name.as_str()] {
        return;
    }
    let sum = lower
        || names.len() > 1
        || body.trim_start().starts_with('|')
        || text.starts_with("data")
        || text.starts_with("newtype");
    if sum {
        for name in names.into_iter().take(MAX_VALUES) {
            push(source, name, added);
        }
    }
}
