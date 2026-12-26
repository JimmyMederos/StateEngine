//! Members of JS/TS classes, interfaces, object types, enums and object
//! literals, and the names an assignment or a destructuring declares.
use super::{assigned, function_value, split_word, type_args};
use crate::index::extract::{
    kind::SymbolKind,
    members::{Part, Place, offset_in, split_top},
    outline::{Decl, Scope, ident, keyword, skip_group},
};

/// Words that start a statement, never a member.
const NOT_MEMBERS: &[&str] = &[
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "function",
    "new",
    "await",
    "typeof",
    "with",
    "do",
    "else",
    "try",
    "super",
    "this",
    "import",
    "export",
    "throw",
    "case",
    "default",
    "yield",
    "void",
    "delete",
    "in",
    "of",
    "as",
    "satisfies",
];

/// Those of them a `(` can follow.
const NOT_CALLED: &[&str] = &[
    "if", "for", "while", "switch", "catch", "with", "return", "await", "super", "typeof", "yield",
    "throw", "void",
];

const PARAMETER_PROPERTY: &[&str] = &["public", "private", "protected", "readonly", "override"];

/// Calls whose object argument spells out the shape of what they return.
const SHAPES: &[&str] = &[
    "object",
    "strictObject",
    "looseObject",
    "Struct",
    "TaggedStruct",
    "Class",
    "Table",
    "table",
    "pgTable",
    "mysqlTable",
    "sqliteTable",
    "model",
    "defineTable",
];

/// Whether a `{` after `header` opens a pattern of bound names
/// (`const { a, b } = ...`).
pub(crate) fn opens_pattern(header: &str) -> bool {
    let bound = ["const", "let", "var"]
        .into_iter()
        .find_map(|word| header.strip_suffix(word));
    bound.is_some_and(|before| !before.ends_with(|c: char| c.is_alphanumeric() || c == '_'))
}

/// Whether the block opened after `header` lists comma-separated entries: an
/// object literal or object type, not the body of a function or a value.
pub(crate) fn holds_entries(header: &str, kind: SymbolKind) -> bool {
    match kind {
        SymbolKind::Const | SymbolKind::Variable => {
            header.ends_with('=')
                || keyword(header, "export").is_some_and(|_| header.ends_with("default"))
        }
        SymbolKind::Field => header.ends_with([':', '=']),
        SymbolKind::Type => header.ends_with(['=', '|', '&']),
        _ => true,
    }
}

/// Whether `text` starts with a property's name and nothing else, so a word
/// such as `class` or `default` is that name: `class?: string`, `delete(key)`.
pub(crate) fn is_property(text: &str, scope: Scope) -> bool {
    let name = ident(text);
    let tail = text[name.len()..].trim_start();
    let held = scope.in_type() || scope.entries.is_some();
    let typed = tail.starts_with([':', '?']) && !tail.starts_with("::");
    // In a class's `static { .. }` and in an object, a statement can stand.
    let statement = match scope.parent {
        Some(SymbolKind::Interface) => false,
        _ if scope.in_type() => matches!(name, "if" | "for" | "while" | "switch"),
        _ => NOT_CALLED.contains(&name),
    };
    let called = !statement && tail.starts_with(['(', '<']);
    held && !name.is_empty() && (typed || (called && !matches!(name, "new" | "function")))
}

/// A member of the enclosing class, interface, object or enum: a method when
/// it takes parameters or holds a function, else a field or an enum value.
pub(crate) fn member(rest: &str, scope: Scope) -> Option<Decl> {
    if !scope.in_type() && scope.entries.is_none() {
        return None;
    }
    let rest = rest.trim_start();
    let (word, after) = split_word(rest);
    let candidate = if matches!(word, "get" | "set") && !ident(after.trim_start()).is_empty() {
        after.trim_start()
    } else {
        rest
    };
    let candidate = candidate.trim_start_matches(['*', '#']);
    let name = ident(candidate);
    if name.is_empty()
        || (NOT_MEMBERS.contains(&name) && !is_property(candidate, scope))
        || name.starts_with(|c: char| c.is_ascii_digit())
    {
        return None;
    }
    let tail = candidate[name.len()..]
        .trim_start()
        .trim_start_matches(['?', '!'])
        .trim_start();
    let after_types = if tail.starts_with('<') {
        type_args::skip(tail).trim_start()
    } else {
        tail
    };
    let entry = scope.entries;
    if after_types.starts_with('(') && entry != Some(SymbolKind::Variant) {
        let parts = if name == "constructor" {
            constructor_fields(rest, after_types)
        } else {
            Vec::new()
        };
        return Decl::new(name, SymbolKind::Method, false).map(|decl| decl.with_parts(parts));
    }
    if entry == Some(SymbolKind::Variant) {
        let value = tail.is_empty() || (tail.starts_with('=') && !tail.starts_with("=="));
        return value
            .then(|| Decl::new(name, SymbolKind::Variant, false))
            .flatten();
    }
    // A class writes `name = value`, an object `name: value`; an interface
    // property's type may be a function's, but the property is what it is.
    let value = if tail.starts_with('=') {
        assigned(tail)
    } else if literal(scope) {
        tail.strip_prefix(':').map(str::trim_start)
    } else {
        tail.strip_prefix(':').and_then(assigned)
    };
    if value.is_some_and(function_value) {
        return Decl::new(name, SymbolKind::Method, false);
    }
    let typed = tail.starts_with(':')
        || (tail.starts_with('=') && !tail.starts_with("==") && !tail.starts_with("=>"));
    let bare = tail.is_empty() && scope.statement && scope.parent == Some(SymbolKind::Class);
    // Past an object's own keys only its functions are worth a name.
    let nested = scope.parent == Some(SymbolKind::Field);
    ((typed || bare) && !nested)
        .then(|| Decl::new(name, SymbolKind::Field, false))
        .flatten()
}

/// Whether the enclosing block is an object literal rather than a type.
fn literal(scope: Scope) -> bool {
    matches!(
        scope.parent,
        Some(SymbolKind::Const | SymbolKind::Variable | SymbolKind::Field)
    )
}

/// The properties a constructor's parameters declare
/// (`private readonly store: Store`).
fn constructor_fields(header: &str, params: &str) -> Vec<Part> {
    let inner = &params[1..params.len() - skip_group(params, b'(', b')').len()];
    let inner = inner.strip_suffix(')').unwrap_or(inner);
    split_top(inner, b',')
        .into_iter()
        .filter_map(|param| {
            let mut rest = super::strip_decorators(param);
            let mut property = false;
            while let (word, after) = split_word(rest)
                && PARAMETER_PROPERTY.contains(&word)
            {
                property = true;
                rest = after.trim_start();
            }
            let name = ident(rest);
            let start = offset_in(header, param.trim_start());
            let span = (start, start + param.trim().len());
            (property && !name.is_empty())
                .then(|| Part::new(name, SymbolKind::Field, Place::Beside, span))
        })
        .collect()
}

/// The names bound by `{ a, b: c, ...d } = value` or `[a, b] = value`.
pub(crate) fn unpacked(
    header: &str,
    after: &str,
    kind: SymbolKind,
    exported: bool,
) -> Option<Decl> {
    let close = if after.starts_with('{') { b'}' } else { b']' };
    let open = after.as_bytes().first().copied()?;
    let rest = skip_group(after, open, close);
    if !rest.trim_start().starts_with(['=', ':']) {
        return None;
    }
    let inner = after.get(1..(after.len() - rest.len()).checked_sub(1)?)?;
    let mut names = split_top(inner, b',').into_iter().filter_map(|entry| {
        let entry = entry.trim().trim_start_matches("...");
        let bound = entry.split_once(':').map_or(entry, |(_, local)| local);
        let bound = bound.trim_start();
        Some(ident(bound)).filter(|name| !name.is_empty())
    });
    let first = Decl::new(names.next()?, kind, exported)?;
    let parts = names
        .map(|name| {
            let start = offset_in(header, name);
            Part::new(name, kind, Place::Beside, (start, start + name.len())).within(header)
        })
        .collect();
    Some(first.with_parts(parts))
}

/// The bindings after the first in `let a = 1, b = 2`.
pub(crate) fn listed(header: &str, after: &str, kind: SymbolKind) -> Vec<Part> {
    split_top(after, b',')
        .into_iter()
        .skip(1)
        .filter_map(|next| {
            let next = next.trim();
            let name = ident(next);
            let tail = next[name.len()..].trim_start();
            let binds = tail.is_empty() || tail.starts_with([':', '=']);
            let digit = name.starts_with(|c: char| c.is_ascii_digit());
            if name.is_empty() || digit || !binds || tail.starts_with("==") {
                return None;
            }
            let value = assigned(tail).is_some_and(function_value);
            let kind = if value { SymbolKind::Function } else { kind };
            let start = offset_in(header, next);
            let span = (start, start + next.len());
            Some(Part::new(name, kind, Place::Beside, span))
        })
        .collect()
}

/// A declaration made by assigning to a property at the top level:
/// `exports.load = ...`, `module.exports = {...}`, `Store.prototype.get =
/// function ...`, `Store.open = () => ...`.
pub(crate) fn assigned_member(text: &str) -> Option<Decl> {
    let text = text.trim_start();
    let end = text
        .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$' | '.')))
        .unwrap_or(text.len());
    let (path, tail) = (&text[..end], text[end..].trim_start());
    if !tail.starts_with('=') || tail.starts_with("==") || tail.starts_with("=>") {
        return None;
    }
    let value = tail[1..].trim_start();
    let kind = if function_value(value) {
        SymbolKind::Function
    } else if keyword(value, "class").is_some() {
        SymbolKind::Class
    } else {
        SymbolKind::Const
    };
    let (owner, name) = path.rsplit_once('.')?;
    match owner {
        "module" if name == "exports" => return Decl::new(name, kind, true),
        "exports" | "module.exports" => return Decl::new(name, kind, true),
        _ => {}
    }
    let owner = owner.strip_suffix(".prototype").unwrap_or(owner);
    if kind != SymbolKind::Function || owner.is_empty() || owner.contains('.') {
        return None;
    }
    let mut decl = Decl::new(name, SymbolKind::Method, false)?;
    decl.owner = Some(owner.to_owned());
    Some(decl)
}

/// The fields of the object a binding's or class's shape is built from:
/// `const User = Schema.Struct({ id: ..., name: ... })`.
pub(crate) fn literal_fields(name: &str, text: &str) -> Vec<Part> {
    let Some((callee, open)) = shape_argument(text) else {
        return Vec::new();
    };
    let shape = SHAPES.contains(&callee) || name.starts_with(|c: char| c.is_uppercase());
    let object = &text[open..];
    let body = object.len() - skip_group(object, b'{', b'}').len();
    let inner = object.get(1..body.saturating_sub(1)).unwrap_or("");
    if !shape || inner.is_empty() {
        return Vec::new();
    }
    split_top(inner, b',')
        .into_iter()
        .filter_map(|entry| {
            let entry = entry.trim();
            let name = ident(entry);
            let tail = entry[name.len()..].trim_start();
            if name.is_empty() || !tail.starts_with(':') {
                return None;
            }
            let start = offset_in(text, entry);
            let span = (start, start + entry.len());
            Some(Part::new(name, SymbolKind::Field, Place::Inside, span))
        })
        .collect()
}

/// The first object literal passed directly to an outermost call in `text`,
/// with the name of what is called.
fn shape_argument(text: &str) -> Option<(&str, usize)> {
    let bytes = text.as_bytes();
    let mut calls: Vec<usize> = Vec::new();
    let (mut last, mut at) = (b' ', 0usize);
    while let Some(byte) = bytes.get(at) {
        match byte {
            b'(' | b'[' => calls.push(at),
            b')' | b']' => {
                calls.pop();
            }
            b'{' => match calls.as_slice() {
                [] => return None,
                [call] if matches!(last, b'(' | b',') => {
                    let before = generic_callee(&text[..*call]);
                    let start = before
                        .char_indices()
                        .rev()
                        .find(|(_, c)| !(c.is_alphanumeric() || matches!(c, '_' | '$')))
                        .map_or(0, |(at, c)| at + c.len_utf8());
                    return Some((&before[start..], at));
                }
                _ => {
                    let rest = skip_group(&text[at..], b'{', b'}');
                    at = text.len() - rest.len();
                    last = b'}';
                    continue;
                }
            },
            _ => {}
        }
        if !byte.is_ascii_whitespace() {
            last = *byte;
        }
        at += 1;
    }
    None
}

/// `Schema.Class` of `Schema.Class<User>` and of `Schema.Class<User>("User")`.
fn generic_callee(before: &str) -> &str {
    let mut text = before.trim_end();
    loop {
        let (open, close) = match text.as_bytes().last() {
            Some(b'>') => (b'<', b'>'),
            Some(b')') => (b'(', b')'),
            _ => return text,
        };
        let mut depth = 0u32;
        let start = text.bytes().enumerate().rev().find_map(|(at, byte)| {
            if byte == close {
                depth += 1;
            } else if byte == open {
                depth = depth.saturating_sub(1);
            }
            (depth == 0).then_some(at)
        });
        let Some(start) = start else {
            return text;
        };
        text = text[..start].trim_end();
    }
}
