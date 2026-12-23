//! Python outline by indentation: classes, functions and methods, top-level
//! assignments, and a class's attributes and enum values. Bracketed and
//! backslash-continued lines belong to the logical line that opened them.
use super::{
    members::{Part, Place, offset_in, split_top},
    outline::{Builder, Decl, SymbolKind, ident, skip_group},
};
use std::collections::HashSet;

struct Open {
    index: usize,
    indent: usize,
    start: usize,
}

/// What a class body needs to read its own assignments.
#[derive(Default)]
struct Classes {
    /// Classes whose assignments are enum values, by symbol index and name.
    enums: HashSet<usize>,
    enum_names: HashSet<String>,
    /// Attributes already recorded, by class.
    seen: HashSet<(usize, String)>,
}

pub(crate) fn outline(text: &str, masked: &str, builder: &mut Builder<'_>) {
    let mut stack: Vec<Open> = Vec::new();
    let mut classes = Classes::default();
    let mut depth = 0i32;
    let mut continued = false;
    let mut last_end = 0usize;
    let mut offset = 0usize;
    for (line, raw) in masked.split_inclusive('\n').zip(text.split_inclusive('\n')) {
        let start = offset;
        offset += line.len();
        let content = line.trim_end();
        let continuation = depth > 0 || continued;
        depth = (depth + bracket_balance(content)).max(0);
        continued = content.ends_with('\\');
        if content.trim().is_empty() {
            // String lines still belong to the body; comments do not.
            let raw = raw.trim();
            if !raw.is_empty() && !raw.starts_with('#') {
                last_end = start + line.trim_end_matches(['\n', '\r']).len();
            }
            continue;
        }
        if !continuation {
            let indent = indent_width(content);
            while stack.last().is_some_and(|open| open.indent >= indent) {
                if let Some(open) = stack.pop() {
                    builder.close(open.index, (open.start, last_end));
                }
            }
            let header = (
                start + content.len() - content.trim_start().len(),
                start + content.len(),
            );
            let class = open_class(&stack, builder);
            let found = match class {
                Some((class, direct)) => attribute(masked, header, (class, direct), &mut classes)
                    .map(|decl| (decl, Some(class))),
                None => None,
            };
            let parent = stack.last().map(|open| open.index);
            let kind = parent
                .and_then(|index| builder.symbols.get(index))
                .map(|s| s.kind);
            let found = found.or_else(|| {
                let decl = classify(content.trim_start(), indent, kind)?;
                Some((decl, parent))
            });
            if let Some((decl, parent)) = found
                && let Some(index) = {
                    let (class, name) = (decl.kind == SymbolKind::Class, decl.name.clone());
                    let index = builder.open(decl, header, parent);
                    if let Some(index) = index.filter(|_| class) {
                        classes.enter(index, name, masked, header.0);
                    }
                    index
                }
            {
                stack.push(Open {
                    index,
                    indent,
                    start: header.0,
                });
            }
        }
        last_end = start + content.len();
    }
    while let Some(open) = stack.pop() {
        builder.close(open.index, (open.start, last_end));
    }
}

/// The class whose attributes a line here can set, and whether the line sits
/// in the class body itself rather than in one of its methods.
fn open_class(stack: &[Open], builder: &Builder<'_>) -> Option<(usize, bool)> {
    let kind = |at: usize| {
        let open = stack.get(at)?;
        Some((open.index, builder.symbols.get(open.index)?.kind))
    };
    let last = stack.len().checked_sub(1)?;
    match kind(last)? {
        (index, SymbolKind::Class) => Some((index, true)),
        (_, SymbolKind::Method) => match kind(last.checked_sub(1)?)? {
            (index, SymbolKind::Class) => Some((index, false)),
            _ => None,
        },
        _ => None,
    }
}

impl Classes {
    /// Note whether a class just opened is an enum: one of its bases is named
    /// like the standard ones, or is an enum of this file.
    fn enter(&mut self, index: usize, name: String, masked: &str, header: usize) {
        let text = masked.get(header..).unwrap_or("");
        let end = text.find([':', '(']).unwrap_or(text.len());
        let rest = &text[end..];
        if !rest.starts_with('(') {
            return;
        }
        let bases = &rest[1..rest.len() - skip_group(rest, b'(', b')').len()];
        let is_enum = bases
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|base| {
                base.ends_with("Enum") || base.ends_with("Flag") || self.enum_names.contains(base)
            });
        if is_enum {
            self.enums.insert(index);
            self.enum_names.insert(name);
        }
    }
}

/// An attribute of the enclosing class: `name = value` or `name: Type` in its
/// body, or the first `self.name = value` in one of its methods.
fn attribute(
    masked: &str,
    header: (usize, usize),
    (class, direct): (usize, bool),
    classes: &mut Classes,
) -> Option<Decl> {
    let line = masked.get(header.0..header.1)?;
    let target = if direct {
        line
    } else {
        line.strip_prefix("self.")?
    };
    let name = ident(target);
    let tail = target[name.len()..].trim_start();
    let assigned = tail.starts_with('=') && !tail.starts_with("==");
    let typed = tail.starts_with(':') && (direct || tail.contains('='));
    let several = tail.starts_with(',') && target.contains('=');
    if name.is_empty() || !(assigned || typed || (direct && several)) || KEYWORDS.contains(&name) {
        return None;
    }
    let kind = if direct && !typed && classes.enums.contains(&class) && !name.starts_with('_') {
        SymbolKind::Variant
    } else {
        SymbolKind::Field
    };
    if !classes.seen.insert((class, name.to_owned())) {
        return None;
    }
    let decl = Decl::new(name, kind, !name.starts_with('_'))?;
    let parts = if several {
        others(line, tail, kind)
    } else {
        Vec::new()
    };
    Some(decl.with_parts(parts))
}

/// Words that start a line without naming what it assigns.
const KEYWORDS: &[&str] = &[
    "if", "elif", "else", "for", "while", "with", "try", "except", "finally", "return", "yield",
    "raise", "assert", "del", "pass", "import", "from", "global", "nonlocal", "lambda", "match",
    "case", "not", "await", "print",
];

/// The names after the first in `a, b = 1, 2`.
fn others(line: &str, tail: &str, kind: SymbolKind) -> Vec<Part> {
    let names = tail.split('=').next().unwrap_or("");
    split_top(names, b',')
        .into_iter()
        .map(str::trim)
        .filter(|name| !name.is_empty() && ident(name).len() == name.len())
        .map(|name| {
            let start = offset_in(line, name);
            Part::new(name, kind, Place::Beside, (start, start + name.len())).within(line)
        })
        .collect()
}

fn classify(line: &str, indent: usize, parent: Option<SymbolKind>) -> Option<Decl> {
    let header = line;
    let line = line.strip_prefix("async ").unwrap_or(line).trim_start();
    if let Some(rest) = line.strip_prefix("def ") {
        let name = ident(rest.trim_start());
        let kind = if parent == Some(SymbolKind::Class) {
            SymbolKind::Method
        } else {
            SymbolKind::Function
        };
        return Decl::new(name, kind, !name.starts_with('_'));
    }
    if let Some(rest) = line.strip_prefix("class ") {
        let name = ident(rest.trim_start());
        return Decl::new(name, SymbolKind::Class, !name.starts_with('_'));
    }
    if let Some(rest) = line.strip_prefix("type ")
        && rest.contains('=')
        && !rest.trim_start().starts_with('=')
    {
        let name = ident(rest.trim_start());
        return Decl::new(name, SymbolKind::Type, !name.starts_with('_'));
    }
    let name = ident(line);
    let after = line[name.len()..].trim_start();
    let several = after.starts_with(',') && after.contains('=');
    let assigns = (after.starts_with('=') && !after.starts_with("=="))
        || (after.starts_with(':') && after.contains('='))
        || several;
    if name.is_empty() || !assigns || name.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    let constant = name
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    // Inside a module-level `if` or `try` only a constant is worth a name.
    if (indent != 0 && !(parent.is_none() && constant)) || KEYWORDS.contains(&name) {
        return None;
    }
    let kind = match built(after) {
        Some(kind) => kind,
        None if constant => SymbolKind::Const,
        None => SymbolKind::Variable,
    };
    let parts = if several {
        others(header, after, kind)
    } else {
        Vec::new()
    };
    Decl::new(name, kind, !name.starts_with('_')).map(|decl| decl.with_parts(parts))
}

/// The kind of type a call builds: `Point = namedtuple(...)`.
fn built(after: &str) -> Option<SymbolKind> {
    let value = after.rsplit_once('=').map_or(after, |(_, value)| value);
    let callee = value.trim_start().split('(').next()?;
    match callee.rsplit('.').next()? {
        "namedtuple" | "NamedTuple" | "TypedDict" | "make_dataclass" => Some(SymbolKind::Class),
        "NewType" | "TypeVar" | "ParamSpec" | "TypeAliasType" => Some(SymbolKind::Type),
        _ => None,
    }
}

fn indent_width(line: &str) -> usize {
    line.chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .map(|c| if c == '\t' { 4 } else { 1 })
        .sum()
}

fn bracket_balance(line: &str) -> i32 {
    line.bytes().fold(0, |balance, b| match b {
        b'(' | b'[' | b'{' => balance + 1,
        b')' | b']' | b'}' => balance - 1,
        _ => balance,
    })
}
