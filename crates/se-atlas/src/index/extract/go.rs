//! Go outline rules: functions, receiver methods attached to their type,
//! type declarations with their fields and methods, and top-level `var` and
//! `const` bindings, alone or in a group.
use super::{
    members::{Part, Place, offset_in},
    outline::{Decl, Scope, SymbolKind, ident, skip_group},
};

pub(crate) fn classify(header: &str, _raw: &str, scope: Scope) -> Option<Decl> {
    let (word, after) = split_word(header);
    let after = after.trim_start();
    match word {
        "func" => func(after),
        "type" if scope.top_level => type_decl(after),
        "var" if scope.top_level => binding(header, after, SymbolKind::Variable),
        "const" if scope.top_level => binding(header, after, SymbolKind::Const),
        _ => match scope.parent {
            Some(SymbolKind::Struct) => field(header),
            Some(SymbolKind::Interface) if after.starts_with('(') => {
                Decl::new(word, SymbolKind::Method, exported(word))
            }
            _ => None,
        },
    }
}

/// The keyword of a `const (`, `var (` or `type (` group whose header spans
/// `header`.
pub(crate) fn group_word(masked: &str, header: (usize, usize)) -> Option<&'static str> {
    let text = masked.get(header.0..header.1)?;
    ["const", "var", "type"]
        .into_iter()
        .find(|word| *word == text)
}

/// One line of a group, read as if its keyword led it.
pub(crate) fn grouped(word: &str, line: &str, scope: Scope) -> Option<Decl> {
    match word {
        "type" => type_decl(line).filter(|_| scope.top_level),
        "var" => binding(line, line, SymbolKind::Variable),
        _ => binding(line, line, SymbolKind::Const),
    }
}

/// `Name Type`, `A, B Type`, or an embedded `*pkg.Type`, whose name is the
/// type's own.
fn field(header: &str) -> Option<Decl> {
    let name = ident(header);
    let tail = header[name.len()..].trim_start();
    let generic = header[name.len()..].starts_with('[');
    if name.is_empty() || tail.is_empty() || generic || tail.starts_with(['.', '`', '"']) {
        let path = header
            .trim_start_matches('*')
            .split(|c: char| c.is_whitespace() || matches!(c, '[' | '`' | '"'))
            .next()?;
        let name = path.rsplit('.').next().filter(|name| is_go_ident(name))?;
        return Decl::new(name, SymbolKind::Field, exported(name));
    }
    let parts = listed(header, tail, SymbolKind::Field);
    Decl::new(name, SymbolKind::Field, exported(name)).map(|decl| decl.with_parts(parts))
}

/// The names after the first in `a, b, c Type` or `a, b = 1, 2`.
fn listed(header: &str, mut tail: &str, kind: SymbolKind) -> Vec<Part> {
    let mut out = Vec::new();
    while let Some(rest) = tail.strip_prefix(',') {
        let rest = rest.trim_start();
        let name = ident(rest);
        if name.is_empty() {
            break;
        }
        let start = offset_in(header, rest);
        if name != "_" {
            let span = (start, start + name.len());
            out.push(Part::new(name, kind, Place::Beside, span).within(header));
        }
        tail = rest[name.len()..].trim_start();
    }
    out
}

fn exported(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_uppercase)
}

fn func(after: &str) -> Option<Decl> {
    if !after.starts_with('(') {
        let name = ident(after);
        return Decl::new(name, SymbolKind::Function, exported(name));
    }
    let rest = skip_group(after, b'(', b')');
    let receiver = after[1..after.len() - rest.len()].trim_end_matches(')');
    let owner = receiver
        .split_whitespace()
        .last()
        .map(|ty| ident(ty.trim_start_matches('*')))
        .unwrap_or("");
    let name = ident(rest.trim_start());
    let mut decl = Decl::new(name, SymbolKind::Method, exported(name))?;
    decl.owner = (!owner.is_empty()).then(|| owner.to_owned());
    Some(decl)
}

fn type_decl(after: &str) -> Option<Decl> {
    let name = ident(after);
    let mut rest = after[name.len()..].trim_start();
    if rest.starts_with('[') {
        rest = skip_group(rest, b'[', b']').trim_start();
    }
    let kind = match split_word(rest).0 {
        "struct" => SymbolKind::Struct,
        "interface" => SymbolKind::Interface,
        _ => SymbolKind::Type,
    };
    Decl::new(name, kind, exported(name))
}

fn binding(header: &str, after: &str, kind: SymbolKind) -> Option<Decl> {
    let name = ident(after);
    if name == "_" {
        return None;
    }
    let parts = listed(header, after[name.len()..].trim_start(), kind);
    Decl::new(name, kind, exported(name)).map(|decl| decl.with_parts(parts))
}

fn split_word(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    let end = text
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    (&text[..end], &text[end..])
}

/// Extract the Go `package <name>` identifier from comment/string-masked Go source.
pub(crate) fn package_name(masked: &str) -> Option<&str> {
    let trimmed = masked.trim_start();
    let rest = trimmed.strip_prefix("package")?;
    let first = rest.as_bytes().first().copied()?;
    if !first.is_ascii_whitespace() {
        return None;
    }
    let after = rest.trim_start();
    let end = after
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(after.len());
    let name = &after[..end];
    (!name.is_empty()).then_some(name)
}

pub(crate) fn is_go_ident(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_alphabetic() || first == '_') && chars.all(|c| c.is_alphanumeric() || c == '_')
}

pub(crate) fn default_pkg_segment(import_path: &str) -> Option<&str> {
    let mut parts = import_path.trim_end_matches('/').rsplit('/');
    let last = parts.next().filter(|s| !s.is_empty())?;
    let is_major_version = last
        .strip_prefix('v')
        .and_then(|d| d.parse::<u32>().ok())
        .is_some_and(|n| n >= 2);
    if is_major_version && let Some(prev) = parts.next().filter(|s| !s.is_empty()) {
        return Some(prev);
    }
    Some(last)
}

fn parse_go_import_segment<'a>(
    raw: &'a str,
    masked: &'a str,
    mut pos: usize,
    end: usize,
    out: &mut Vec<(&'a str, &'a str)>,
) {
    while let Some(rel_open) = masked.get(pos..end).and_then(|s| s.find(['"', '`'])) {
        let open = pos + rel_open;
        let Some(&quote) = masked.as_bytes().get(open) else {
            break;
        };
        let Some(rel_close) = masked.get(open + 1..).and_then(|s| s.find(quote as char)) else {
            break;
        };
        let close = open + 1 + rel_close;
        if let Some(import_path) = raw.get(open + 1..close)
            && !import_path.is_empty()
        {
            let prefix = masked
                .get(pos..open)
                .map_or("", |s| s.rsplit(';').next().unwrap_or(s).trim());
            out.push((prefix, import_path));
        }
        pos = close + 1;
        if pos >= end {
            break;
        }
    }
}

/// Extract `(prefix, import_path)` pairs from Go `import` declarations.
pub(crate) fn parse_go_import_entries<'a>(
    raw: &'a str,
    masked: &'a str,
) -> Vec<(&'a str, &'a str)> {
    let bytes = masked.as_bytes();
    let is_id = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut entries = Vec::new();
    for (at, _) in masked.match_indices("import") {
        let before_ok = at.checked_sub(1).is_none_or(|p| !is_id(bytes[p]));
        let after_ok = bytes.get(at + 6).is_none_or(|&b| !is_id(b));
        if !before_ok || !after_ok {
            continue;
        }
        let rest = masked[at + 6..].trim_start();
        let start = masked.len() - rest.len();
        if rest.starts_with('(') {
            let body_start = start + 1;
            let end = masked[body_start..]
                .find(')')
                .map_or(masked.len(), |c| body_start + c);
            let mut seg_start = body_start;
            for (rel, b) in masked.as_bytes()[body_start..end].iter().enumerate() {
                if matches!(b, b'\n' | b';') {
                    let seg_end = body_start + rel;
                    parse_go_import_segment(raw, masked, seg_start, seg_end, &mut entries);
                    seg_start = seg_end + 1;
                }
            }
            parse_go_import_segment(raw, masked, seg_start, end, &mut entries);
        } else {
            let end = masked[start..]
                .find('\n')
                .map_or(masked.len(), |c| start + c);
            parse_go_import_segment(raw, masked, start, end, &mut entries);
        }
    }
    entries
}
