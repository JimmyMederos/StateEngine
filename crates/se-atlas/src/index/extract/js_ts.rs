//! JavaScript and TypeScript outline rules: functions, classes and members,
//! interfaces, type aliases, enums, namespaces, and arrow functions bound to
//! `const`/`let`/`var`.
use super::outline::{Decl, Scope, SymbolKind, ident, keyword, skip_group};

const MODIFIERS: &[&str] = &[
    "export",
    "default",
    "declare",
    "abstract",
    "async",
    "public",
    "private",
    "protected",
    "static",
    "readonly",
    "override",
    "accessor",
];

const NOT_MEMBERS: &[&str] = &[
    "if", "for", "while", "switch", "catch", "return", "function", "new", "await", "typeof",
    "with", "do", "else", "try", "super", "this",
];

pub(crate) fn classify(header: &str, _raw: &str, scope: Scope) -> Option<Decl> {
    let text = strip_decorators(header);
    let exported = keyword(text, "export").is_some() && scope.top_level;
    let mut default_export = false;
    let mut rest = text;
    loop {
        let (word, after) = split_word(rest);
        if !MODIFIERS.contains(&word) {
            break;
        }
        if exported && word == "default" {
            default_export = true;
        }
        rest = after;
    }
    let (word, after) = split_word(rest);
    let named = |kind| Decl::new(ident(after.trim_start()), kind, exported);
    let mut decl = match word {
        "function" | "function*" => {
            let name = ident(after.trim_start().trim_start_matches('*').trim_start());
            Decl::new(or_default(name), SymbolKind::Function, exported)
        }
        "class" => {
            let name = ident(after.trim_start());
            let name = if matches!(name, "extends" | "implements") {
                ""
            } else {
                name
            };
            Decl::new(or_default(name), SymbolKind::Class, exported)
        }
        "interface" => named(SymbolKind::Interface),
        "enum" => named(SymbolKind::Enum),
        "namespace" | "module" => named(SymbolKind::Namespace),
        "type" if after.contains('=') => named(SymbolKind::Type),
        "const" | "let" | "var" => binding(word, after, scope, exported),
        _ if scope.in_type() => member(rest),
        _ => None,
    }?;
    if default_export {
        decl.default_export = true;
        decl.named_export = false;
    }
    Some(decl)
}

/// Mark top-level declarations exported via standalone `export default <ident>;`.
pub(crate) fn mark_default_exports(masked: &str, symbols: &mut [super::outline::Symbol]) {
    let mut depth = 0i32;
    for line in masked.lines() {
        let at_top = depth == 0;
        for b in line.bytes() {
            match b {
                b'{' => depth += 1,
                b'}' => depth = (depth - 1).max(0),
                _ => {}
            }
        }
        if !at_top {
            continue;
        }
        let Some(after_export) = keyword(line.trim_start(), "export") else {
            continue;
        };
        let Some(after_default) = keyword(after_export.trim_start(), "default") else {
            continue;
        };
        let tail = after_default.trim_start();
        let name = ident(tail);
        if name.is_empty()
            || matches!(
                name,
                "function" | "async" | "class" | "interface" | "abstract"
            )
        {
            continue;
        }
        let after_name = tail[name.len()..].trim_start();
        if after_name.is_empty()
            || after_name.starts_with(';')
            || keyword(after_name, "as").is_some()
            || keyword(after_name, "satisfies").is_some()
        {
            for sym in symbols.iter_mut() {
                if sym.parent.is_none() && sym.name == name {
                    sym.exported = true;
                    sym.default_export = true;
                }
            }
        }
    }
}

fn or_default(name: &str) -> &str {
    if name.is_empty() { "default" } else { name }
}

fn binding(word: &str, after: &str, scope: Scope, exported: bool) -> Option<Decl> {
    let after = after.trim_start();
    if let Some(rest) = keyword(after, "enum") {
        return Decl::new(ident(rest.trim_start()), SymbolKind::Enum, exported);
    }
    let name = ident(after);
    let function = assigned(after).is_some_and(function_value);
    let kind = if function {
        SymbolKind::Function
    } else if !scope.top_level {
        return None;
    } else if word == "const" {
        SymbolKind::Const
    } else {
        SymbolKind::Variable
    };
    Decl::new(name, kind, exported)
}

/// The value after a binding's own `=`: the first outside brackets that is
/// not part of `=>`, `==`, `!=`, `<=` or `>=`, so a typed arrow such as
/// `f: (x: T) => T = ...` finds its value rather than its type.
fn assigned(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    for (at, &b) in bytes.iter().enumerate() {
        let before = at.checked_sub(1).map(|p| bytes[p]);
        match b {
            b'(' | b'<' | b'{' | b'[' => depth += 1,
            b')' | b'}' | b']' => depth -= 1,
            b'>' if before != Some(b'=') => depth -= 1,
            b'=' if depth <= 0
                && !matches!(bytes.get(at + 1), Some(b'>' | b'='))
                && !matches!(before, Some(b'=' | b'!' | b'<' | b'>')) =>
            {
                return Some(text[at + 1..].trim_start());
            }
            _ => {}
        }
    }
    None
}

/// Whether a bound value is itself a function: `function`, or an arrow whose
/// parameters lead the value. A callback passed to a call (`list.map(x =>
/// ...)`) does not make the binding a function.
fn function_value(value: &str) -> bool {
    let value = keyword(value, "async").map_or(value, str::trim_start);
    if keyword(value, "function").is_some() {
        return true;
    }
    let value = skip_group(value, b'<', b'>').trim_start();
    let rest = if value.starts_with('(') {
        skip_group(value, b'(', b')')
    } else {
        &value[ident(value).len()..]
    }
    .trim_start();
    rest.starts_with("=>") || (rest.starts_with(':') && rest.contains("=>"))
}

fn member(rest: &str) -> Option<Decl> {
    let rest = rest.trim_start();
    let (word, after) = split_word(rest);
    let candidate = if matches!(word, "get" | "set") && !ident(after.trim_start()).is_empty() {
        after.trim_start()
    } else {
        rest
    };
    let name = ident(candidate.trim_start_matches(['*', '#']));
    if name.is_empty() || NOT_MEMBERS.contains(&name) {
        return None;
    }
    let tail = candidate.trim_start_matches(['*', '#'])[name.len()..]
        .trim_start()
        .trim_start_matches(['?', '!'])
        .trim_start();
    let tail = if tail.starts_with('<') {
        skip_group(tail, b'<', b'>').trim_start()
    } else {
        tail
    };
    let method = tail.starts_with('(')
        || (tail.starts_with(['=', ':']) && assigned(tail).is_some_and(function_value));
    method
        .then(|| Decl::new(name, SymbolKind::Method, false))
        .flatten()
}

fn strip_decorators(mut text: &str) -> &str {
    loop {
        text = text.trim_start();
        let Some(rest) = text.strip_prefix('@') else {
            return text;
        };
        let name_len = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.' || c == '$'))
            .unwrap_or(rest.len());
        let after = rest[name_len..].trim_start();
        text = if after.starts_with('(') {
            skip_group(after, b'(', b')')
        } else {
            after
        };
    }
}

fn split_word(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    let end = text
        .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$' || c == '*'))
        .unwrap_or(text.len());
    (&text[..end], &text[end..])
}

#[cfg(test)]
mod tests {
    use super::super::{Grammar, lex, outline};
    use super::SymbolKind;

    #[test]
    fn blocks_inside_parameters_keep_the_declaration() {
        let text = "export async function scan(target, deps = {}) {\n  const at = `${a.b()}${sep}`;\n  return { at };\n}\nexport function next({ a } = {}, done = () => {}) {}\nconst list = items.map((item) => { return item; });\nconst pick = async (x = {}) => x;\n";
        let masked = lex::mask_for(Grammar::JavaScript, text);
        let (symbols, _) = outline::outline(Grammar::JavaScript, text, &masked);
        let found: Vec<_> = symbols
            .iter()
            .map(|s| (s.name.as_str(), s.kind, s.line, s.end_line, s.exported))
            .collect();
        assert_eq!(
            found,
            [
                ("scan", SymbolKind::Function, 1, 4, true),
                ("next", SymbolKind::Function, 5, 5, true),
                ("list", SymbolKind::Const, 6, 6, false),
                ("pick", SymbolKind::Function, 7, 7, false),
            ]
        );
    }
}
