//! JavaScript and TypeScript outline rules: functions, classes and members,
//! interfaces, type aliases, enums, namespaces, and arrow functions bound to
//! `const`/`let`/`var`.
pub(super) mod members;
pub(crate) mod projects;
mod settings;
pub(super) mod type_args;

use super::outline::{Decl, Scope, SymbolKind, find_word, ident, keyword, skip_group};
use super::reexport::ReexportSpec;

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

pub(crate) fn classify(header: &str, _raw: &str, scope: Scope) -> Option<Decl> {
    let text = strip_decorators(header);
    let exported = keyword(text, "export").is_some() && scope.top_level;
    let mut default_export = false;
    let mut rest = text;
    loop {
        // `readonly default: T` declares a property named by a keyword.
        if members::is_property(rest, scope) {
            return members::member(rest, scope);
        }
        let (word, after) = split_word(rest);
        if !MODIFIERS.contains(&word) {
            break;
        }
        if exported && word == "default" {
            default_export = true;
        }
        rest = after.trim_start();
    }
    let (word, after) = split_word(rest);
    let named = |kind| Decl::new(ident(after.trim_start()), kind, exported);
    let mut decl = match word {
        "function" | "function*" => {
            let name = ident(after.trim_start().trim_start_matches('*').trim_start());
            Decl::new(or_default(name), SymbolKind::Function, exported)
        }
        // `class="..."` is a markup attribute.
        "class" if !after.trim_start().starts_with('=') => {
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
        "namespace" | "module" if !after.starts_with('.') => named(SymbolKind::Namespace),
        "type" if after.contains('=') => named(SymbolKind::Type),
        "const" | "let" | "var" => binding(header, word, scope, exported),
        "" if default_export && !scope.statement => {
            Decl::new("default", SymbolKind::Const, exported)
        }
        _ if scope.top_level => members::assigned_member(rest),
        _ => members::member(rest, scope),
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

fn binding(header: &str, word: &str, scope: Scope, exported: bool) -> Option<Decl> {
    // The keyword is the first whole word spelled so: only modifiers and
    // decorators stand before it.
    let start = find_word(header, word)? + word.len();
    let after = header[start..].trim_start();
    if let Some(rest) = keyword(after, "enum") {
        return Decl::new(ident(rest.trim_start()), SymbolKind::Enum, exported);
    }
    let outer = scope.outer();
    let plain = if word == "const" {
        SymbolKind::Const
    } else {
        SymbolKind::Variable
    };
    if after.starts_with(['{', '[']) {
        return outer
            .then(|| members::unpacked(header, after, plain, exported))
            .flatten();
    }
    let kind = match assigned(after) {
        Some(value) if function_value(value) => SymbolKind::Function,
        Some(value) if outer && keyword(value, "class").is_some() => SymbolKind::Class,
        _ if outer => plain,
        _ => return None,
    };
    let more = if outer {
        members::listed(header, after, plain)
    } else {
        Vec::new()
    };
    Decl::new(ident(after), kind, exported).map(|decl| decl.with_parts(more))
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
    let value = type_args::skip(value).trim_start();
    let rest = if value.starts_with('(') {
        skip_group(value, b'(', b')')
    } else {
        &value[ident(value).len()..]
    }
    .trim_start();
    rest.starts_with("=>") || (rest.starts_with(':') && rest.contains("=>"))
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

/// One dynamic `import('<spelling>')` or `require('<spelling>')` call site.
pub(crate) struct DynamicCall<'t> {
    pub spelling: &'t str,
    pub spec: ReexportSpec,
    /// Byte offset of `default` in `masked` when this call directly chains `.default` / `?.default`.
    pub default_offset: Option<usize>,
}

/// Shared recognizer for JS/TS dynamic `import()` / `require()` calls used by both
/// extraction and reference scanning so both agree on grouping parens and multiline calls.
pub(crate) fn js_dynamic_calls<'t>(raw: &'t str, masked: &str) -> Vec<DynamicCall<'t>> {
    let mut out = Vec::new();
    let bytes = masked.as_bytes();
    let ident = super::declared::ident_byte;
    for call in ["require", "import"] {
        for (at, _) in masked.match_indices(call) {
            let prev_b = at.checked_sub(1).map(|p| bytes[p]);
            let next_b = bytes.get(at + call.len()).copied();
            if prev_b.is_some_and(|b| ident(b) || b == b'#') || next_b.is_some_and(ident) {
                continue;
            }
            let before = masked[..at].trim_end();
            if (before.ends_with('.') && !before.ends_with("..")) || before.ends_with('#') {
                continue;
            }
            let rest = &masked[at + call.len()..];
            let Some(open_ws) = rest.strip_prefix('(').map(str::trim_start) else {
                continue;
            };
            let quote = at + call.len() + (rest.len() - open_ws.len());
            let Some(&q) = bytes
                .get(quote)
                .filter(|b| matches!(b, b'\'' | b'"' | b'`'))
            else {
                continue;
            };
            let Some(rel_close) = masked[quote + 1..].find(q as char) else {
                continue;
            };
            let close_quote = quote + 1 + rel_close;
            let Some(spelling) = raw.get(quote + 1..close_quote) else {
                continue;
            };
            let (spec, default_offset) = parse_js_dynamic_binding(masked, at, close_quote + 1);
            out.push(DynamicCall {
                spelling,
                spec,
                default_offset,
            });
        }
    }
    out
}

fn parse_js_dynamic_binding(
    masked: &str,
    call_at: usize,
    after_quote: usize,
) -> (ReexportSpec, Option<usize>) {
    let mut spec = ReexportSpec::default();
    let Some(close_call) = matching_close_paren(masked, after_quote) else {
        spec.import_wildcard = true;
        return (spec, None);
    };
    let mut before = masked[..call_at].trim_end();
    let mut grouping_parens = 0usize;
    loop {
        if let Some(rest) = before.strip_suffix('(')
            && is_grouping_paren(rest)
        {
            grouping_parens += 1;
            before = rest.trim_end();
        } else if let Some(rest) = before.strip_suffix("await").filter(|r| {
            r.as_bytes()
                .last()
                .is_none_or(|b| !super::declared::ident_byte(*b))
        }) {
            before = rest.trim_end();
        } else {
            break;
        }
    }
    let mut pos = skip_ascii_ws(masked, close_call + 1);
    let mut closed = 0usize;
    while closed < grouping_parens && !masked[pos..].starts_with(['.', '?']) {
        if !masked[pos..].starts_with(')') {
            break;
        }
        closed += 1;
        pos = skip_ascii_ws(masked, pos + 1);
    }
    if let Some(offset) = dot_default_offset(masked, pos) {
        spec.dynamic_default = true;
        return (spec, Some(offset));
    }
    if closed != grouping_parens || masked[pos..].starts_with(['.', '?', '(', '[']) {
        spec.import_wildcard = true;
        return (spec, None);
    }
    let Some(lhs) = before
        .strip_suffix('=')
        .filter(|p| !p.ends_with(['=', '!', '<', '>']))
    else {
        spec.import_wildcard = true;
        return (spec, None);
    };
    let ident = trailing_word(lhs.trim_end()).map_or("", |(word, _)| word);
    if !ident.is_empty() && ident != "default" {
        spec.import_namespaces.push(ident.to_owned());
    } else {
        spec.import_wildcard = true;
    }
    (spec, None)
}

const MAX_SCAN_WINDOW: usize = 4096;

fn matching_close_paren(masked: &str, start: usize) -> Option<usize> {
    let mut depth = 1usize;
    for (rel, b) in masked
        .as_bytes()
        .get(start..)?
        .iter()
        .take(MAX_SCAN_WINDOW)
        .enumerate()
    {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(start + rel);
                }
            }
            _ => {}
        }
    }
    None
}

fn skip_ascii_ws(text: &str, mut pos: usize) -> usize {
    let bytes = text.as_bytes();
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

/// Whether the `(` after `before_open` groups an expression rather than calls
/// what stands before it. `of (x)` and `>> (x)` are told from `of(x)` and
/// `wrap<T>(x)` by the blank people write there.
fn is_grouping_paren(before_open: &str) -> bool {
    let trimmed = before_open.trim_end();
    let glued = trimmed.len() == before_open.len();
    let Some(last) = trimmed.chars().next_back() else {
        return true;
    };
    match last {
        ')' => return is_control_header_close(trimmed),
        ']' | '\'' | '"' | '`' | '.' => return false,
        '>' if glued && !trimmed.ends_with("=>") => return false,
        _ => {}
    }
    trailing_word(trimmed).is_none_or(|(word, after_dot)| {
        !after_dot && (is_expr_prefix_keyword(word) || word == "of" && !glued)
    })
}

fn is_expr_prefix_keyword(word: &str) -> bool {
    matches!(
        word,
        "return"
            | "await"
            | "yield"
            | "typeof"
            | "void"
            | "delete"
            | "throw"
            | "case"
            | "in"
            | "instanceof"
            | "else"
            | "do"
            | "new"
    )
}

fn trailing_word(trimmed: &str) -> Option<(&str, bool)> {
    let is_id = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    if !trimmed.chars().next_back().is_some_and(is_id) {
        return None;
    }
    let at = trimmed
        .char_indices()
        .rev()
        .find(|(_, c)| !is_id(*c))
        .map_or(0, |(i, c)| i + c.len_utf8());
    let after_dot = trimmed[..at].trim_end().ends_with('.');
    Some((&trimmed[at..], after_dot))
}

/// Whether the `)` that ends `trimmed` closes the head of a statement.
fn is_control_header_close(trimmed: &str) -> bool {
    let near = trimmed.len().saturating_sub(MAX_SCAN_WINDOW);
    let near = &trimmed[trimmed.ceil_char_boundary(near)..];
    let mut depth = 0usize;
    let open = near.bytes().rposition(|byte| {
        match byte {
            b')' => depth += 1,
            b'(' => depth = depth.saturating_sub(1),
            _ => {}
        }
        depth == 0
    });
    let head = open.and_then(|open| trailing_word(near[..open].trim_end()));
    head.is_some_and(|(word, after_dot)| {
        !after_dot && matches!(word, "if" | "while" | "for" | "with" | "await")
    })
}

fn dot_default_offset(masked: &str, pos: usize) -> Option<usize> {
    let mut pos = skip_ascii_ws(masked, pos);
    let bytes = masked.as_bytes();
    if bytes.get(pos) == Some(&b'?') {
        pos = skip_ascii_ws(masked, pos + 1);
    }
    if bytes.get(pos) != Some(&b'.') || bytes.get(pos + 1) == Some(&b'.') {
        return None;
    }
    pos = skip_ascii_ws(masked, pos + 1);
    if !masked[pos..].starts_with("default") {
        return None;
    }
    let end = pos + "default".len();
    let ends_later = super::declared::ident_byte;
    if bytes.get(end).copied().is_some_and(ends_later) {
        return None;
    }
    Some(pos)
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

    #[test]
    fn property_and_private_member_require_and_import_calls_are_ignored() {
        let src = "obj.require('./fake');
loader?.import('./fake2');
class C {
    #require(p: string) { return p; }
    #import(p: string) { return p; }
    run() { this.#require('./fake3'); this.#import('./fake4'); }
}
const real = require('./real');
const dynMod = import('./dyn');
";
        let masked = lex::mask_for(Grammar::TypeScript, src);
        let spellings: Vec<&str> = super::js_dynamic_calls(src, &masked)
            .into_iter()
            .map(|c| c.spelling)
            .collect();
        assert_eq!(spellings, ["./real", "./dyn"]);
    }
}
