//! JavaScript and TypeScript outline rules: functions, classes and members,
//! interfaces, type aliases, enums, namespaces, and arrow functions bound to
//! `const`/`let`/`var`.
pub(crate) mod projects;
mod settings;
pub(super) mod type_args;

use super::outline::{Decl, Scope, SymbolKind, ident, keyword, skip_group};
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
    let value = type_args::skip(value).trim_start();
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
        type_args::skip(tail).trim_start()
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
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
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
                .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$'))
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
    let lhs = lhs.trim_end();
    let is_id = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let id_start = lhs
        .char_indices()
        .rev()
        .find(|(_, c)| !is_id(*c))
        .map_or(0, |(i, c)| i + c.len_utf8());
    let ident = &lhs[id_start..];
    if !ident.is_empty() && ident != "default" {
        spec.import_namespaces.push(ident.to_owned());
    } else {
        spec.import_wildcard = true;
    }
    (spec, None)
}

const MAX_SCAN_WINDOW: usize = 4096;

fn tail_window(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len() - max_bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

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

fn is_grouping_paren(before_open: &str) -> bool {
    let trimmed = before_open.trim_end();
    let Some(last) = trimmed.chars().next_back() else {
        return true;
    };
    if last == ')' {
        return is_control_header_close(trimmed);
    }
    if matches!(last, ']' | '\'' | '"' | '`' | '.') {
        return false;
    }
    if last == '>' && !trimmed.ends_with("=>") && is_ts_type_args(trimmed) {
        return false;
    }
    let Some((word, after_dot)) = trailing_word(trimmed) else {
        return true;
    };
    if after_dot {
        return false;
    }
    if is_expr_prefix_keyword(word) {
        return true;
    }
    word == "of" && is_for_of_header(&trimmed[..trimmed.len() - word.len()])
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

fn is_control_header_close(trimmed: &str) -> bool {
    let trimmed = tail_window(trimmed, MAX_SCAN_WINDOW);
    let mut depth = 0usize;
    let mut open_at = None;
    for (i, b) in trimmed.bytes().enumerate().rev() {
        match b {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    open_at = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(open) = open_at else {
        return false;
    };
    let head = trimmed[..open].trim_end();
    let Some((word, after_dot)) = trailing_word(head) else {
        return false;
    };
    if after_dot {
        return false;
    }
    if matches!(word, "if" | "while" | "for" | "with") {
        return true;
    }
    if word == "await" {
        let before_await = head[..head.len() - word.len()].trim_end();
        return matches!(trailing_word(before_await), Some(("for", false)));
    }
    false
}

fn is_for_of_header(before_of: &str) -> bool {
    let before_of = tail_window(before_of, MAX_SCAN_WINDOW);
    let (mut paren_depth, mut brace_depth, mut bracket_depth) = (0usize, 0usize, 0usize);
    let mut open_at = None;
    for (i, b) in before_of.bytes().enumerate().rev() {
        match b {
            b')' => paren_depth += 1,
            b'(' if paren_depth > 0 => paren_depth -= 1,
            b'(' if brace_depth == 0 && bracket_depth == 0 => {
                open_at = Some(i);
                break;
            }
            b'}' => brace_depth += 1,
            b'{' if brace_depth > 0 => brace_depth -= 1,
            b']' => bracket_depth += 1,
            b'[' if bracket_depth > 0 => bracket_depth -= 1,
            b';' | b'{' | b'[' if paren_depth == 0 && brace_depth == 0 && bracket_depth == 0 => {
                return false;
            }
            _ => {}
        }
    }
    let Some(open) = open_at else {
        return false;
    };
    let head = before_of[..open].trim_end();
    let is_for = match trailing_word(head) {
        Some(("for", false)) => true,
        Some(("await", false)) => {
            let before_await = head[..head.len() - "await".len()].trim_end();
            matches!(trailing_word(before_await), Some(("for", false)))
        }
        _ => false,
    };
    is_for && is_for_of_lhs(before_of[open + 1..].trim())
}

fn is_for_of_lhs(lhs: &str) -> bool {
    let mut rest = lhs;
    for kw in ["const", "let", "var", "using"] {
        if let Some(tail) = rest.strip_prefix(kw)
            && tail
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'[' | b'{'))
        {
            rest = tail.trim_start();
            break;
        }
    }
    if rest.is_empty() {
        return false;
    }
    let Some(mut tail) = consume_lhs_head(rest) else {
        return false;
    };
    loop {
        tail = tail.trim_start();
        if let Some(after_dot) = tail.strip_prefix('.') {
            let after_dot = after_dot.trim_start();
            let Some(next) = consume_ident(after_dot) else {
                return false;
            };
            tail = next;
        } else if tail.starts_with('[') {
            let Some(next) = consume_balanced(tail, b'[', b']') else {
                return false;
            };
            tail = next;
        } else {
            return tail.is_empty();
        }
    }
}

fn consume_lhs_head(text: &str) -> Option<&str> {
    if text.starts_with('[') {
        consume_balanced(text, b'[', b']')
    } else if text.starts_with('{') {
        consume_balanced(text, b'{', b'}')
    } else {
        consume_ident(text)
    }
}

fn consume_ident(text: &str) -> Option<&str> {
    let is_id = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let end = text
        .char_indices()
        .find(|(_, c)| !is_id(*c))
        .map_or(text.len(), |(i, _)| i);
    (end > 0).then(|| &text[end..])
}

fn consume_balanced(text: &str, open: u8, close: u8) -> Option<&str> {
    let mut depth = 0usize;
    for (i, &b) in text.as_bytes().iter().enumerate() {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(&text[i + 1..]);
            }
        }
    }
    None
}

fn is_ts_type_args(trimmed: &str) -> bool {
    let trimmed = tail_window(trimmed, MAX_SCAN_WINDOW);
    let bytes = trimmed.as_bytes();
    let mut angle_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut open_at = None;
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b')' => paren_depth += 1,
            b'(' if paren_depth > 0 => paren_depth -= 1,
            b'(' => return false,
            _ if paren_depth > 0 => {}
            b'>' if i > 0 && bytes[i - 1] == b'=' => {
                i -= 1;
            }
            b'>' => angle_depth += 1,
            b'<' if i > 0 && bytes[i - 1] == b'<' && !is_generic_fn_type_open(trimmed, i) => {
                return false;
            }
            b'<' => {
                angle_depth -= 1;
                if angle_depth == 0 {
                    open_at = Some(i);
                    break;
                }
            }
            b';' | b'=' => return false,
            b'&' if i > 0 && bytes[i - 1] == b'&' => return false,
            b'|' if i > 0 && bytes[i - 1] == b'|' => return false,
            _ => {}
        }
    }
    let Some(open) = open_at else {
        return false;
    };
    let before_open = trimmed[..open].trim_end();
    let callee = before_open
        .strip_suffix('.')
        .and_then(|r| r.trim_end().strip_suffix('?'))
        .map_or(before_open, str::trim_end);
    if callee.ends_with([')', ']']) {
        return true;
    }
    matches!(
        trailing_word(callee),
        Some((word, after_dot)) if after_dot || !is_expr_prefix_keyword(word)
    )
}

fn is_generic_fn_type_open(trimmed: &str, open: usize) -> bool {
    let bytes = trimmed.as_bytes();
    let mut depth = 0usize;
    for (rel, &b) in bytes.get(open..).unwrap_or_default().iter().enumerate() {
        match b {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    let next = skip_ascii_ws(trimmed, open + rel + 1);
                    return bytes.get(next) == Some(&b'(');
                }
            }
            _ => {}
        }
    }
    false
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
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    if bytes.get(end).copied().is_some_and(is_ident) {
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
