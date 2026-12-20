//! Re-export binding parsing, merging, and canonical SQLite encoding.
//!
//! Represents wildcard re-exports (`pub use m::*;`, `export * from './m'`),
//! explicit `(source, exported)` bindings (`pub use m::{A, X as Y};`,
//! `export { A, X as Y, default as Z } from './m'`), and namespace bindings
//! (`export * as ns from './m'`) without lossy collapse when combined on one
//! import spelling.

/// Structured re-export and consumer default-import metadata for one `(file, spelling)` edge.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReexportSpec {
    /// Wildcard re-export (`export * from './m'`, `pub use m::*;`).
    pub wildcard: bool,
    /// Explicit `(source, exported)` symbol bindings.
    pub bindings: Vec<(String, String)>,
    /// Namespace bindings (`export * as ns from './m'`), binding the module under `ns`.
    pub namespaces: Vec<String>,
    /// Local identifiers bound to this module's `default` export via `import`.
    pub import_defaults: Vec<String>,
    /// Local namespace identifiers bound via `import * as ns from './m'`.
    pub import_namespaces: Vec<String>,
    /// Whether this edge directly chains `.default` / `?.default` on `import()` / `require()`.
    pub dynamic_default: bool,
}

impl ReexportSpec {
    pub fn wildcard() -> Self {
        Self {
            wildcard: true,
            ..Self::default()
        }
    }

    /// Whether this edge carries any re-export forwarding semantics.
    pub fn has_reexport(&self) -> bool {
        self.wildcard || !self.bindings.is_empty() || !self.namespaces.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        !self.has_reexport()
            && self.import_defaults.is_empty()
            && self.import_namespaces.is_empty()
            && !self.dynamic_default
    }

    /// Union `other` into `self` without collapsing explicit aliases or
    /// namespace bindings into a wildcard.
    pub fn merge(&mut self, other: Self) {
        self.wildcard |= other.wildcard;
        merge_sorted(&mut self.bindings, other.bindings);
        merge_sorted(&mut self.namespaces, other.namespaces);
        merge_sorted(&mut self.import_defaults, other.import_defaults);
        merge_sorted(&mut self.import_namespaces, other.import_namespaces);
        self.dynamic_default |= other.dynamic_default;
    }

    /// Canonical encoding for `imp.reexport_names`:
    /// - `*` for wildcard
    /// - `*=<ns>` for each re-exported namespace binding
    /// - `<src>` or `<src>=<alias>` for each explicit re-export binding
    /// - `<default=<local>` for each consumer default import binding
    /// - `<*=<ns>` for each consumer namespace import binding
    pub fn encode(&self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let mut lines = Vec::new();
        if self.wildcard {
            lines.push("*".to_owned());
        }
        for ns in sorted_unique(&self.namespaces) {
            lines.push(format!("*={ns}"));
        }
        let mut bindings: Vec<(&str, &str)> = self
            .bindings
            .iter()
            .map(|(src, alias)| (src.as_str(), alias.as_str()))
            .collect();
        bindings.sort_unstable();
        bindings.dedup();
        for (src, alias) in bindings {
            if src == alias {
                lines.push(src.to_owned());
            } else {
                lines.push(format!("{src}={alias}"));
            }
        }
        for local in sorted_unique(&self.import_defaults) {
            lines.push(format!("<default={local}"));
        }
        for ns in sorted_unique(&self.import_namespaces) {
            lines.push(format!("<*={ns}"));
        }
        if self.dynamic_default {
            lines.push("<dynamic_default".to_owned());
        }
        Some(lines.join("\n"))
    }

    /// Decode `(imp.reexport, imp.reexport_names)` into a structured spec.
    pub fn decode(is_reexport: bool, raw: Option<&str>) -> Self {
        let Some(raw) = raw else {
            return if is_reexport {
                Self::wildcard()
            } else {
                Self::default()
            };
        };
        let mut spec = Self::default();
        for line in raw.split('\n').filter(|line| !line.is_empty()) {
            if let Some(local) = line.strip_prefix("<default=") {
                if !local.is_empty() {
                    spec.import_defaults.push(local.to_owned());
                }
            } else if let Some(ns) = line.strip_prefix("<*=") {
                if !ns.is_empty() {
                    spec.import_namespaces.push(ns.to_owned());
                }
            } else if line == "<dynamic_default" {
                spec.dynamic_default = true;
            } else if !is_reexport {
                continue;
            } else if line == "*" {
                spec.wildcard = true;
            } else if let Some(ns) = line.strip_prefix("*=") {
                if !ns.is_empty() {
                    spec.namespaces.push(ns.to_owned());
                }
            } else if let Some((src, alias)) = line.split_once('=') {
                if !src.is_empty() && !alias.is_empty() {
                    spec.bindings.push((src.to_owned(), alias.to_owned()));
                }
            } else {
                spec.bindings.push((line.to_owned(), line.to_owned()));
            }
        }
        spec.bindings.sort_unstable();
        spec.bindings.dedup();
        spec.namespaces.sort_unstable();
        spec.namespaces.dedup();
        spec.import_defaults.sort_unstable();
        spec.import_defaults.dedup();
        spec.import_namespaces.sort_unstable();
        spec.import_namespaces.dedup();
        spec
    }
}

fn merge_sorted<T: Ord>(dst: &mut Vec<T>, src: Vec<T>) {
    if !src.is_empty() {
        dst.extend(src);
        dst.sort_unstable();
        dst.dedup();
    }
}

fn sorted_unique(items: &[String]) -> Vec<&str> {
    let mut out: Vec<&str> = items.iter().map(String::as_str).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Merge encoded SQLite `reexport_names` values for rows sharing `(file, spelling)`.
pub(crate) fn merge_encoded(
    dst_reexport: &mut bool,
    dst_raw: &mut Option<String>,
    src_reexport: bool,
    src_raw: Option<String>,
) {
    let mut dst = ReexportSpec::decode(*dst_reexport, dst_raw.as_deref());
    let src = ReexportSpec::decode(src_reexport, src_raw.as_deref());
    dst.merge(src);
    *dst_reexport = dst.has_reexport();
    *dst_raw = dst.encode();
}

/// Parse the clause between JS/TS `export` and the opening quote of `from '...'`.
pub(crate) fn parse_js_clause(clause: &str) -> ReexportSpec {
    let Some(from_at) = last_from_keyword(clause) else {
        return ReexportSpec::default();
    };
    let mut body = clause[..from_at].trim();
    if let Some(rest) = strip_leading_type(body) {
        body = rest;
    }
    if let Some(after_star) = body.strip_prefix('*') {
        let rest = after_star.trim();
        if rest.is_empty() {
            return ReexportSpec::wildcard();
        }
        if let Some(ns) = strip_leading_as(rest).filter(|ns| is_js_ident(ns)) {
            return ReexportSpec {
                namespaces: vec![ns.to_owned()],
                ..ReexportSpec::default()
            };
        }
        return ReexportSpec::default();
    }
    if let (Some(open), Some(close)) = (body.find('{'), body.rfind('}'))
        && open < close
    {
        let mut bindings = Vec::new();
        for item in body[open + 1..close].split(',') {
            let Some(pair) = parse_js_specifier(item) else {
                continue;
            };
            bindings.push(pair);
        }
        bindings.sort_unstable();
        bindings.dedup();
        return ReexportSpec {
            bindings,
            ..ReexportSpec::default()
        };
    }
    if is_js_ident(body) {
        return ReexportSpec {
            bindings: vec![("default".to_owned(), body.to_owned())],
            ..ReexportSpec::default()
        };
    }
    ReexportSpec::default()
}

/// Parse the clause between JS/TS `import` and the opening quote of `from '...'`
/// to retain default-import and namespace-import local bindings on this import edge.
pub(crate) fn parse_js_import_clause(clause: &str) -> ReexportSpec {
    let Some(from_at) = last_from_keyword(clause) else {
        return ReexportSpec::default();
    };
    let mut body = clause[..from_at].trim();
    if let Some(rest) = strip_leading_type(body) {
        body = rest;
    }
    let mut spec = ReexportSpec::default();
    let mut rest = body;
    if !rest.starts_with('{') && !rest.starts_with('*') {
        let (head, tail) = rest.split_once(',').unwrap_or((rest, ""));
        let head = head.trim();
        if is_js_ident(head) && head != "default" {
            spec.import_defaults.push(head.to_owned());
        }
        rest = tail.trim();
    }
    if let Some(after_star) = rest.strip_prefix('*') {
        if let Some(ns) = strip_leading_as(after_star.trim()).filter(|ns| is_js_ident(ns)) {
            spec.import_namespaces.push(ns.to_owned());
        }
    } else if let (Some(open), Some(close)) = (rest.find('{'), rest.rfind('}'))
        && open < close
    {
        for item in rest[open + 1..close].split(',') {
            if let Some((src, alias)) = parse_js_specifier(item)
                && src == "default"
                && alias != "default"
            {
                spec.import_defaults.push(alias);
            }
        }
    }
    spec.import_defaults.sort_unstable();
    spec.import_defaults.dedup();
    spec.import_namespaces.sort_unstable();
    spec.import_namespaces.dedup();
    spec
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
            if prev_b.is_some_and(ident) || next_b.is_some_and(ident) {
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
        return (spec, None);
    }
    let Some(lhs) = before
        .strip_suffix('=')
        .filter(|p| !p.ends_with(['=', '!', '<', '>']))
    else {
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
    }
    (spec, None)
}

fn matching_close_paren(masked: &str, start: usize) -> Option<usize> {
    let mut depth = 1usize;
    for (rel, b) in masked.as_bytes().get(start..)?.iter().enumerate() {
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
    let mut depth = 0usize;
    let mut open_at = None;
    for (i, b) in before_of.bytes().enumerate().rev() {
        match b {
            b')' => depth += 1,
            b'(' if depth > 0 => depth -= 1,
            b'(' => {
                open_at = Some(i);
                break;
            }
            b';' | b'{' | b'}' if depth == 0 => return false,
            _ => {}
        }
    }
    let Some(open) = open_at else {
        return false;
    };
    let head = before_of[..open].trim_end();
    match trailing_word(head) {
        Some(("for", false)) => true,
        Some(("await", false)) => {
            let before_await = head[..head.len() - "await".len()].trim_end();
            matches!(trailing_word(before_await), Some(("for", false)))
        }
        _ => false,
    }
}

fn is_ts_type_args(trimmed: &str) -> bool {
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
            b'<' if i > 0 && bytes[i - 1] == b'<' => return false,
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

fn parse_js_specifier(raw: &str) -> Option<(String, String)> {
    let mut item = raw.trim();
    if item.is_empty() {
        return None;
    }
    if let Some(rest) = strip_leading_type(item)
        && !starts_with_word(rest, "as")
    {
        item = rest;
    }
    let (src, alias) = match split_as_keyword(item) {
        Some((left, right)) => (left.trim(), right.trim()),
        None => (item, item),
    };
    if is_js_ident(src) && is_js_ident(alias) {
        Some((src.to_owned(), alias.to_owned()))
    } else {
        None
    }
}

fn strip_leading_type(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("type")?;
    let next = rest.as_bytes().first().copied()?;
    (next.is_ascii_whitespace() || next == b'{' || next == b'*').then(|| rest.trim_start())
}

fn strip_leading_as(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("as")?;
    let next = rest.as_bytes().first().copied()?;
    next.is_ascii_whitespace().then(|| rest.trim())
}

fn starts_with_word(text: &str, word: &str) -> bool {
    text.strip_prefix(word)
        .is_some_and(|rest| !rest.as_bytes().first().copied().is_some_and(is_ident_byte))
}

fn last_from_keyword(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    text.rmatch_indices("from").map(|(at, _)| at).find(|&at| {
        let before = at.checked_sub(1).map(|p| bytes[p]);
        let after = bytes.get(at + 4).copied();
        !before.is_some_and(is_ident_byte) && !after.is_some_and(is_ident_byte)
    })
}

fn split_as_keyword(text: &str) -> Option<(&str, &str)> {
    let bytes = text.as_bytes();
    for (at, _) in text.match_indices("as") {
        let before = at.checked_sub(1).and_then(|p| bytes.get(p));
        let after = bytes.get(at + 2);
        if before.is_some_and(u8::is_ascii_whitespace) && after.is_some_and(u8::is_ascii_whitespace)
        {
            return Some((&text[..at], &text[at + 2..]));
        }
    }
    None
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn is_js_ident(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(is_ident_byte)
}

/// Parse one Rust `pub use` expanded leaf into a [`ReexportSpec`].
/// `is_self` is true for `pub use m::{self};` (module re-export).
pub(crate) fn rust_leaf_reexport(
    leaf_path: &str,
    alias: Option<&str>,
    is_self: bool,
) -> ReexportSpec {
    if alias == Some("_") {
        return ReexportSpec::default();
    }
    if is_self {
        return match alias {
            Some(ns) => ReexportSpec {
                namespaces: vec![ns.to_owned()],
                ..ReexportSpec::default()
            },
            None => ReexportSpec::wildcard(),
        };
    }
    let Some((_, item)) = leaf_path.rsplit_once("::") else {
        return ReexportSpec::wildcard();
    };
    if item == "*" || item == "self" {
        return ReexportSpec::wildcard();
    }
    let exported = alias.unwrap_or(item);
    ReexportSpec {
        bindings: vec![(item.to_owned(), exported.to_owned())],
        ..ReexportSpec::default()
    }
}

/// Whether a Rust `pub use a::b;` row targeting `target_path` re-exports the
/// module `target_path` itself (rather than a symbol inside it).
pub(crate) fn is_rust_module_reexport(
    target_path: &str,
    spelling: &str,
    bindings: &[(String, String)],
) -> bool {
    let Some(stem) = rust_module_stem(target_path) else {
        return false;
    };
    let suffix = format!("::{stem}");
    let doubled = format!("::{stem}::{stem}");
    spelling.ends_with(&suffix)
        && !spelling.ends_with(&doubled)
        && bindings.iter().any(|(src, _)| src == stem)
}

fn rust_module_stem(path: &str) -> Option<&str> {
    let stem = path.strip_suffix(".rs")?;
    let leaf = stem.rsplit('/').next().unwrap_or(stem);
    if leaf == "mod" {
        stem.strip_suffix("/mod")
            .and_then(|dir| dir.rsplit('/').next())
    } else if matches!(leaf, "lib" | "main") {
        None
    } else {
        Some(leaf)
    }
}

const MAX_TREE_LEAVES: usize = 64;
const MAX_TREE_DEPTH: usize = 32;

pub(crate) struct RustLeaf {
    pub path: String,
    pub alias: Option<String>,
    pub is_self: bool,
}

/// Collapse whitespace, keeping a space only between two word characters so
/// `x as y` survives and `a :: { b }` becomes `a::{b}`.
pub(crate) fn normalize_rust_tree(tree: &str) -> String {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = String::with_capacity(tree.len());
    let mut pending_space = false;
    for c in tree.chars() {
        if c.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space && out.chars().last().is_some_and(word) && word(c) {
            out.push(' ');
        }
        pending_space = false;
        out.push(c);
    }
    out
}

pub(crate) fn expand_rust_tree(
    prefix: &str,
    tree: &str,
    depth: usize,
    out: &mut Vec<RustLeaf>,
    truncated: &mut bool,
) {
    if out.len() >= MAX_TREE_LEAVES || depth >= MAX_TREE_DEPTH {
        *truncated = true;
        return;
    }
    let join = |head: &str| match (prefix.is_empty(), head.is_empty()) {
        (true, _) => head.to_owned(),
        (_, true) => prefix.to_owned(),
        _ => format!("{prefix}::{head}"),
    };
    match tree.find('{') {
        Some(open) if tree.ends_with('}') => {
            let base = join(tree[..open].trim_end_matches("::"));
            for part in split_top_level(&tree[open + 1..tree.len() - 1]) {
                let (item, alias) = split_rust_alias(part);
                match item {
                    "" => {}
                    "self" => out.push(RustLeaf {
                        path: base.clone(),
                        alias: alias.map(str::to_owned),
                        is_self: true,
                    }),
                    _ => expand_rust_tree(&base, part, depth + 1, out, truncated),
                }
            }
        }
        _ => {
            let (leaf, alias) = split_rust_alias(tree);
            out.push(RustLeaf {
                path: join(leaf),
                alias: alias.map(str::to_owned),
                is_self: false,
            });
        }
    }
}

fn split_rust_alias(item: &str) -> (&str, Option<&str>) {
    match item.split_once(" as ") {
        Some((path, alias)) => (path.trim(), Some(alias.trim()).filter(|a| !a.is_empty())),
        None => (item.trim(), None),
    }
}

fn split_top_level(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, b) in text.bytes().enumerate() {
        match b {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            b',' if depth == 0 => {
                parts.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(text[start..].trim());
    parts
}
