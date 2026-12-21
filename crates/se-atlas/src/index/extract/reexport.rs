//! Re-export binding parsing, merging, and canonical SQLite encoding.
//!
//! Represents wildcard re-exports (`pub use m::*;`, `export * from './m'`),
//! explicit `(source, exported)` bindings (`pub use m::{A, X as Y};`,
//! `export { A, X as Y, default as Z } from './m'`), and namespace bindings
//! (`export * as ns from './m'`) without lossy collapse when combined on one
//! import spelling.

/// Whether an edge carries an unaliased Go package import (`import "pkg/path"`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PkgDefaultImport {
    #[default]
    Absent,
    Present,
}

impl PkgDefaultImport {
    pub const fn is_present(self) -> bool {
        matches!(self, Self::Present)
    }
}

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
    /// Local named-import aliases (`import { src as local }`, `use m::src as local;`).
    pub import_aliases: Vec<(String, String)>,
    /// Unrestricted consumer import (`use m::*;`, `require('./m')`, Go/Python/C).
    pub import_wildcard: bool,
    /// Whether this edge directly chains `.default` / `?.default` on `import()` / `require()`.
    pub dynamic_default: bool,
    /// Unaliased Go package import (`import "pkg/path"`), qualified by the target package name.
    pub import_pkg_default: PkgDefaultImport,
}

impl ReexportSpec {
    pub fn wildcard() -> Self {
        Self {
            wildcard: true,
            ..Self::default()
        }
    }

    pub fn open_import() -> Self {
        Self {
            import_wildcard: true,
            ..Self::default()
        }
    }

    /// Whether this edge carries any re-export forwarding semantics.
    pub fn has_reexport(&self) -> bool {
        self.wildcard || !self.bindings.is_empty() || !self.namespaces.is_empty()
    }

    fn has_explicit_consumer_bindings(&self) -> bool {
        !self.import_defaults.is_empty()
            || !self.import_namespaces.is_empty()
            || self
                .import_aliases
                .iter()
                .any(|(src, local)| !src.is_empty() && !local.is_empty())
            || self.dynamic_default
            || self.import_pkg_default.is_present()
    }

    /// Union `other` into `self` without collapsing explicit aliases or
    /// namespace bindings into a wildcard.
    pub fn merge(&mut self, other: Self) {
        self.wildcard |= other.wildcard;
        self.import_wildcard |= other.import_wildcard;
        merge_sorted(&mut self.bindings, other.bindings);
        merge_sorted(&mut self.namespaces, other.namespaces);
        merge_sorted(&mut self.import_defaults, other.import_defaults);
        merge_sorted(&mut self.import_namespaces, other.import_namespaces);
        merge_sorted(&mut self.import_aliases, other.import_aliases);
        self.dynamic_default |= other.dynamic_default;
        if other.import_pkg_default.is_present() {
            self.import_pkg_default = PkgDefaultImport::Present;
        }
    }

    /// Canonical encoding for `imp.reexport_names`.
    pub fn encode(&self) -> Option<String> {
        if !self.has_reexport() && !self.has_explicit_consumer_bindings() {
            return if self.import_wildcard {
                None
            } else {
                Some("<none".to_owned())
            };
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
        if self.import_wildcard {
            lines.push("<*".to_owned());
        }
        for local in sorted_unique(&self.import_defaults) {
            lines.push(format!("<default={local}"));
        }
        for ns in sorted_unique(&self.import_namespaces) {
            lines.push(format!("<*={ns}"));
        }
        let mut aliases: Vec<(&str, &str)> = self
            .import_aliases
            .iter()
            .filter(|(src, local)| !src.is_empty() && !local.is_empty())
            .map(|(src, local)| (src.as_str(), local.as_str()))
            .collect();
        aliases.sort_unstable();
        aliases.dedup();
        for (src, local) in aliases {
            lines.push(format!("<{src}={local}"));
        }
        if self.dynamic_default {
            lines.push("<dynamic_default".to_owned());
        }
        if self.import_pkg_default.is_present() {
            lines.push("<pkg".to_owned());
        }
        Some(lines.join("\n"))
    }

    /// Decode `(imp.reexport, imp.reexport_names)` into a structured spec.
    pub fn decode(is_reexport: bool, raw: Option<&str>) -> Self {
        let Some(raw) = raw else {
            return if is_reexport {
                Self::wildcard()
            } else {
                Self::open_import()
            };
        };
        let mut spec = Self::default();
        for line in raw.split('\n').filter(|line| !line.is_empty()) {
            if line == "<none" {
                continue;
            } else if line == "<*" {
                spec.import_wildcard = true;
            } else if let Some(local) = line.strip_prefix("<default=") {
                if !local.is_empty() {
                    spec.import_defaults.push(local.to_owned());
                }
            } else if let Some(ns) = line.strip_prefix("<*=") {
                if !ns.is_empty() {
                    spec.import_namespaces.push(ns.to_owned());
                }
            } else if line == "<dynamic_default" {
                spec.dynamic_default = true;
            } else if line == "<pkg" {
                spec.import_pkg_default = PkgDefaultImport::Present;
            } else if let Some(rest) = line.strip_prefix('<') {
                if let Some((src, local)) = rest.split_once('=')
                    && !src.is_empty()
                    && !local.is_empty()
                {
                    spec.import_aliases.push((src.to_owned(), local.to_owned()));
                }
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
        spec.import_aliases.sort_unstable();
        spec.import_aliases.dedup();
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
            if let Some((src, alias)) = parse_js_specifier(item) {
                if src == "default" {
                    if alias != "default" {
                        spec.import_defaults.push(alias);
                    }
                } else {
                    spec.import_aliases.push((src, alias));
                }
            }
        }
    }
    spec.import_defaults.sort_unstable();
    spec.import_defaults.dedup();
    spec.import_namespaces.sort_unstable();
    spec.import_namespaces.dedup();
    spec.import_aliases.sort_unstable();
    spec.import_aliases.dedup();
    spec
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

/// Parse one non-`pub` Rust `use` expanded leaf to retain local alias bindings.
pub(crate) fn rust_leaf_import(
    leaf_path: &str,
    alias: Option<&str>,
    is_self: bool,
) -> ReexportSpec {
    if alias == Some("_") {
        return ReexportSpec::open_import();
    }
    if is_self {
        return match alias.filter(|a| !a.is_empty()) {
            Some(ns) => ReexportSpec {
                import_namespaces: vec![ns.to_owned()],
                ..ReexportSpec::default()
            },
            None => ReexportSpec::open_import(),
        };
    }
    let Some((_, item)) = leaf_path.rsplit_once("::") else {
        return ReexportSpec::open_import();
    };
    if matches!(item, "*" | "self") {
        return ReexportSpec::open_import();
    }
    let local = alias.filter(|a| !a.is_empty()).unwrap_or(item);
    ReexportSpec {
        import_aliases: vec![(item.to_owned(), local.to_owned())],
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

pub(crate) fn rust_module_stem(path: &str) -> Option<&str> {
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

const MAX_TREE_LEAVES: usize = 512;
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
                    "self" => {
                        if out.len() >= MAX_TREE_LEAVES {
                            *truncated = true;
                            return;
                        }
                        out.push(RustLeaf {
                            path: base.clone(),
                            alias: alias.map(str::to_owned),
                            is_self: true,
                        });
                    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_self_leaf_respects_max_tree_leaves_ceiling() {
        let mut items: Vec<String> = (0..MAX_TREE_LEAVES)
            .map(|i| format!("Item{i:03}"))
            .collect();
        items.push("self".to_owned());
        let tree = format!("m::{{{}}}", items.join(","));
        let mut out = Vec::new();
        let mut truncated = false;
        expand_rust_tree("", &tree, 0, &mut out, &mut truncated);
        assert_eq!(out.len(), MAX_TREE_LEAVES);
        assert!(truncated, "512 leaves + self must mark truncated");
        assert!(
            out.iter().all(|leaf| !leaf.is_self),
            "513th self leaf must not exceed MAX_TREE_LEAVES"
        );
    }

    #[test]
    fn import_alias_encoding_preserves_selective_bindings_and_open_imports() {
        let open = ReexportSpec::open_import();
        assert_eq!(open.encode(), None);
        assert!(ReexportSpec::decode(false, None).import_wildcard);

        let plain = parse_js_import_clause(" { x } from ");
        let Some(plain_enc) = plain.encode() else {
            panic!("selective named import must encode");
        };
        let plain_dec = ReexportSpec::decode(false, Some(&plain_enc));
        assert!(!plain_dec.import_wildcard);
        assert_eq!(plain_dec.import_aliases, vec![("x".into(), "x".into())]);

        let renamed_only = parse_js_import_clause(" { x as y } from ");
        let Some(encoded) = renamed_only.encode() else {
            panic!("renamed alias encodes");
        };
        let decoded = ReexportSpec::decode(false, Some(&encoded));
        assert!(!decoded.import_wildcard);
        assert_eq!(decoded.import_aliases, vec![("x".into(), "y".into())]);

        let both = parse_js_import_clause(" { x, x as y } from ");
        let Some(encoded_both) = both.encode() else {
            panic!("both aliases encode");
        };
        let decoded_both = ReexportSpec::decode(false, Some(&encoded_both));
        assert_eq!(
            decoded_both.import_aliases,
            vec![("x".into(), "x".into()), ("x".into(), "y".into())]
        );

        let go_pkg = ReexportSpec {
            import_pkg_default: PkgDefaultImport::Present,
            ..ReexportSpec::default()
        };
        let Some(go_enc) = go_pkg.encode() else {
            panic!("Go default package import must encode");
        };
        let go_dec = ReexportSpec::decode(false, Some(&go_enc));
        assert!(go_dec.import_pkg_default.is_present() && !go_dec.import_wildcard);
    }
}
