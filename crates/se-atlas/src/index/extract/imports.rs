//! Import discovery and in-repository resolution. Spellings come from masked
//! code (so commented-out imports never count) with literal module names read
//! back from the source at the same offsets.
use super::{
    Grammar, ImportKind, ImportSpec, generic,
    js_ts::{self, projects},
    lex,
    manifests::{self, CargoCrate},
    paths::{crate_root, dir_of, module_dir, normalize, parent_dir},
    reexport::{self, ReexportSpec},
    rust_mods,
    symbols::word_sites,
};
use crate::index::custody::{GuardedRead, IndexSourceRoot};
use std::collections::{HashMap, HashSet};

/// Far past what is written by hand: generated clients and icon sets import
/// thousands of names, in one statement or one each.
pub const MAX_IMPORTS: usize = 8_192;
pub const MAX_STATEMENT: usize = 64 * 1024;
/// How far a statement is followed once one in the file never ended, so
/// broken code cannot make every later one cost the full length.
const SHORT_STATEMENT: usize = 4 * 1024;
const MAX_PREFIX: usize = 512;

struct ImportCollector {
    items: Vec<ImportSpec>,
    by_spelling: HashMap<String, usize>,
    truncated: bool,
}

impl ImportCollector {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            by_spelling: HashMap::new(),
            truncated: false,
        }
    }

    fn push(&mut self, spelling: String, kind: ImportKind, reexport_spec: ReexportSpec) {
        if spelling.is_empty() {
            return;
        }
        if let Some(&at) = self.by_spelling.get(&spelling) {
            let dst = &mut self.items[at];
            dst.reexport_spec.merge(reexport_spec);
            dst.reexport = dst.reexport_spec.has_reexport();
            return;
        }
        if self.items.len() >= MAX_IMPORTS {
            self.truncated = true;
            return;
        }
        let reexport = reexport_spec.has_reexport();
        self.by_spelling.insert(spelling.clone(), self.items.len());
        self.items.push(ImportSpec {
            spelling,
            kind,
            reexport,
            reexport_spec,
        });
    }

    fn push_plain(&mut self, spelling: String, kind: ImportKind, wildcard_reexport: bool) {
        let spec = if wildcard_reexport {
            ReexportSpec::wildcard()
        } else {
            ReexportSpec::open_import()
        };
        self.push(spelling, kind, spec);
    }
}

pub(crate) fn extract_imports(
    grammar: Grammar,
    text: &str,
    masked: &str,
) -> (Vec<ImportSpec>, bool) {
    let mut out = ImportCollector::new();
    let carried = generic::imports::carried(grammar, text, |inner, text, masked| {
        collect(inner, text, masked, &mut out);
    });
    if !carried {
        collect(grammar.base(), text, masked, &mut out);
    }
    if let Some(spec) = grammar
        .listed()
        .filter(|_| grammar.base() != grammar || carried)
    {
        // A page's own markup is hidden where its scripts are read.
        let page = spec.is(generic::trait_of::ELEMENTS);
        let own = page.then(|| lex::mask_with(text, &spec.lex, true));
        listed_imports(spec, text, own.as_deref().unwrap_or(masked), &mut out);
    }
    (out.items, out.truncated)
}

fn listed_imports(spec: &generic::Spec, text: &str, masked: &str, out: &mut ImportCollector) {
    for spelling in generic::imports::spellings(spec, text, masked) {
        out.push_plain(spelling, ImportKind::Import, false);
    }
}

fn sourced(text: &str, masked: &str, words: &str, out: &mut ImportCollector) {
    for spelling in generic::imports::sourced(text, masked, words) {
        out.push_plain(spelling, ImportKind::Import, false);
    }
}

fn collect(grammar: Grammar, text: &str, masked: &str, out: &mut ImportCollector) {
    match grammar {
        Grammar::Rust => rust_imports(text, masked, out),
        Grammar::TypeScript | Grammar::JavaScript => js_imports(text, masked, out),
        Grammar::Python => python_imports(masked, out),
        Grammar::Go => go_imports(text, masked, out),
        Grammar::C | Grammar::Cpp => include_imports(text, masked, out),
        Grammar::Java | Grammar::Kotlin => keyword_lines(masked, "import ", out),
        Grammar::CSharp => keyword_lines(masked, "using ", out),
        Grammar::Zig => zig_imports(text, masked, out),
        Grammar::Listed(spec) => listed_imports(spec, text, masked, out),
        Grammar::Shell => sourced(text, masked, "source .", out),
        Grammar::Makefile => sourced(text, masked, "include -include sinclude", out),
        _ => {}
    }
}

fn rust_imports(text: &str, masked: &str, out: &mut ImportCollector) {
    let mut longest = MAX_STATEMENT;
    let mut use_spans: Vec<(usize, usize)> = Vec::new();
    for at in word_sites(masked, "use") {
        let Some(reexport) = rust_item_prefix(&masked[..at]) else {
            continue;
        };
        let rest = &masked[at + 3..];
        let end = rest.bytes().take(longest).position(|b| b == b';');
        let Some(end) = end else {
            if rest.len() > longest {
                longest = SHORT_STATEMENT;
                out.truncated = true;
            }
            continue;
        };
        use_spans.push((at, at + 3 + end + 1));
        let mut leaves = Vec::new();
        reexport::expand_rust_tree(
            "",
            &reexport::normalize_rust_tree(&rest[..end]),
            0,
            &mut leaves,
            &mut out.truncated,
        );
        for leaf in leaves {
            let spec = if reexport {
                reexport::rust_leaf_reexport(&leaf.path, leaf.alias.as_deref(), leaf.is_self)
            } else {
                reexport::rust_leaf_import(&leaf.path, leaf.alias.as_deref(), leaf.is_self)
            };
            out.push(module_path(&leaf.path).to_owned(), ImportKind::Import, spec);
        }
    }
    let items: Vec<rust_mods::Item<'_>> = word_sites(masked, "mod")
        .filter_map(|at| {
            let public = rust_item_prefix(&masked[..at])?;
            let rest = masked[at + 3..].trim_start();
            let name = super::rust::ident(rest);
            let bare = rest.strip_prefix("r#").unwrap_or(rest);
            let after = bare[super::outline::ident(bare).len()..].trim_start();
            let open = after.starts_with('{').then(|| masked.len() - after.len());
            let item = !name.is_empty() && (open.is_some() || after.starts_with(';'));
            item.then_some(rust_mods::Item {
                at,
                name,
                public,
                open,
            })
        })
        .collect();
    for (spelling, reexport) in rust_mods::spellings(text, masked, &items) {
        out.push_plain(spelling, ImportKind::Module, reexport);
    }
    for path in super::rust::inline_paths(masked, &use_spans) {
        out.push_plain(path, ImportKind::Import, false);
    }
}

/// A `use` leaf naming a type, trait or glob is recorded as its module path:
/// edges join on the target file, and the item name is in the token index.
fn module_path(leaf: &str) -> &str {
    match leaf.rsplit_once("::") {
        Some((module, item))
            if item == "*" || item.starts_with(|c: char| c.is_ascii_uppercase()) =>
        {
            module
        }
        _ => leaf,
    }
}

/// `Some(is_pub)` when the text before a keyword ends a previous item.
fn rust_item_prefix(before: &str) -> Option<bool> {
    // Only `pub` or a short `pub(in path)` may stand before the keyword, so
    // there is no need to look further back for where the item starts.
    let before = before.trim_end();
    let near = before.ceil_char_boundary(before.len().saturating_sub(MAX_PREFIX));
    let before = &before[near..];
    let cut = before.rfind([';', '{', '}', ']']).map_or(0, |at| at + 1);
    let chunk = before[cut..].trim();
    if chunk.is_empty() {
        return Some(false);
    }
    let public = chunk == "pub" || (chunk.starts_with("pub") && chunk.ends_with(')'));
    public.then_some(true)
}

/// The literal whose opening quote sits at `open` in masked text.
fn literal_at<'t>(text: &'t str, masked: &str, open: usize) -> Option<&'t str> {
    let quote = *masked.as_bytes().get(open)?;
    let close = masked[open + 1..].find(quote as char)? + open + 1;
    text.get(open + 1..close)
}

enum QuoteScan {
    Found(usize),
    None,
    Truncated,
}

/// The first quote at bracket depth zero after `start`, before a statement end.
fn module_quote(masked: &str, start: usize, need_from: bool, longest: usize) -> QuoteScan {
    let mut depth = 0i32;
    let mut saw_from = !need_from;
    let Some(rest) = masked.get(start..) else {
        return QuoteScan::None;
    };
    for (i, b) in rest.bytes().enumerate().take(longest) {
        match b {
            b'{' | b'(' | b'[' => depth += 1,
            b'}' | b')' | b']' => depth -= 1,
            b'\'' | b'"' | b'`' if depth == 0 => {
                return if saw_from {
                    QuoteScan::Found(start + i)
                } else {
                    QuoteScan::None
                };
            }
            b';' | b'\n' if depth == 0 && i > 0 => {
                if !rest[..i].trim_end().ends_with(['{', ',']) {
                    return QuoteScan::None;
                }
            }
            b'f' if depth == 0 && from_keyword(rest, i) => saw_from = true,
            _ => {}
        }
    }
    if rest.len() > longest {
        QuoteScan::Truncated
    } else {
        QuoteScan::None
    }
}

/// `from` as a whole word at `i`, not inside `fromCache` or `isfrom`.
fn from_keyword(rest: &str, i: usize) -> bool {
    let ident = |b: &u8| super::declared::ident_byte(*b);
    let bytes = rest.as_bytes();
    rest[i..].starts_with("from")
        && !i
            .checked_sub(1)
            .and_then(|p| bytes.get(p))
            .is_some_and(ident)
        && !bytes.get(i + 4).is_some_and(ident)
}

fn is_js_reexport_start(after: &str) -> bool {
    let rest = match after.strip_prefix("type") {
        Some(tail) => tail.trim_start(),
        None => after,
    };
    rest.starts_with('*') || rest.starts_with('{')
}

fn js_imports(text: &str, masked: &str, out: &mut ImportCollector) {
    let mut longest = MAX_STATEMENT;
    for (word, is_export) in [("import", false), ("export", true)] {
        for at in word_sites(masked, word) {
            let after = masked[at + word.len()..].trim_start();
            if is_export {
                if !is_js_reexport_start(after) {
                    continue;
                }
            } else if after.starts_with('(') || after.starts_with('.') {
                continue;
            }
            let quote = match module_quote(masked, at + word.len(), is_export, longest) {
                QuoteScan::Found(quote) => quote,
                QuoteScan::None => continue,
                QuoteScan::Truncated => {
                    longest = SHORT_STATEMENT;
                    out.truncated = true;
                    continue;
                }
            };
            let Some(spelling) = literal_at(text, masked, quote) else {
                continue;
            };
            let spec = if is_export {
                reexport::parse_js_clause(&masked[at + word.len()..quote])
            } else {
                reexport::parse_js_import_clause(&masked[at + word.len()..quote])
            };
            out.push(spelling.to_owned(), ImportKind::Import, spec);
        }
    }
    for call in js_ts::js_dynamic_calls(text, masked) {
        out.push(call.spelling.to_owned(), ImportKind::Dynamic, call.spec);
    }
}

fn python_imports(masked: &str, out: &mut ImportCollector) {
    let lines = logical_lines(masked);
    for line in lines.iter().flat_map(|line| line.split(';')) {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("import ") {
            for item in rest.split(',') {
                let (module, local) = python_name(item);
                // `a.b.name` is known by what stands right before the name.
                let local = local.rsplit('.').next().unwrap_or(local);
                out.push(module.to_owned(), ImportKind::Import, python_module(local));
            }
        } else if let Some(rest) = line.strip_prefix("from ") {
            let Some((module, names)) = rest.split_once(" import ") else {
                continue;
            };
            let module = module.trim();
            if module == "__future__" {
                continue;
            }
            let relative = module.trim_start_matches('.').is_empty();
            for item in names.trim_matches(['(', ')', ' ']).split(',') {
                let (name, local) = python_name(item);
                if name == "*" && !relative {
                    out.push_plain(module.to_owned(), ImportKind::Import, false);
                } else if !name.is_empty() && name != "*" {
                    // `from . import name` takes a module beside this one, or
                    // a name of the package.
                    let (spelling, mut spec) = match relative {
                        true => (format!("{module}{name}"), python_module(local)),
                        false => (module.to_owned(), ReexportSpec::default()),
                    };
                    let names = (name.to_owned(), local.to_owned());
                    spec.import_aliases.push(names);
                    out.push(spelling, ImportKind::Import, spec);
                }
            }
        }
    }
}

/// `name as local`; without the second it is known by its own.
fn python_name(item: &str) -> (&str, &str) {
    let (name, local) = item.split_once(" as ").unwrap_or((item, item));
    (name.trim(), local.trim())
}

fn python_module(local: &str) -> ReexportSpec {
    ReexportSpec {
        import_namespaces: vec![local.to_owned()],
        ..ReexportSpec::default()
    }
}

/// Physical lines joined while brackets are open or a backslash continues.
fn logical_lines(masked: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    for line in masked.lines() {
        let trimmed = line.trim_end();
        depth += trimmed.bytes().fold(0, |sum, b| match b {
            b'(' | b'[' | b'{' => sum + 1,
            b')' | b']' | b'}' => sum - 1,
            _ => sum,
        });
        current.push_str(trimmed.trim_end_matches('\\'));
        current.push(' ');
        if depth <= 0 && !trimmed.ends_with('\\') {
            out.push(std::mem::take(&mut current));
            depth = 0;
        }
    }
    out.push(current);
    out
}

fn go_imports(text: &str, masked: &str, out: &mut ImportCollector) {
    for (prefix, spelling) in super::go::parse_go_import_entries(text, masked) {
        let spec = if prefix == "." {
            ReexportSpec::open_import()
        } else if prefix == "_" {
            ReexportSpec::default()
        } else if prefix.is_empty() {
            ReexportSpec {
                import_pkg_default: reexport::PkgDefaultImport::Present,
                ..ReexportSpec::default()
            }
        } else if super::go::is_go_ident(prefix) {
            ReexportSpec {
                import_namespaces: vec![prefix.to_owned()],
                ..ReexportSpec::default()
            }
        } else {
            ReexportSpec::default()
        };
        out.push(spelling.to_owned(), ImportKind::Import, spec);
    }
}

fn include_imports(text: &str, masked: &str, out: &mut ImportCollector) {
    let mut offset = 0;
    for line in masked.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        let Some(rest) = line.trim_start().strip_prefix('#') else {
            continue;
        };
        let Some(target) = rest.trim_start().strip_prefix("include") else {
            continue;
        };
        let target = target.trim();
        let spelling = if target.starts_with('"') {
            line.find('"')
                .and_then(|quote| literal_at(text, masked, start + quote))
        } else {
            target.strip_prefix('<').and_then(|t| t.split('>').next())
        };
        if let Some(spelling) = spelling {
            out.push_plain(spelling.to_owned(), ImportKind::Import, false);
        }
    }
}

fn keyword_lines(masked: &str, keyword: &str, out: &mut ImportCollector) {
    for line in masked.lines() {
        let Some(rest) = line.trim_start().strip_prefix(keyword) else {
            continue;
        };
        let rest = rest.trim().trim_end_matches(';').trim();
        let rest = rest.strip_prefix("static ").unwrap_or(rest).trim();
        let path = rest.split(" as ").next().unwrap_or(rest).trim();
        let simple = path
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '*'));
        if simple && !path.contains("..") {
            out.push_plain(path.to_owned(), ImportKind::Import, false);
        }
    }
}

fn zig_imports(text: &str, masked: &str, out: &mut ImportCollector) {
    for (at, _) in masked.match_indices("@import(") {
        let open = at + 8;
        if masked.as_bytes().get(open) == Some(&b'"')
            && let Some(spelling) = literal_at(text, masked, open)
        {
            out.push_plain(spelling.to_owned(), ImportKind::Import, false);
        }
    }
}

/// Resolves import spellings to files that exist in the indexed set.
#[derive(Default)]
pub struct Resolver {
    files: HashSet<String>,
    dirs: HashMap<String, Vec<String>>,
    crates: HashMap<String, String>,
    manifest_crates: HashMap<String, CargoCrate>,
    go_modules: HashMap<String, (String, String)>,
    classes: HashMap<String, String>,
    names: generic::resolve::Names,
    projects: projects::Projects,
}

impl Resolver {
    pub fn new<'a>(paths: impl IntoIterator<Item = &'a str>) -> Self {
        let mut resolver = Self::default();
        for path in paths {
            resolver.insert(path);
        }
        resolver
    }

    /// Build a resolver from indexed paths and load the manifests and
    /// settings files that decide imports safely through source custody.
    pub fn from_root<'a>(root: &IndexSourceRoot, paths: impl IntoIterator<Item = &'a str>) -> Self {
        let mut resolver = Self::new(paths);
        let manifests: Vec<String> = resolver
            .files
            .iter()
            .filter(|path| manifests::is_manifest(path) || projects::is_settings(path))
            .cloned()
            .collect();
        for path in manifests {
            if let Ok(GuardedRead::Source(file)) = root.read_guarded_file(&path) {
                if projects::is_settings(&path) {
                    resolver.projects.observe(&path, &file.bytes);
                } else {
                    resolver.observe_manifest(&path, &file.bytes);
                }
            }
        }
        resolver.projects.settle();
        resolver.follow_settings(root);
        resolver
    }

    /// Read the settings files that others extend under names of their own;
    /// returns true when that changed how names are resolved.
    pub fn follow_settings(&mut self, root: &IndexSourceRoot) -> bool {
        const MAX_ROUNDS: usize = 8;
        let mut changed = false;
        for _ in 0..MAX_ROUNDS {
            let mut read = false;
            for path in self.projects.wanted(&self.files) {
                if let Ok(GuardedRead::Source(file)) = root.read_guarded_file(&path) {
                    read |= self.projects.observe(&path, &file.bytes);
                }
            }
            if !read {
                break;
            }
            self.projects.settle();
            changed = true;
        }
        changed
    }

    /// Canonical digest of every manifest and settings file in this resolver.
    pub fn manifest_digest(&self) -> [u8; 32] {
        let mut hasher = manifests::digest(&self.manifest_crates, &self.go_modules);
        self.projects.digest(&mut hasher);
        *hasher.finalize().as_bytes()
    }

    /// Parse a manifest or settings file when its bytes are indexed; returns
    /// true when that changed how names are resolved.
    pub fn observe_manifest(&mut self, path: &str, bytes: &[u8]) -> bool {
        if projects::is_settings(path) || self.projects.extends(path) {
            let changed = self.projects.observe(path, bytes);
            if changed {
                self.projects.settle();
            }
            return changed;
        }
        let leaf = path.rsplit('/').next().unwrap_or(path);
        match leaf {
            "go.mod" => {
                let next =
                    manifests::parse_go_mod(bytes).map(|module| (module, dir_of(path).to_owned()));
                let prev = self.go_modules.get(path).cloned();
                if prev == next {
                    return false;
                }
                match next {
                    Some(entry) => {
                        self.go_modules.insert(path.to_owned(), entry);
                    }
                    None => {
                        self.go_modules.remove(path);
                    }
                }
                true
            }
            "Cargo.toml" => {
                let next = manifests::parse_cargo_toml(path, bytes);
                let prev = self.manifest_crates.get(path).cloned();
                if prev == next {
                    return false;
                }
                match next {
                    Some(entry) => {
                        self.manifest_crates.insert(path.to_owned(), entry);
                    }
                    None => {
                        self.manifest_crates.remove(path);
                    }
                }
                true
            }
            _ => false,
        }
    }

    pub fn insert(&mut self, path: &str) {
        if !self.files.insert(path.to_owned()) {
            return;
        }
        self.names.insert(path);
        let entries = self.dirs.entry(dir_of(path).to_owned()).or_default();
        let at = entries.partition_point(|entry| entry.as_str() < path);
        entries.insert(at, path.to_owned());
        if let Some(crate_dir) = path.strip_suffix("src/lib.rs") {
            let name = crate_dir
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or("");
            if !name.is_empty() {
                self.crates
                    .insert(name.replace('-', "_"), format!("{crate_dir}src/"));
            }
        }
        if let Some(class) = path
            .strip_suffix(".java")
            .or_else(|| path.strip_suffix(".kt"))
        {
            for (at, _) in class.match_indices('/') {
                self.classes
                    .entry(class[at + 1..].to_owned())
                    .or_insert_with(|| path.to_owned());
            }
            self.classes
                .entry(class.to_owned())
                .or_insert_with(|| path.to_owned());
        }
    }

    pub fn remove(&mut self, path: &str) {
        if self.files.remove(path) {
            self.names.remove(path);
            if let Some(entries) = self.dirs.get_mut(dir_of(path)) {
                entries.retain(|entry| entry != path);
            }
            self.crates.retain(|_, dir| format!("{dir}lib.rs") != path);
            self.manifest_crates.remove(path);
            self.go_modules.remove(path);
            if self.projects.remove(path) {
                self.projects.settle();
            }
            self.classes.retain(|_, file| file != path);
        }
    }

    pub fn contains(&self, path: &str) -> bool {
        self.files.contains(path)
    }

    /// The first indexed file an import names, when it is inside the repository.
    pub fn resolve(&self, from: &str, spec: &ImportSpec) -> Option<String> {
        self.resolve_all(from, spec).into_iter().next()
    }

    /// All indexed files an import names inside the repository (e.g. every
    /// non-test `.go` file in a Go package directory).
    pub fn resolve_all(&self, from: &str, spec: &ImportSpec) -> Vec<String> {
        let spelling = spec.spelling.as_str();
        if Grammar::detect(from) == Grammar::Go {
            return self.go_all(from, spelling);
        }
        self.resolve_any(from, spec)
            .filter(|target| target != from)
            .into_iter()
            .collect()
    }

    fn resolve_any(&self, from: &str, spec: &ImportSpec) -> Option<String> {
        let spelling = spec.spelling.as_str();
        let grammar = Grammar::detect(from);
        match grammar.base() {
            Grammar::Rust => self.rust(from, spelling, spec.kind),
            Grammar::TypeScript | Grammar::JavaScript => self.js(from, spelling),
            Grammar::Python => self.python(from, spelling),
            Grammar::Go => self.go_all(from, spelling).into_iter().next(),
            Grammar::C | Grammar::Cpp => self.include(from, spelling),
            Grammar::Java | Grammar::Kotlin => {
                let class = spelling.trim_end_matches(".*").replace('.', "/");
                self.classes.get(&class).cloned()
            }
            Grammar::Zig => {
                normalize(&format!("{}{spelling}", dir_of(from))).filter(|path| self.contains(path))
            }
            _ => None,
        }
        .or_else(|| {
            let described = grammar
                .listed()
                .or_else(|| generic::resolve::fallback(grammar))?;
            self.listed(from, described, spelling)
        })
    }

    /// The file a listed language's import means; see `generic::resolve`.
    fn listed(&self, from: &str, spec: &generic::Spec, spelling: &str) -> Option<String> {
        generic::resolve::Lookup {
            files: &self.files,
            names: &self.names,
            from,
        }
        .find(spec, spelling)
    }

    fn first(&self, candidates: impl IntoIterator<Item = String>) -> Option<String> {
        candidates
            .into_iter()
            .find(|path| self.files.contains(path))
    }

    fn crate_lookup(&self, name: &str) -> Option<(String, Option<String>)> {
        if let Some(found) = self
            .manifest_crates
            .values()
            .find(|entry| entry.ident == name && self.files.contains(&entry.lib_path))
        {
            return Some((found.src_dir.clone(), Some(found.lib_path.clone())));
        }
        self.crates.get(name).map(|dir| (dir.clone(), None))
    }

    fn rust(&self, from: &str, spelling: &str, kind: ImportKind) -> Option<String> {
        if kind == ImportKind::Module {
            let mut places = rust_mods::places(from, spelling).into_iter();
            return places.find(|place| place != from && self.contains(place));
        }
        let segments: Vec<&str> = spelling
            .split("::")
            .filter(|s| !s.is_empty() && *s != "*")
            .map(|s| s.strip_prefix("r#").unwrap_or(s))
            .collect();
        let (base, lib_file, rest, explicit) = match *segments.first()? {
            "crate" => (crate_root(from)?, None, &segments[1..], true),
            "self" => (module_dir(from), None, &segments[1..], true),
            "super" => {
                let supers = segments.iter().take_while(|s| **s == "super").count();
                let dir = (0..supers).fold(module_dir(from), |d, _| parent_dir(&d));
                (dir, None, &segments[supers..], true)
            }
            name => match self.crate_lookup(name) {
                Some((dir, lib)) => (dir, lib, &segments[1..], true),
                // A bare path may name a child of the current module.
                None => (module_dir(from), None, &segments[..], false),
            },
        };
        for n in (1..=rest.len()).rev() {
            let path = format!("{base}{}", rest[..n].join("/"));
            if let Some(hit) = self.first([format!("{path}.rs"), format!("{path}/mod.rs")]) {
                return Some(hit);
            }
        }
        if !explicit {
            return None;
        }
        let parent = base.trim_end_matches('/');
        self.first(lib_file.into_iter().chain([
            format!("{base}lib.rs"),
            format!("{base}main.rs"),
            format!("{base}mod.rs"),
            format!("{parent}.rs"),
        ]))
    }

    fn js(&self, from: &str, spelling: &str) -> Option<String> {
        // `./worker.ts?worker&url` tells a bundler how to load the file.
        let spelling = spelling.split('?').next().unwrap_or(spelling);
        if !spelling.starts_with('.') {
            return self.projects.find(&self.files, from, spelling);
        }
        let base = normalize(&format!("{}{spelling}", dir_of(from)))?;
        projects::script(&self.files, &base).or_else(|| self.projects.source(&self.files, &base))
    }

    fn python(&self, from: &str, spelling: &str) -> Option<String> {
        let dots = spelling.bytes().take_while(|b| *b == b'.').count();
        let module = spelling[dots..].replace('.', "/");
        let roots: Vec<String> = if dots > 0 {
            let mut dir = dir_of(from).to_owned();
            for _ in 1..dots {
                dir = parent_dir(&dir);
            }
            vec![dir]
        } else {
            vec![String::new(), "src/".to_owned(), dir_of(from).to_owned()]
        };
        roots.iter().find_map(|root| {
            self.first([
                format!("{root}{module}.py"),
                format!("{root}{module}/__init__.py"),
            ])
        })
    }

    fn go_package_files(&self, from: &str, dir: &str) -> Vec<String> {
        self.dirs
            .get(dir)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|f| {
                        f.ends_with(".go") && !f.ends_with("_test.go") && f.as_str() != from
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn go_all(&self, from: &str, spelling: &str) -> Vec<String> {
        let mut best: Option<(usize, String)> = None;
        let mut has_governing_mod = false;
        for (module, mod_dir) in self.go_modules.values() {
            if mod_dir.is_empty() || from.starts_with(mod_dir.as_str()) {
                has_governing_mod = true;
            }
            let target_dir = if spelling == module {
                Some(mod_dir.clone())
            } else {
                spelling
                    .strip_prefix(module.as_str())
                    .and_then(|rest| rest.strip_prefix('/'))
                    .map(|sub| format!("{mod_dir}{sub}/"))
            };
            if let Some(dir) = target_dir
                && best.as_ref().is_none_or(|(len, _)| module.len() > *len)
            {
                best = Some((module.len(), dir));
            }
        }
        if let Some((_, dir)) = best {
            return self.go_package_files(from, &dir);
        }
        if has_governing_mod || !spelling.split('/').next().is_some_and(|s| s.contains('.')) {
            return Vec::new();
        }
        let mut suffix = spelling;
        loop {
            if !suffix.is_empty() {
                let files = self.go_package_files(from, &format!("{suffix}/"));
                if !files.is_empty() {
                    return files;
                }
            }
            let Some((_, next)) = suffix.split_once('/') else {
                return Vec::new();
            };
            suffix = next;
        }
    }

    fn include(&self, from: &str, spelling: &str) -> Option<String> {
        let local = normalize(&format!("{}{spelling}", dir_of(from)));
        let candidates = local.into_iter().chain([
            spelling.to_owned(),
            format!("include/{spelling}"),
            format!("src/{spelling}"),
        ]);
        self.first(candidates)
    }
}
