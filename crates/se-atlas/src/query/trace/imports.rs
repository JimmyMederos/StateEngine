//! What each name in one file is bound to by that file's imports. The index
//! says which file every module spelling reaches; Rust and Python statements
//! are read again from the source for the exact name each binds, which the
//! index keeps only as "something from there".
use super::{
    defs::script,
    modules::inline_depth,
    source::Source,
    text::{close_of, pieces, trim_back, word_before, word_end},
};
use crate::index::{
    Result,
    extract::{
        Grammar, ImportKind,
        imports::python::submodule,
        reexport::{ReexportSpec, expand_rust_tree, normalize_rust_tree},
        rust_mods::declared_name,
    },
    store::ReadSnapshot,
};
use crate::query::dir_of;
use std::collections::HashMap;

/// What an imported name stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Bound {
    /// `name` as `file` declares or passes on.
    Name { file: i64, name: String },
    /// The default export of `file`.
    Default { file: i64 },
    /// The module `file` itself, whose names follow a qualifier.
    Module { file: i64 },
    /// Something the index does not hold, such as a library.
    Outside,
}

impl Bound {
    pub fn named(file: i64, name: &str) -> Self {
        let name = name.to_owned();
        Self::Name { file, name }
    }
}

/// Rust's `use path::*`.
#[derive(Debug)]
pub(super) struct GlobUse {
    pub path: String,
    /// Written `pub`: whoever brings this file's names in gets these too.
    pub public: bool,
}

/// One file's import table.
#[derive(Debug, Default)]
pub(super) struct Imports {
    /// Local name to what it is bound to.
    names: HashMap<String, Vec<Bound>>,
    /// Files whose every name is in scope here.
    pub globs: Vec<i64>,
    /// Names this file passes on under its own name (`export { a } from`).
    exports: HashMap<String, Vec<Bound>>,
    pub export_globs: Vec<i64>,
    /// Rust: local name to the paths `use` gives it, and glob paths.
    uses: HashMap<String, Vec<String>>,
    glob_uses: Vec<GlobUse>,
    /// Rust: the files of each `mod` declared here.
    pub(super) mods: HashMap<String, Vec<i64>>,
    /// Local name to the dotted path that says what is imported.
    pub unplaced: HashMap<String, String>,
    /// Module spelling as written to the file it reaches.
    spelled: HashMap<String, Option<i64>>,
}

struct Edge {
    spelling: String,
    file: Option<i64>,
    kind: Option<ImportKind>,
    reexport: bool,
    names: Option<String>,
}

impl Imports {
    pub fn read(snapshot: &ReadSnapshot<'_>, source: &Source) -> Result<Self> {
        let mut select = snapshot.connection().prepare_cached(
            "SELECT i.spelling, i.target_file, i.kind, i.reexport, i.reexport_names, f.path
             FROM imp i LEFT JOIN files f ON f.id = i.target_file WHERE i.file=?1",
        )?;
        let mut edges = select
            .query_map([source.id], |row| {
                let (mut spelling, path): (String, Option<String>) = (row.get(0)?, row.get(5)?);
                let names: Option<String> = row.get(4)?;
                let module = path
                    .as_deref()
                    .filter(|_| source.grammar == Grammar::Python);
                let spec = ReexportSpec::decode(false, names.as_deref());
                let taken = |name: &&str| spec.import_aliases.iter().any(|(of, _)| of == name);
                let module = module.and_then(|path| submodule(path, &spelling));
                if let Some(name) = module.filter(taken) {
                    spelling = format!("{spelling}.{name}");
                }
                Ok(Edge {
                    spelling,
                    file: row.get(1)?,
                    kind: row
                        .get::<_, Option<i64>>(2)?
                        .and_then(ImportKind::from_code),
                    reexport: row.get(3)?,
                    names,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if script(source.grammar) {
            // The index links no file to itself, as one that names its own
            // exports does (`export * as Log from "./log"`, or from ".").
            for edge in edges.iter_mut().filter(|edge| edge.file.is_none()) {
                edge.file = names_itself(&source.path, &edge.spelling).then_some(source.id);
            }
        }
        let mut out = Self::default();
        for edge in &edges {
            out.spelled.insert(edge.spelling.clone(), edge.file);
        }
        match source.grammar {
            Grammar::Rust => out.rust(source, &edges),
            Grammar::Python => out.python(source),
            grammar if script(grammar) => out.script(source, &edges),
            Grammar::Zig => out.zig(source),
            Grammar::C | Grammar::Cpp => out.globs.extend(edges.iter().filter_map(|e| e.file)),
            _ => out.packages(&edges),
        }
        Ok(out)
    }

    /// What `name` is bound to, empty when no import names it.
    pub fn bound(&self, name: &str) -> &[Bound] {
        self.names.get(name).map_or(&[], Vec::as_slice)
    }

    /// What this file passes on as `name`.
    pub fn exported(&self, name: &str) -> &[Bound] {
        self.exports.get(name).map_or(&[], Vec::as_slice)
    }

    /// The paths a `use` here gives the name.
    pub fn uses(&self, name: &str) -> &[String] {
        self.uses.get(name).map_or(&[], Vec::as_slice)
    }

    pub fn glob_uses(&self) -> &[GlobUse] {
        &self.glob_uses
    }

    /// The files of the module declared here as `name`.
    pub fn modules(&self, name: &str) -> &[i64] {
        self.mods.get(name).map_or(&[], Vec::as_slice)
    }

    /// Where a module path written here leads: `None` when it is not written
    /// here, and no file when the index holds none for it.
    pub fn reached(&self, spelling: &str) -> Option<Option<i64>> {
        self.spelled.get(spelling).copied()
    }

    /// Whether the file imports anything of `file`.
    pub fn reaches(&self, file: i64) -> bool {
        self.spelled.values().any(|reached| *reached == Some(file))
    }

    /// The file a module path written here reaches.
    pub fn module(&self, spelling: &str) -> Option<i64> {
        self.spelled.get(spelling).copied().flatten()
    }

    fn bind(&mut self, local: &str, bound: Bound) {
        let known = self.names.entry(local.to_owned()).or_default();
        if !known.contains(&bound) {
            known.push(bound);
        }
    }

    fn pass_on(&mut self, name: &str, bound: Bound) {
        self.exports.entry(name.to_owned()).or_default().push(bound);
    }

    /// Rust paths are kept as written; [`super::modules`] follows them when
    /// a name is looked up.
    fn rust(&mut self, source: &Source, edges: &[Edge]) {
        for (at, statement) in source.imports() {
            let Some((shown, tree)) = statement.split_once("use ") else {
                continue;
            };
            let tree = normalize_rust_tree(tree.trim_end().trim_end_matches(';'));
            let (mut leaves, mut truncated) = (Vec::new(), false);
            expand_rust_tree("", &tree, 0, &mut leaves, &mut truncated);
            let inline = inline_depth(source, at);
            for leaf in leaves {
                let path = outward(&leaf.path, inline);
                let (module, item) = path.rsplit_once("::").unwrap_or(("", &path));
                if item == "*" {
                    self.glob_uses.push(GlobUse {
                        path: module.to_owned(),
                        public: shown.contains("pub"),
                    });
                    continue;
                }
                let local = leaf.alias.as_deref().unwrap_or(item).to_owned();
                let known = self.uses.entry(local).or_default();
                if !known.contains(&path) {
                    known.push(path);
                }
            }
        }
        let modules = edges
            .iter()
            .filter(|edge| edge.kind == Some(ImportKind::Module));
        for edge in modules {
            if let Some(name) = declared_name(&edge.spelling) {
                let files = self.mods.entry(name.to_owned()).or_default();
                files.extend(edge.file.filter(|file| !files.contains(file)));
            }
        }
    }

    fn python(&mut self, source: &Source) {
        for (_, statement) in source.imports() {
            let statement = statement.replace(['\\', '\n', '\r', '\t'], " ");
            let statement = statement.trim();
            if let Some(modules) = statement.strip_prefix("import ") {
                for item in pieces(modules) {
                    let (module, alias) = renamed(item);
                    let local = alias.unwrap_or_else(|| module.split('.').next().unwrap_or(module));
                    // `import a.b` binds `a`; `a.b` is looked up whole.
                    let reached = if alias.is_some() { module } else { local };
                    let file = self.module(reached);
                    self.unplaced.insert(local.to_owned(), reached.to_owned());
                    self.bind(
                        local,
                        file.map_or(Bound::Outside, |file| Bound::Module { file }),
                    );
                }
            } else if let Some((module, names)) = statement
                .strip_prefix("from ")
                .and_then(|rest| rest.split_once(" import "))
            {
                self.python_names(module.trim(), names);
            }
        }
    }

    fn python_names(&mut self, module: &str, names: &str) {
        let names = names.trim().trim_matches(['(', ')']);
        let relative = module.trim_start_matches('.').is_empty();
        for item in pieces(names) {
            let (name, alias) = renamed(item);
            let local = alias.unwrap_or(name);
            if name == "*" {
                self.globs.extend(self.module(module));
            } else if relative {
                // `from . import name`: a module beside this one, or a name
                // of the package itself.
                let package = self.module(module);
                let bound = match (self.module(&format!("{module}{name}")), package) {
                    (Some(file), _) => Bound::Module { file },
                    (None, Some(file)) => Bound::named(file, name),
                    (None, None) => Bound::Outside,
                };
                self.bind(local, bound);
            } else {
                let home = self.module(module);
                // One of its own the index could not find.
                if home.is_none() && module.starts_with('.') {
                    continue;
                }
                let path = format!("{module}.{name}");
                let bound = match (home, self.module(&path)) {
                    (Some(file), _) => Bound::named(file, name),
                    // A folder of modules that is no package.
                    (None, Some(file)) => Bound::Module { file },
                    (None, None) => Bound::Outside,
                };
                self.unplaced.insert(local.to_owned(), path);
                self.bind(local, bound);
            }
        }
    }

    fn script(&mut self, source: &Source, edges: &[Edge]) {
        for (_, statement) in source.imports() {
            // `export { name as other };` names the file's own.
            let list = statement.strip_prefix("export").map(str::trim);
            let list =
                list.and_then(|list| list.trim_end_matches(';').trim_end().strip_suffix('}'));
            let list = list.and_then(|list| list.strip_prefix('{')).unwrap_or("");
            for item in pieces(list) {
                if let (name, Some(other)) = renamed(item) {
                    self.pass_on(other, Bound::named(source.id, name));
                }
            }
        }
        // One of the repository's own files the index could not find says
        // nothing of the names it gives.
        let own = |edge: &&Edge| edge.spelling.starts_with(['.', '#', '~']);
        for edge in edges
            .iter()
            .filter(|edge| edge.file.is_some() || !own(edge))
        {
            let spec = ReexportSpec::decode(edge.reexport, edge.names.as_deref());
            let bound = |to: fn(i64) -> Bound| edge.file.map_or(Bound::Outside, to);
            let named = |name: &str| {
                edge.file.map_or(Bound::Outside, |file| match name {
                    "default" => Bound::Default { file },
                    _ => Bound::named(file, name),
                })
            };
            for (name, local) in &spec.import_aliases {
                self.bind(local, named(name));
            }
            for local in &spec.import_defaults {
                self.bind(local, bound(|file| Bound::Default { file }));
            }
            for local in &spec.import_namespaces {
                self.bind(local, bound(|file| Bound::Module { file }));
            }
            if spec.import_wildcard && !edge.reexport {
                self.globs.extend(edge.file);
            }
            for (name, exported) in &spec.bindings {
                self.pass_on(exported, named(name));
            }
            for namespace in &spec.namespaces {
                self.pass_on(namespace, bound(|file| Bound::Module { file }));
            }
            if spec.wildcard {
                self.export_globs.extend(edge.file);
            }
        }
    }

    /// `const a = @import("a.zig");`, or one name of it: `@import(..).b`.
    fn zig(&mut self, source: &Source) {
        let text = source.masked();
        for (at, call) in text.match_indices("@import(") {
            let from = at + call.len();
            let head = text.get(..trim_back(text, at)).unwrap_or("");
            let (Some(close), Some(left)) = (close_of(text, from - 1), head.strip_suffix('='))
            else {
                continue;
            };
            let (local, _) = word_before(text, trim_back(text, left.len()));
            let rest = text.get(close + 1..).unwrap_or("");
            let item = rest.strip_prefix('.').unwrap_or("");
            let item = item.get(..word_end(item, 0)).unwrap_or("");
            let file = self.module(source.written(from, close).trim().trim_matches('"'));
            let bound = file.map_or(Bound::Outside, |file| match item {
                "" => Bound::Module { file },
                item => Bound::named(file, item),
            });
            self.bind(local, bound);
        }
    }

    /// Languages that import a class or package by its last segment.
    fn packages(&mut self, edges: &[Edge]) {
        for edge in edges {
            let spec = ReexportSpec::decode(edge.reexport, edge.names.as_deref());
            let last = edge
                .spelling
                .trim_end_matches(".*")
                .rsplit(['.', '/'])
                .next()
                .unwrap_or(&edge.spelling)
                .to_owned();
            let Some(file) = edge.file else {
                self.bind(&last, Bound::Outside);
                self.unplaced.insert(last, edge.spelling.clone());
                continue;
            };
            for local in &spec.import_namespaces {
                self.bind(local, Bound::Module { file });
            }
            self.bind(&last, Bound::Module { file });
            self.bind(&last, Bound::named(file, &last));
        }
    }
}

/// Whether `spelling` in the script at `path` leads back to it.
fn names_itself(path: &str, spelling: &str) -> bool {
    let beside = match spelling {
        "." | "./" => Some("index"),
        _ => spelling.strip_prefix("./"),
    };
    let Some(beside) = beside else {
        return false;
    };
    let beside = beside.strip_suffix(".js").unwrap_or(beside);
    let name = path.get(dir_of(path).len()..).unwrap_or(path);
    let rest = name.trim_start_matches('/').strip_prefix(beside);
    rest.is_some_and(|ending| ending.is_empty() || ending.starts_with('.'))
}

/// A path written inside inline modules as the file's top level would write
/// it: each `super` that only leaves an inline module is dropped.
fn outward(path: &str, inline: usize) -> String {
    let mut path = path;
    for _ in 0..inline {
        match path.strip_prefix("super::") {
            Some(rest) => path = rest,
            None => break,
        }
    }
    if path == "*" {
        "self::*".to_owned()
    } else {
        path.to_owned()
    }
}

/// `name as alias`, or the name alone.
fn renamed(item: &str) -> (&str, Option<&str>) {
    match item.split_once(" as ") {
        Some((name, alias)) => (name.trim(), Some(alias.trim())),
        None => (item.trim(), None),
    }
}
