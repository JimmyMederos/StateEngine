//! Rust module paths, followed the way the compiler does: from the crate
//! root, a parent, a sibling `mod` or another crate, down through modules and
//! what each passes on. The index records the file of every `mod` and where
//! most import paths lead; this also follows paths through modules kept
//! elsewhere, and names a parent brings into scope for its children.
use super::{imports::Bound, resolve::Code, source::Source};
use crate::index::{
    Result,
    extract::{Grammar, manifests::parse_cargo_toml, same_family},
};
use crate::query::dir_of;
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

/// Modules and re-exports followed for one path.
const MAX_STEPS: usize = 12;
const INIT: &str = "/__init__.py";

/// A file whose every name another brings into scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Glob {
    pub file: i64,
    /// Whoever brings in the other file's names gets these too.
    pub public: bool,
    /// It holds the other file, which then sees what it keeps private.
    pub above: bool,
}

/// What module lookups have settled so far.
#[derive(Default)]
pub(super) struct Modules {
    bound: HashMap<(i64, String), Rc<[Bound]>>,
    below: HashMap<(i64, String, bool), Rc<[i64]>>,
    globs: HashMap<i64, Rc<[Glob]>>,
    parents: HashMap<i64, Rc<[i64]>>,
    namespaces: HashMap<(i64, String), Option<i64>>,
    /// Every library's root file by its crate name, empty when no manifest
    /// tells it.
    libraries: Option<HashMap<String, i64>>,
}

impl Code<'_> {
    /// What `name` is bound to in `file` by an import or a `mod`.
    pub(super) fn bound(&mut self, file: i64, name: &str) -> Result<Rc<[Bound]>> {
        let key = (file, name.to_owned());
        if let Some(known) = self.modules.bound.get(&key) {
            return Ok(Rc::clone(known));
        }
        let Some(imports) = self.imports_of(file)? else {
            return Ok(Rc::from([]));
        };
        // `use a::a;` looks its own first word up without itself.
        self.modules.bound.insert(key.clone(), Rc::from([]));
        let mut out = imports.bound(name).to_vec();
        if let Some(path) = imports.unplaced.get(name)
            && out == [Bound::Outside]
        {
            let found = self.by_folders(file, path)?;
            out = found.map_or(out, |found| vec![found]);
        }
        for path in imports.uses(name) {
            for found in self.item(file, path)? {
                if !out.contains(&found) {
                    out.push(found);
                }
            }
        }
        let out: Rc<[Bound]> = out.into();
        self.modules.bound.insert(key, Rc::clone(&out));
        Ok(out)
    }

    /// Files whose every name `file` brings into scope.
    pub(super) fn globs(&mut self, file: i64) -> Result<Rc<[Glob]>> {
        if let Some(known) = self.modules.globs.get(&file) {
            return Ok(Rc::clone(known));
        }
        let Some(imports) = self.imports_of(file)? else {
            return Ok(Rc::from([]));
        };
        self.modules.globs.insert(file, Rc::from([]));
        let whole = imports.globs.iter().map(|&file| Glob {
            file,
            public: true,
            above: false,
        });
        let mut out: Vec<Glob> = whole.collect();
        for glob in imports.glob_uses() {
            let steps = split(&glob.path);
            let near = matches!(steps.first(), Some(&("super" | "crate")));
            for found in self.module_at(file, &steps)? {
                if found != file {
                    let above = near && self.holds(found, file)?;
                    let known = out.iter_mut().find(|known| known.file == found);
                    let next = Glob {
                        file: found,
                        public: glob.public,
                        above,
                    };
                    match known {
                        Some(known) => known.public |= glob.public,
                        None => out.push(next),
                    }
                }
            }
        }
        let out: Rc<[Glob]> = out.into();
        self.modules.globs.insert(file, Rc::clone(&out));
        Ok(out)
    }

    /// What a `use` of `path` in `file` names: a module, something in one,
    /// or both. Nothing known of its first word means another crate's.
    fn item(&mut self, file: i64, path: &str) -> Result<Vec<Bound>> {
        let segments = split(path);
        let Some((&name, above)) = segments.split_last() else {
            return Ok(Vec::new());
        };
        let mut out: Vec<Bound> = Vec::new();
        for file in self.module_at(file, &segments)? {
            out.push(Bound::Module { file });
        }
        let homes = match above {
            [] => vec![file],
            above => self.module_at(file, above)?,
        };
        for file in homes {
            out.push(Bound::Name {
                file,
                name: name.to_owned(),
            });
        }
        if out.is_empty()
            && let Some(imports) = self.imports_of(file)?
        {
            // The index knows libraries named by their manifest alone.
            let spelled = imports.module(path);
            let spelled = spelled.or_else(|| imports.module(path.rsplit_once("::")?.0));
            out.extend(spelled.map(|file| Bound::Name {
                file,
                name: name.to_owned(),
            }));
        }
        if out.is_empty()
            && let Some(head) = segments.first()
            && !matches!(*head, "crate" | "self" | "super")
            && self.module_at(file, &[*head])?.is_empty()
        {
            out.push(Bound::Outside);
        }
        Ok(out)
    }

    /// The files of the module a path written at byte `at` leads to, `super`
    /// counted from the inline module it stands in.
    pub(super) fn module_from(
        &mut self,
        source: &Source,
        at: usize,
        path: &[&str],
    ) -> Result<Vec<i64>> {
        let inline = inline_depth(source, at);
        let ups = path.iter().take_while(|step| **step == "super").count();
        if inline == 0 || ups == 0 {
            return self.module_at(source.id, path);
        }
        let rest = &path[ups.min(inline)..];
        if rest.is_empty() {
            return Ok(vec![source.id]);
        }
        self.module_at(source.id, rest)
    }

    /// The files of the module `path` leads to from the top of `file`:
    /// several when one is written per platform.
    pub(super) fn module_at(&mut self, file: i64, path: &[&str]) -> Result<Vec<i64>> {
        let Some((&head, rest)) = path.split_first() else {
            return Ok(vec![file]);
        };
        let mut at = match head {
            "self" => vec![file],
            "super" => self.parents_of(file)?.to_vec(),
            "crate" => vec![self.crate_root(file)?],
            name => {
                let mut near = self.modules_below(file, name, MAX_STEPS, true)?.to_vec();
                if near.is_empty() {
                    near.extend(self.library(file, name)?);
                }
                near
            }
        };
        for &step in rest.iter().take(MAX_STEPS) {
            let mut next = Vec::new();
            for file in at {
                let found = match step {
                    "super" => self.parents_of(file)?,
                    step => self.modules_below(file, step, MAX_STEPS, true)?,
                };
                next.extend(found.iter().copied());
            }
            next.sort_unstable();
            next.dedup();
            at = next;
        }
        Ok(at)
    }

    /// Modules in scope in `file` as `name`: declared there, imported, or
    /// brought in by a glob. From `inside` it, what it keeps private counts.
    fn modules_below(
        &mut self,
        file: i64,
        name: &str,
        left: usize,
        inside: bool,
    ) -> Result<Rc<[i64]>> {
        let key = (file, name.to_owned(), inside);
        if let Some(known) = self.modules.below.get(&key) {
            return Ok(Rc::clone(known));
        }
        self.modules.below.insert(key.clone(), Rc::from([]));
        let mut out = match self.imports_of(file)? {
            Some(imports) => imports.modules(name).to_vec(),
            None => Vec::new(),
        };
        let bound = self.bound(file, name)?;
        if out.is_empty() && left > 0 && !bound.contains(&Bound::Outside) {
            for bound in bound.iter() {
                match bound {
                    Bound::Module { file } => out.push(*file),
                    Bound::Name { file: from, name } if *from != file => {
                        out.extend(self.modules_below(*from, name, left - 1, true)?.iter());
                    }
                    _ => {}
                }
            }
            for from in self.globs(file)?.iter() {
                if out.is_empty() && (inside || from.public) {
                    let below = self.modules_below(from.file, name, left - 1, from.above)?;
                    out.extend(below.iter());
                }
            }
        }
        if out.is_empty()
            && let Some(source) = self.sources.get(file)?
            && source.has_inline(name)
        {
            // `mod name { pub use .. }`: its names are read with the file's.
            out.push(file);
        }
        out.sort_unstable();
        out.dedup();
        let out: Rc<[i64]> = out.into();
        self.modules.below.insert(key, Rc::clone(&out));
        Ok(out)
    }

    /// What the dotted import path `path` in `file` leads to by the folders
    /// it says: in Python from one above `file` or its `src`, elsewhere from
    /// any, as the package `a.b` or the class `a.b` that holds it.
    fn by_folders(&mut self, file: i64, path: &str) -> Result<Option<Bound>> {
        let from = self.defs.path(file)?;
        let (home, name) = path.rsplit_once('.').unwrap_or(("", path));
        let (whole, home) = (path.replace('.', "/"), home.replace('.', "/"));
        if Grammar::detect(&from) != Grammar::Python {
            let named = self.defs.named(name)?;
            let held = named.iter().find(|def| {
                let class = def.path.rsplit_once('.').map_or("", |(class, _)| class);
                let leads = |place: &str| {
                    let root = place.strip_suffix(&*home);
                    root.is_some_and(|root| root.is_empty() || root.ends_with('/'))
                };
                same_family(&def.path, &from) && (leads(dir_of(&def.path)) || leads(class))
            });
            return Ok(held.map(|def| Bound::named(def.file, name)));
        }
        let mut below = &*from;
        while !below.is_empty() {
            below = dir_of(below);
            let slash = if below.is_empty() { "" } else { "/" };
            for (src, end) in [("", ".py"), ("", INIT), ("src/", ".py"), ("src/", INIT)] {
                let at = |path: &str| format!("{below}{slash}{src}{path}{end}");
                if let Some(file) = self.defs.file_at(&at(&whole))? {
                    return Ok(Some(Bound::Module { file }));
                }
                if let Some(file) = self.defs.file_at(&at(&home))? {
                    return Ok(Some(Bound::named(file, name)));
                }
            }
        }
        Ok(None)
    }

    /// The files that declare `file` as a module of theirs.
    fn parents_of(&mut self, file: i64) -> Result<Rc<[i64]>> {
        if let Some(known) = self.modules.parents.get(&file) {
            return Ok(Rc::clone(known));
        }
        let found = self
            .snapshot
            .connection()
            .prepare_cached(
                "SELECT DISTINCT file FROM imp WHERE target_file=?1 AND spelling GLOB 'mod *'",
            )?
            .query_map([file], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        let found: Rc<[i64]> = found.into();
        self.modules.parents.insert(file, Rc::clone(&found));
        Ok(found)
    }

    /// Whether `file` is a module somewhere below `above`.
    fn holds(&mut self, above: i64, file: i64) -> Result<bool> {
        let mut seen = HashSet::from([file]);
        let mut open = vec![file];
        while let Some(at) = open.pop().filter(|_| !self.sources.expired()) {
            for &parent in self.parents_of(at)?.iter() {
                if parent == above {
                    return Ok(true);
                }
                if seen.insert(parent) {
                    open.push(parent);
                }
            }
        }
        Ok(false)
    }

    /// The module a dotted path written in `file` names: `a.b` as imported,
    /// or a namespace and what it passes on.
    pub(super) fn dotted_module(&mut self, file: i64, path: &str) -> Result<Option<i64>> {
        if let Some(found) = self.imports_of(file)?.and_then(|i| i.module(path)) {
            return Ok(Some(found));
        }
        let mut at = file;
        for (index, step) in path.split('.').enumerate() {
            let bound = self.bound(at, step)?;
            let direct = bound.iter().find_map(|bound| match bound {
                Bound::Module { file } => Some(*file),
                _ => None,
            });
            let passed = bound.iter().find_map(|bound| match bound {
                Bound::Name { file, name } => Some((*file, name.clone())),
                _ => None,
            });
            let next = match (direct, passed) {
                (Some(file), _) => Some(file),
                (None, Some((file, name))) => self.submodule(file, &name)?,
                (None, None) if index > 0 => self.submodule(at, step)?,
                (None, None) => None,
            };
            let Some(next) = next else {
                return Ok(None);
            };
            at = next;
        }
        Ok(Some(at))
    }

    /// The module `package` declares, imports or passes on as `name`. Files
    /// that pass each other's names on are each looked in once.
    pub(super) fn submodule(&mut self, package: i64, name: &str) -> Result<Option<i64>> {
        let mut seen: HashSet<(i64, String)> = HashSet::new();
        let mut open = vec![(package, name.to_owned())];
        while let Some((package, name)) = open.pop() {
            if self.sources.expired() || !seen.insert((package, name.clone())) {
                continue;
            }
            let path = self.defs.path(package)?;
            if let Some(folder) = path.strip_suffix("__init__.py") {
                for path in [
                    format!("{folder}{name}.py"),
                    format!("{folder}{name}/__init__.py"),
                ] {
                    if let Some(file) = self.defs.file_at(&path)? {
                        return Ok(Some(file));
                    }
                }
                continue;
            }
            let Some(imports) = self.imports_of(package)? else {
                continue;
            };
            // `export * as name from`, or a namespace import passed on. What
            // it exports under the name comes before what it imports, and
            // both before what it passes on whole.
            open.extend(
                imports
                    .export_globs
                    .iter()
                    .rev()
                    .map(|from| (*from, name.clone())),
            );
            let mut bound = imports.exported(&name).to_vec();
            bound.extend_from_slice(&self.bound(package, &name)?);
            for bound in bound {
                match bound {
                    Bound::Module { file } => return Ok(Some(file)),
                    Bound::Name { file, name } if file != package => {
                        open.push((file, name));
                        break;
                    }
                    _ => {}
                }
            }
        }
        Ok(None)
    }

    /// Whether the first word of `path` is a crate or module the index does
    /// not hold.
    pub(super) fn foreign(&mut self, file: i64, path: &[&str]) -> Result<bool> {
        let Some(&head) = path.first() else {
            return Ok(false);
        };
        let local = matches!(head, "crate" | "self" | "super")
            || head.starts_with(|c: char| c.is_uppercase());
        Ok(!local && self.module_at(file, &[head])?.is_empty())
    }

    /// The file holding `namespace name { .. }` that `file` declares or
    /// passes on. Files that pass each other's names on are looked in once.
    pub(super) fn namespace(&mut self, file: i64, name: &str) -> Result<Option<i64>> {
        let key = (file, name.to_owned());
        if let Some(known) = self.modules.namespaces.get(&key) {
            return Ok(*known);
        }
        let mut seen: HashSet<(i64, String)> = HashSet::new();
        let mut open = vec![key.clone()];
        let mut found = None;
        while let Some((file, name)) = open.pop() {
            if self.sources.expired() || !seen.insert((file, name.clone())) {
                continue;
            }
            let source = self.sources.get(file)?;
            if source.is_some_and(|source| source.has_inline(&name)) {
                found = Some(file);
                break;
            }
            let Some(imports) = self.imports_of(file)? else {
                continue;
            };
            open.extend(
                imports
                    .export_globs
                    .iter()
                    .rev()
                    .map(|from| (*from, name.clone())),
            );
            let named = imports.exported(&name).iter().rev();
            open.extend(named.filter_map(|bound| match bound {
                Bound::Name { file, name } => Some((*file, name.clone())),
                Bound::Default { .. } | Bound::Module { .. } | Bound::Outside => None,
            }));
        }
        if !self.sources.expired() {
            self.modules.namespaces.insert(key, found);
        }
        Ok(found)
    }

    fn crate_root(&mut self, file: i64) -> Result<i64> {
        let mut at = file;
        for _ in 0..MAX_STEPS {
            let path = self.defs.path(at)?;
            if matches!(path.rsplit('/').next(), Some("lib.rs" | "main.rs")) {
                break;
            }
            match self.parents_of(at)?.first() {
                Some(&parent) if parent != at => at = parent,
                _ => break,
            }
        }
        Ok(at)
    }

    /// The root file of the crate named `name`, as code in `file` knows it.
    fn library(&mut self, file: i64, name: &str) -> Result<Option<i64>> {
        if let Some(found) = self.imports_of(file)?.and_then(|i| i.module(name)) {
            return Ok(Some(found));
        }
        let known = match &self.modules.libraries {
            Some(known) => known,
            None => {
                let found = self.libraries()?;
                self.modules.libraries.insert(found)
            }
        };
        Ok(known.get(name).copied())
    }

    /// Every `src/lib.rs` by the name of its crate, which is the one of the
    /// folder that holds `src` unless its manifest says otherwise.
    fn libraries(&mut self) -> Result<HashMap<String, i64>> {
        let mut select = (self.snapshot.connection())
            .prepare_cached("SELECT path, id FROM files WHERE path GLOB '*src/lib.rs'")?;
        let rows = select.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut out = HashMap::new();
        for row in rows {
            let (path, id) = row?;
            let folder = path.strip_suffix("src/lib.rs").unwrap_or("");
            let manifest = format!("{folder}Cargo.toml");
            let told = match self.defs.file_at(&manifest)? {
                Some(file) => self.sources.get(file)?,
                None => None,
            };
            let told = told.and_then(|told| parse_cargo_toml(&manifest, told.raw().as_bytes()));
            let name = folder.trim_end_matches('/').rsplit('/').next();
            let name = name.unwrap_or("").replace('-', "_");
            out.insert(told.map_or(name, |told| told.ident), id);
        }
        Ok(out)
    }

    /// Whether a word no module answers to may be the name of a crate here.
    pub(super) fn unnamed_crate(&self) -> bool {
        let known = self.modules.libraries.as_ref();
        known.is_some_and(|known| known.contains_key(""))
    }
}

fn split(path: &str) -> Vec<&str> {
    path.split("::").filter(|step| !step.is_empty()).collect()
}

/// Inline `mod name { .. }` blocks around byte `at`.
pub(super) fn inline_depth(source: &Source, at: usize) -> usize {
    source.inline_modules(source.line_of(at))
}
