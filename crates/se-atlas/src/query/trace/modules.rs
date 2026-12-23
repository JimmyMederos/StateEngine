//! Rust module paths, followed the way the compiler does: from the crate
//! root, a parent, a sibling `mod` or another crate, down through modules and
//! what each passes on. The index records where most import paths lead; this
//! also follows `#[path]` modules, `super` out of them, and names a parent
//! brings into scope for its children, which it does not.
use super::{
    imports::{Bound, Imports},
    resolve::{Code, package_of},
    source::Source,
    text::{byte_before, ident_byte, word_end},
};
use crate::index::{Result, extract::find_word, store::ReadSnapshot};
use crate::query::dir_of;
use rusqlite::OptionalExtension;
use std::{collections::HashMap, rc::Rc};

/// Modules and re-exports followed for one path.
const MAX_STEPS: usize = 12;
/// Files with a `#[path]` module looked at to find who mounts a file.
const MAX_MOUNTERS: usize = 24;

/// What module lookups have settled so far.
#[derive(Default)]
pub(super) struct Modules {
    bound: HashMap<(i64, String), Rc<[Bound]>>,
    below: HashMap<(i64, String), Rc<[i64]>>,
    globs: HashMap<i64, Rc<[i64]>>,
    parents: HashMap<i64, Rc<[i64]>>,
    /// Every library's root file by its crate name.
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
    pub(super) fn globs(&mut self, file: i64) -> Result<Rc<[i64]>> {
        if let Some(known) = self.modules.globs.get(&file) {
            return Ok(Rc::clone(known));
        }
        let Some(imports) = self.imports_of(file)? else {
            return Ok(Rc::from([]));
        };
        self.modules.globs.insert(file, Rc::from([]));
        let mut out = imports.globs.clone();
        for path in imports.glob_uses() {
            for found in self.module_at(file, &split(path))? {
                if !out.contains(&found) && found != file {
                    out.push(found);
                }
            }
        }
        let out: Rc<[i64]> = out.into();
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
                let mut near = self.modules_below(file, name, MAX_STEPS)?.to_vec();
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
                    step => self.modules_below(file, step, MAX_STEPS)?,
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
    /// brought in by a glob.
    fn modules_below(&mut self, file: i64, name: &str, left: usize) -> Result<Rc<[i64]>> {
        let key = (file, name.to_owned());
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
                        out.extend(self.modules_below(*from, name, left - 1)?.iter());
                    }
                    _ => {}
                }
            }
            for &from in self.globs(file)?.iter() {
                if !out.is_empty() {
                    break;
                }
                out.extend(self.modules_below(from, name, left - 1)?.iter());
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

    /// The files that declare `file` as a module of theirs.
    fn parents_of(&mut self, file: i64) -> Result<Rc<[i64]>> {
        if let Some(known) = self.modules.parents.get(&file) {
            return Ok(Rc::clone(known));
        }
        let mut found = self
            .snapshot
            .connection()
            .prepare_cached(
                "SELECT DISTINCT file FROM imp WHERE target_file=?1 AND spelling GLOB 'mod *'",
            )?
            .query_map([file], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        if found.is_empty() {
            for mounter in self.mounters(file)? {
                let mounts = self
                    .imports_of(mounter)?
                    .is_some_and(|imports| imports.mounts(file));
                if mounts {
                    found.push(mounter);
                }
            }
        }
        let found: Rc<[i64]> = found.into();
        self.modules.parents.insert(file, Rc::clone(&found));
        Ok(found)
    }

    /// Files with a module the index could not place that also hold the
    /// file's name, as the text of a `#[path]` does.
    fn mounters(&mut self, file: i64) -> Result<Vec<i64>> {
        let path = self.defs.path(file)?;
        let stem = path.strip_suffix("/mod.rs").unwrap_or(&path);
        let stem = stem.rsplit('/').next().unwrap_or(stem);
        let stem = stem.strip_suffix(".rs").unwrap_or(stem).to_lowercase();
        let Some(token) = self.snapshot.token_id(&stem)? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (holder, _) in self.snapshot.read_postings(token)? {
            let unplaced = self
                .snapshot
                .connection()
                .prepare_cached(
                    "SELECT 1 FROM imp WHERE file=?1 AND target_file IS NULL
                     AND spelling GLOB 'mod *' LIMIT 1",
                )?
                .query_row([holder], |_| Ok(()))
                .optional()?;
            if unplaced.is_some() {
                out.push(holder);
            }
        }
        // The mounter of a shared file is most likely near it.
        let package = package_of(&path).to_owned();
        let mut near = Vec::new();
        for holder in out {
            let far = package_of(&self.defs.path(holder)?) != package;
            near.push((far, holder));
        }
        near.sort_unstable();
        near.truncate(MAX_MOUNTERS);
        Ok(near.into_iter().map(|(_, holder)| holder).collect())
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
            None => self.modules.libraries.insert(libraries(self.snapshot)?),
        };
        Ok(known.get(name).copied())
    }
}

/// `src/lib.rs` files by the name of the folder that holds `src`, which is
/// the crate's name unless its manifest says otherwise.
fn libraries(snapshot: &ReadSnapshot<'_>) -> Result<HashMap<String, i64>> {
    let mut select = snapshot
        .connection()
        .prepare_cached("SELECT path, id FROM files WHERE path GLOB '*src/lib.rs'")?;
    let rows = select.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    let mut out = HashMap::new();
    for row in rows {
        let (path, id) = row?;
        let folder = path.strip_suffix("/src/lib.rs").unwrap_or("");
        let name = folder.rsplit('/').next().unwrap_or(folder);
        out.insert(name.replace('-', "_"), id);
    }
    Ok(out)
}

fn split(path: &str) -> Vec<&str> {
    path.split("::").filter(|step| !step.is_empty()).collect()
}

/// Inline `mod name { .. }` blocks around byte `at`.
pub(super) fn inline_depth(source: &Source, at: usize) -> usize {
    source.inline_modules(source.line_of(at)).len()
}

/// The files `#[path = ".."]` attributes above `mod name;` point at: one, or
/// one per platform.
fn mounted(source: &Source, lines: &[u32]) -> Vec<String> {
    const MAX_ABOVE: u32 = 12;
    let mut out = Vec::new();
    for &line in lines {
        for above in (line.saturating_sub(MAX_ABOVE)..line).rev() {
            if above == 0 {
                break;
            }
            let written = source.line(above).trim();
            if let Some(path) = path_value(written) {
                out.push(joined(dir_of(&source.path), path));
                break;
            }
            // Another item ends this one's attributes.
            if written.ends_with([';', '}']) || written.is_empty() {
                break;
            }
        }
    }
    out
}

/// The lines each `mod name;` or `mod name {` stands on.
fn declaring(source: &Source) -> HashMap<&str, Vec<u32>> {
    let text = source.masked();
    let mut out: HashMap<&str, Vec<u32>> = HashMap::new();
    for (at, _) in text.match_indices("mod ") {
        let start = at + 4;
        if let Some(name) = text.get(start..word_end(text, start))
            && !name.is_empty()
            && !ident_byte(byte_before(text, at))
        {
            out.entry(name).or_default().push(source.line_of(at));
        }
    }
    out
}

/// Where `mod name;` inside inline modules keeps its file: in a folder named
/// for each of them.
fn nested(source: &Source, name: &str, lines: &[u32]) -> Vec<String> {
    let path: &str = &source.path;
    let own = match path.rsplit('/').next() {
        Some("lib.rs" | "main.rs" | "mod.rs") => dir_of(path),
        _ => path.strip_suffix(".rs").unwrap_or(path),
    };
    let mut out = Vec::new();
    for &line in lines {
        let around = source.inline_modules(line);
        if !around.is_empty() {
            let folder = joined(own, &around.join("/"));
            out.push(joined(&folder, &format!("{name}.rs")));
            out.push(joined(&folder, &format!("{name}/mod.rs")));
        }
    }
    out
}

/// Where a crate root keeps module `name`. A file right under `tests`,
/// `benches`, `examples` or `src/bin` is a crate of its own, so its modules
/// are its neighbours.
fn beside(path: &str, name: &str) -> Vec<String> {
    let folder = dir_of(path);
    let root = matches!(
        folder.rsplit('/').next(),
        Some("tests" | "benches" | "examples" | "bin")
    );
    match root {
        true => vec![
            format!("{folder}/{name}.rs"),
            format!("{folder}/{name}/mod.rs"),
        ],
        false => Vec::new(),
    }
}

/// `x` of `#[path = "x"]`, alone or inside a `cfg_attr`.
fn path_value(line: &str) -> Option<&str> {
    if !line.starts_with("#[") {
        return None;
    }
    let at = find_word(line, "path")?;
    let value = line.get(at + 4..)?.trim_start().strip_prefix('=')?;
    let value = value.trim_start().strip_prefix('"')?;
    value.split('"').next()
}

pub(super) fn joined(folder: &str, path: &str) -> String {
    let mut parts: Vec<&str> = folder.split('/').filter(|part| !part.is_empty()).collect();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// The module tables of a Rust file: its `mod` declarations, whichever way
/// each names its file.
pub(super) fn declared(
    snapshot: &ReadSnapshot<'_>,
    source: &Source,
    placed: impl Iterator<Item = (String, Option<i64>)>,
) -> Result<HashMap<String, Vec<i64>>> {
    let mut out: HashMap<String, Vec<i64>> = HashMap::new();
    let mut lines = None;
    for (name, file) in placed {
        let files = out.entry(name.clone()).or_default();
        files.extend(file);
        if file.is_some() {
            continue;
        }
        let lines = lines.get_or_insert_with(|| declaring(source));
        let lines = lines.get(name.as_str()).map_or(&[][..], Vec::as_slice);
        let mut paths = mounted(source, lines);
        if paths.is_empty() {
            paths = beside(&source.path, &name);
            paths.extend(nested(source, &name, lines));
        }
        for path in paths {
            let found: Option<i64> = snapshot
                .connection()
                .prepare_cached("SELECT id FROM files WHERE path=?1")?
                .query_row([path], |row| row.get(0))
                .optional()?;
            files.extend(found);
        }
    }
    Ok(out)
}

impl Imports {
    /// Whether one of this file's modules is `file`.
    fn mounts(&self, file: i64) -> bool {
        self.mods.values().any(|files| files.contains(&file))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mounted_module_is_found_beside_the_file_that_mounts_it() {
        assert_eq!(
            path_value("#[path = \"../rebind/mail.rs\"]"),
            Some("../rebind/mail.rs")
        );
        assert_eq!(
            path_value("#[cfg_attr(unix, path = \"unix.rs\")]"),
            Some("unix.rs")
        );
        assert_eq!(path_value("#[doc = \"path\"]"), None);
        assert_eq!(
            joined("crates/core/src/ops", "../rebind/mail.rs"),
            "crates/core/src/rebind/mail.rs"
        );
        assert_eq!(joined("", "./a/b.rs"), "a/b.rs");
    }
}
