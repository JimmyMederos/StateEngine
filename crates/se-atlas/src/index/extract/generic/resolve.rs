//! From an import's spelling to the file it means, for languages that have
//! no resolver of their own.
//!
//! A spelling is tried as a path beside the importing file, from the root and
//! from the language's source folders, and then by its last part: the one
//! file whose name and folders answer to every part. Two answers are none.
use super::{Grammar, Role, Spec, listed};
use std::collections::{HashMap, HashSet};

/// Folders walked up from an importing file.
const MAX_FOLDERS: usize = 12;

/// Files of the listed languages by what an import would call them.
#[derive(Default)]
pub(crate) struct Names {
    by_stem: HashMap<String, Vec<String>>,
}

/// Case and `_`/`-` differ between a module's name and its file's.
fn fold(part: &str) -> String {
    part.chars()
        .filter(|c| !matches!(c, '_' | '-'))
        .flat_map(char::to_lowercase)
        .collect()
}

fn split_path(path: &str) -> (&str, &str, &str) {
    let (dir, name) = path
        .rfind('/')
        .map_or(("", path), |at| path.split_at(at + 1));
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    (dir, stem, ext)
}

/// The row whose imports may mean `path`; an ending nobody listed counts as
/// a language of its own.
fn spec_of(path: &str) -> Option<&'static Spec> {
    match Grammar::detect(path) {
        Grammar::Listed(spec) => Some(spec),
        Grammar::Text if !super::is_prose_name(path) && !split_path(path).2.is_empty() => {
            Some(PLAIN)
        }
        _ => None,
    }
}

/// A file no row describes.
pub(super) static PLAIN: &Spec = &Spec {
    roots: "src lib",
    ..Spec::NONE
};

/// The row that looks up what a built-in language's own rules did not find.
pub(crate) fn fallback(grammar: Grammar) -> Option<&'static Spec> {
    match grammar {
        Grammar::TypeScript | Grammar::JavaScript => Some(WEB),
        Grammar::Text | Grammar::Shell | Grammar::Makefile => Some(PLAIN),
        _ => None,
    }
}

/// Script files behind an alias such as `@/` or `$lib/`.
static WEB: &Spec = &Spec {
    ext: "ts tsx js jsx mjs vue svelte astro",
    roots: "src app src/lib lib",
    index: "index",
    family: "typescript",
    ..Spec::NONE
};

/// The name an import calls `path` by: its folder's for an index file.
fn key_of(spec: &Spec, path: &str) -> String {
    let (dir, stem, _) = split_path(path);
    let index = listed(spec.index, &stem.to_ascii_lowercase());
    let folder = dir.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    if index && !folder.is_empty() {
        fold(folder)
    } else {
        // A Sass partial is imported without its underscore, as folded.
        fold(stem)
    }
}

impl Names {
    pub fn insert(&mut self, path: &str) {
        if let Some(spec) = spec_of(path)
            && (spec.role == Role::Code || spec.family == "css")
        {
            self.by_stem
                .entry(key_of(spec, path))
                .or_default()
                .push(path.to_owned());
        }
    }

    pub fn remove(&mut self, path: &str) {
        if let Some(spec) = spec_of(path)
            && let Some(paths) = self.by_stem.get_mut(&key_of(spec, path))
        {
            paths.retain(|known| known != path);
        }
    }
}

/// Where one import is looked up.
pub(crate) struct Lookup<'a> {
    pub files: &'a HashSet<String>,
    pub names: &'a Names,
    pub from: &'a str,
}

impl Lookup<'_> {
    /// The one file `spelling` means, if the repository has it.
    pub fn find(&self, spec: &Spec, spelling: &str) -> Option<String> {
        let cleaned = clean(spelling);
        let parts: Vec<&str> = parts(&cleaned);
        if parts.is_empty() {
            return None;
        }
        // `@/ui/Card`: from the source folder of the package it stands in.
        let aliased = ["@/", "~/", "$lib/", "#/"]
            .iter()
            .any(|lead| spelling.starts_with(lead));
        if spec == WEB && !aliased {
            return None;
        }
        if aliased && spec.family() == Grammar::TypeScript.tag() {
            return self.at_path(WEB, &cleaned);
        }
        self.at_path(spec, &cleaned)
            .or_else(|| self.at_path(spec, &parts.join("/")))
            .or_else(|| self.by_name(spec, &parts))
    }

    /// `path` beside the importing file, from the root, or from a source
    /// folder, with the language's endings and index files tried.
    fn at_path(&self, spec: &Spec, path: &str) -> Option<String> {
        if path.contains(char::is_whitespace) {
            return None;
        }
        let here = split_path(self.from).0;
        // Beside the file, then under each folder around it and its source
        // folders, so a package's own files come before another's.
        let mut base = here;
        for _ in 0..MAX_FOLDERS {
            let roots = spec
                .roots
                .split(' ')
                .filter(|root| !root.is_empty() && (path.contains('/') || base.is_empty()));
            for root in std::iter::once("").chain(roots) {
                let slash = if root.is_empty() { "" } else { "/" };
                let full = normalize(&format!("{base}{root}{slash}{path}"));
                if let Some(found) = full.and_then(|full| self.candidate(spec, &full)) {
                    return Some(found);
                }
            }
            if base.is_empty() || path.starts_with('.') {
                break;
            }
            base = if path.contains('/') {
                split_path(base.trim_end_matches('/')).0
            } else {
                ""
            };
        }
        None
    }

    fn candidate(&self, spec: &Spec, full: &str) -> Option<String> {
        let known =
            |path: String| (path != self.from && self.files.contains(&path)).then_some(path);
        if let Some(found) = known(full.to_owned()) {
            return Some(found);
        }
        let (dir, name) = full
            .rfind('/')
            .map_or(("", full), |at| full.split_at(at + 1));
        let exts = if spec == PLAIN {
            split_path(self.from).2
        } else {
            spec.ext
        };
        for ext in exts.split(' ') {
            let found =
                known(format!("{full}.{ext}")).or_else(|| known(format!("{dir}_{name}.{ext}")));
            if found.is_some() {
                return found;
            }
        }
        for index in spec.index.split(' ').filter(|index| !index.is_empty()) {
            for ext in exts.split(' ') {
                if let Some(found) = known(format!("{full}/{index}.{ext}")) {
                    return Some(found);
                }
            }
        }
        spec.names
            .split(' ')
            .chain(["CMakeLists.txt", "BUILD.bazel", "BUILD"])
            .filter(|name| {
                !name.is_empty() && !spec.index.is_empty() && spec_of(name) == Some(spec)
            })
            .find_map(|name| known(format!("{full}/{name}")))
    }

    /// The one file whose name and folders answer to `parts`, last first.
    fn by_name(&self, spec: &Spec, parts: &[&str]) -> Option<String> {
        let folded: Vec<String> = parts.iter().map(|part| fold(part)).collect();
        // `a.b.Class.member` and `Mod.function` name what the file holds.
        for dropped in 0..=1usize.min(folded.len().saturating_sub(2)) {
            let wanted = &folded[..folded.len() - dropped];
            let last = wanted.last()?;
            let Some(paths) = self.names.by_stem.get(last) else {
                continue;
            };
            // The one closest to the importing file, if it is alone there.
            let mut best: Option<(usize, &str)> = None;
            let mut tied = false;
            for path in paths.iter().filter(|path| *path != self.from) {
                if !self.related(spec, path) || !answers(spec, path, wanted) {
                    continue;
                }
                let near = shared_folders(self.from, path);
                match best {
                    Some((nearest, _)) if near < nearest => {}
                    Some((nearest, _)) if near == nearest => tied = true,
                    _ => {
                        best = Some((near, path));
                        tied = false;
                    }
                }
            }
            if let Some((_, path)) = best {
                return (!tied).then(|| path.to_owned());
            }
        }
        None
    }

    fn related(&self, spec: &Spec, path: &str) -> bool {
        let same_ending = || split_path(self.from).2 == split_path(path).2;
        spec_of(path).is_some_and(|other| other.family() == spec.family())
            && (spec != PLAIN || same_ending())
    }
}

/// Folders two paths have in common from the root.
fn shared_folders(a: &str, b: &str) -> usize {
    let folders = |path| split_path(path).0.split('/');
    folders(a)
        .zip(folders(b))
        .take_while(|(a, b)| a == b && !a.is_empty())
        .count()
}

/// Whether every part before the last names a folder of `path`, in order.
/// Where a language maps a root namespace onto a source folder, up to two
/// leading parts may be missing if the rest starts right at that folder.
fn answers(spec: &Spec, path: &str, wanted: &[String]) -> bool {
    let (dir, stem, _) = split_path(path);
    let mut folders: Vec<&str> = dir.split('/').filter(|part| !part.is_empty()).collect();
    if listed(spec.index, &stem.to_ascii_lowercase()) {
        folders.pop();
    }
    let mut left = folders.as_slice();
    let mut missing = wanted.len() - 1;
    for want in wanted[..wanted.len() - 1].iter().rev() {
        let Some(at) = left.iter().rposition(|folder| fold(folder) == *want) else {
            break;
        };
        left = &left[..at];
        missing -= 1;
    }
    let rooted = left
        .last()
        .is_none_or(|folder| listed(spec.roots, &folder.to_ascii_lowercase()));
    missing == 0 || spec.is(super::trait_of::ROOT_PREFIX) && missing <= 2 && rooted
}

/// The path part of a spelling: variables such as `$DIR/` and labels such as
/// `//pkg:file` stripped down to it.
fn clean(spelling: &str) -> String {
    let mut text = spelling.trim().trim_start_matches("file:").to_owned();
    if let Some((scheme, rest)) = text.split_once("package:")
        && scheme.is_empty()
    {
        text = rest
            .split_once('/')
            .map_or(String::new(), |(_, path)| path.to_owned());
    }
    if text.starts_with('@') || text.starts_with('~') {
        text = text
            .split_once("//")
            .or_else(|| text.split_once('/'))
            .map_or(String::new(), |(_, path)| path.to_owned());
    }
    if text.starts_with('$') || text.starts_with('%') {
        text = text
            .split_once(['/', '\\'])
            .map_or(String::new(), |(_, path)| path.to_owned());
    }
    let label = text.starts_with("//") || text.starts_with(':');
    let text = text.trim_start_matches(['/', ':']);
    let text = text.split(['?', '#']).next().unwrap_or(text);
    if label {
        text.replace(':', "/")
    } else {
        text.to_owned()
    }
}

/// The parts of a module's name or a path, `.` and `..` aside.
fn parts(spelling: &str) -> Vec<&str> {
    let split: Vec<&str> = if spelling.contains('/') {
        let path = spelling.split('/');
        let mut parts: Vec<&str> = path.collect();
        if let Some(last) = parts.pop() {
            // `lib/config.rb` names its file; `Data.Map` has no such ending.
            let stem = last.rsplit_once('.').map_or(last, |(stem, _)| stem);
            parts.push(if stem.is_empty() { last } else { stem });
        }
        parts
    } else if spelling.contains("::") {
        spelling.split("::").collect()
    } else if spelling.contains('\\') {
        spelling.split('\\').collect()
    } else if matches!(Grammar::detect(spelling), Grammar::Listed(_))
        && !spelling.contains(char::is_uppercase)
    {
        vec![spelling.rsplit_once('.').map_or(spelling, |(stem, _)| stem)]
    } else {
        spelling.split(['.', ':']).collect()
    };
    split
        .into_iter()
        .filter(|part| !matches!(*part, "" | "." | ".." | "*" | "_"))
        .collect()
}

/// Resolve `.` and `..`; `None` when the path leaves the root.
fn normalize(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}
