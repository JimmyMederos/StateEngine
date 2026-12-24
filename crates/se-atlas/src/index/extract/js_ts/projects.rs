//! Imports of JavaScript and TypeScript that settings files decide: names a
//! `tsconfig.json` or `jsconfig.json` maps (`paths` and `baseUrl`, through
//! `extends` and `references`), a package's own `#names`, and packages of the
//! same repository by the name in their `package.json`.
//!
//! What a package publishes is usually built and not in the repository, so a
//! published path also stands for the source it is built from.
use super::settings::{Config, Package, closest, pnpm_folders};
use crate::index::extract::paths::{dir_of, joined};
use ignore::gitignore::GitignoreBuilder;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Settings files one may extend in a row.
const MAX_EXTENDED: usize = 16;
/// Folders a package is built into, and those often found inside them.
const OUTPUTS: [&str; 8] = ["dist", "build", "lib", "out", "output", "es", "esm", "cjs"];
const INNER_OUTPUTS: [&str; 10] = [
    "esm", "cjs", "es", "umd", "types", "module", "node", "browser", "main", "source",
];

/// Every settings file read, and what they come to together.
#[derive(Default)]
pub(crate) struct Projects {
    configs: BTreeMap<String, Config>,
    packages: BTreeMap<String, Package>,
    /// The folders each `pnpm-workspace.yaml` lists.
    listed: BTreeMap<String, Vec<String>>,
    /// Mappings in force in a folder that has a settings file of its own.
    mapped: HashMap<String, Vec<Mapping>>,
    /// Manifests by the package's name.
    named: HashMap<String, Vec<String>>,
    /// The workspace folder each package's folder belongs to.
    workspaces: HashMap<String, String>,
}

/// The names one settings file maps, with what it extends applied.
#[derive(Default)]
struct Mapping {
    /// The folder of the file, with its slash: only code below it is meant.
    folder: String,
    /// Where bare names are looked up, when the file says so.
    base_url: Option<String>,
    /// Patterns with the folder their targets are written from.
    paths: Option<(String, BTreeMap<String, Vec<String>>)>,
}

pub(crate) fn is_settings(path: &str) -> bool {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    matches!(leaf, "package.json" | "pnpm-workspace.yaml")
        || leaf.ends_with(".json") && (leaf.starts_with("tsconfig") || leaf.starts_with("jsconfig"))
}

impl Projects {
    /// Read one settings file; true when what it says about imports changed.
    /// [`Self::settle`] applies it.
    pub fn observe(&mut self, path: &str, bytes: &[u8]) -> bool {
        let leaf = path.rsplit('/').next().unwrap_or(path);
        match leaf {
            "package.json" => replace(&mut self.packages, path, Package::read(bytes)),
            "pnpm-workspace.yaml" => replace(&mut self.listed, path, pnpm_folders(bytes)),
            _ => replace(&mut self.configs, path, Config::read(bytes)),
        }
    }

    /// Whether `path` was read as a settings file, whatever its name.
    pub fn extends(&self, path: &str) -> bool {
        self.configs.contains_key(path)
    }

    /// Forget one file; true when it was a settings file.
    pub fn remove(&mut self, path: &str) -> bool {
        self.packages.remove(path).is_some()
            | self.listed.remove(path).is_some()
            | self.configs.remove(path).is_some()
    }

    /// Work out what all files read so far come to together.
    pub fn settle(&mut self) {
        self.named.clear();
        for (path, package) in &self.packages {
            if let Some(name) = &package.name {
                let paths = self.named.entry(name.clone()).or_default();
                paths.push(path.clone());
            }
        }
        self.workspaces = self.memberships();
        let mut mapped: HashMap<String, Vec<Mapping>> = HashMap::new();
        for leaf in ["tsconfig.json", "jsconfig.json"] {
            for path in self.configs.keys() {
                let folder = dir_of(path);
                if &path[folder.len()..] == leaf {
                    let own = self.governing(path);
                    mapped.entry(folder.to_owned()).or_default().extend(own);
                }
            }
        }
        self.mapped = mapped;
    }

    /// Settings files under any name that others extend or refer to and that
    /// were not read yet.
    pub fn wanted(&self, files: &HashSet<String>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (path, config) in &self.configs {
            let extended = config.extends.iter().flat_map(|to| self.extended(path, to));
            let referred = config.references.iter().flat_map(|to| referred(path, to));
            for place in extended.chain(referred) {
                if files.contains(&place)
                    && !self.configs.contains_key(&place)
                    && !out.contains(&place)
                {
                    out.push(place);
                }
            }
        }
        out
    }

    /// Add what these settings say about imports to the digest of all
    /// manifests.
    pub fn digest(&self, hasher: &mut blake3::Hasher) {
        let read = (&self.configs, &self.packages, &self.listed);
        hasher.update(format!("settings\0{read:?}\0").as_bytes());
    }

    /// The file a bare `spelling` in `from` reaches.
    pub fn find(&self, files: &HashSet<String>, from: &str, spelling: &str) -> Option<String> {
        if spelling.starts_with("node:") || spelling.contains("://") {
            return None;
        }
        self.mapped(files, from, spelling).or_else(|| {
            if !spelling.starts_with('#') {
                return self.package(files, from, spelling);
            }
            let (folder, package) = self.packages_above(from).next()?;
            self.published(files, folder, &package.import(spelling))
        })
    }

    fn mapped(&self, files: &HashSet<String>, from: &str, spelling: &str) -> Option<String> {
        for folder in folders_above(from) {
            let mut named = false;
            let mappings = self.mapped.get(folder).into_iter().flatten();
            for mapping in mappings.filter(|mapping| from.starts_with(&mapping.folder)) {
                if let Some((base, paths)) = &mapping.paths
                    && let Some((pattern, middle)) = closest(paths.keys(), spelling)
                {
                    named |= pattern != "*";
                    let targets = paths[pattern].iter().map(|to| to.replace('*', middle));
                    let mut places = targets.map(|target| joined(base, &target));
                    if let Some(found) = places.find_map(|place| script(files, &place?)) {
                        return Some(found);
                    }
                }
                if let Some(base) = &mapping.base_url
                    && let Some(place) = joined(base, spelling)
                    && let Some(found) = script(files, &place)
                {
                    return Some(found);
                }
            }
            if named {
                break;
            }
        }
        None
    }

    fn package(&self, files: &HashSet<String>, from: &str, spelling: &str) -> Option<String> {
        let (name, rest) = split_name(spelling);
        // Most imports name a library, which no folder here is called.
        let known = self.named.get(name);
        let manifest = self.manifest(from, name, known)?;
        let package = self.packages.get(&manifest)?;
        self.published(files, dir_of(&manifest), &package.export(rest))
    }

    /// The manifest of the package `from` means by `name`.
    fn manifest(&self, from: &str, name: &str, known: Option<&Vec<String>>) -> Option<String> {
        for (folder, package) in self.packages_above(from) {
            if package.name.as_deref() == Some(name) {
                return Some(format!("{folder}package.json"));
            }
            let Some(source) = package.dependencies.get(name) else {
                continue;
            };
            let mut local = ["file:", "link:", "portal:"].iter();
            if let Some(path) = local.find_map(|lead| source.strip_prefix(lead)) {
                let place = joined(folder, path).map(|at| format!("{at}/package.json"))?;
                return self.packages.contains_key(&place).then_some(place);
            }
            // A version is met by the workspace first, then a registry.
            let member = self.member(folder, name);
            let here = source.starts_with("workspace:");
            return member.or_else(|| only(known.filter(|_| here)));
        }
        let mut above = folders_above(from);
        match above.find(|folder| self.workspaces.contains_key(*folder)) {
            Some(folder) => self.member(folder, name),
            None => only(known),
        }
    }

    /// The manifest of the package `name` in the workspace of `folder`.
    fn member(&self, folder: &str, name: &str) -> Option<String> {
        let workspace = self.workspaces.get(folder)?;
        let mut paths = self.named.get(name)?.iter();
        paths
            .find(|path| self.workspaces.get(dir_of(path)) == Some(workspace))
            .cloned()
    }

    fn packages_above<'a>(&'a self, from: &'a str) -> impl Iterator<Item = (&'a str, &'a Package)> {
        folders_above(from).filter_map(|folder| {
            let package = self.packages.get(&format!("{folder}package.json"))?;
            Some((folder, package))
        })
    }

    /// The first file of `targets`, as published or as the source it is
    /// built from.
    fn published(
        &self,
        files: &HashSet<String>,
        folder: &str,
        targets: &[String],
    ) -> Option<String> {
        targets.iter().find_map(|target| {
            let place = joined(folder, target)?;
            script(files, &place).or_else(|| built_from(files, folder, &place))
        })
    }

    /// The source of `place`, a built file the repository does not hold.
    pub fn source(&self, files: &HashSet<String>, place: &str) -> Option<String> {
        let mut above = folders_above(place);
        let folder =
            above.find(|folder| self.packages.contains_key(&format!("{folder}package.json")))?;
        built_from(files, folder, place)
    }

    /// The workspace folder of every package folder that belongs to one, the
    /// workspace's own included.
    fn memberships(&self) -> HashMap<String, String> {
        let packages = self.packages.iter();
        let own = packages.map(|(path, package)| (dir_of(path), &package.workspaces));
        let pnpm = self
            .listed
            .iter()
            .map(|(path, listed)| (dir_of(path), listed));
        let mut spaces: Vec<_> = own.filter(|(_, l)| !l.is_empty()).chain(pnpm).collect();
        // The innermost workspace a package is listed in is its own.
        spaces.sort_by_key(|(folder, _)| folder.len());
        let mut out = HashMap::new();
        for (space, patterns) in spaces {
            let mut listed = GitignoreBuilder::new("");
            // What is left out stays out, wherever it is written.
            let (left_out, held): (Vec<_>, Vec<_>) = patterns
                .iter()
                .partition(|pattern| pattern.starts_with('!'));
            for pattern in held.into_iter().chain(left_out) {
                let path = pattern.trim_start_matches('!');
                let not = &pattern[..pattern.len() - path.len()];
                // One that cannot be read lists nothing.
                let _ = listed.add_line(None, &format!("{not}/{}", path.trim_start_matches("./")));
            }
            let Ok(listed) = listed.build() else { continue };
            for path in self.packages.keys() {
                let folder = dir_of(path);
                let Some(below) = folder.strip_prefix(space) else {
                    continue;
                };
                let below = below.trim_end_matches('/');
                if below.is_empty() || listed.matched(below, true).is_ignore() {
                    out.insert(folder.to_owned(), space.to_owned());
                }
            }
            out.insert(space.to_owned(), space.to_owned());
        }
        out
    }

    /// The mappings of one settings file, then of those it refers to: a file
    /// that only lists projects leaves the names to them.
    fn governing(&self, path: &str) -> Vec<Mapping> {
        let mut out = vec![self.mapping(path)];
        if let Some(config) = self.configs.get(path) {
            for to in &config.references {
                let place = referred(path, to)
                    .into_iter()
                    .find(|place| self.configs.contains_key(place));
                out.extend(place.map(|place| self.mapping(&place)));
            }
        }
        out.retain(|mapping| mapping.base_url.is_some() || mapping.paths.is_some());
        out
    }

    fn mapping(&self, path: &str) -> Mapping {
        let folder = dir_of(path);
        let mut out = Mapping::default();
        self.apply(path, folder, MAX_EXTENDED, &mut out);
        // Targets are written from `baseUrl` when one is in force.
        if let (Some(base), Some((from, _))) = (&out.base_url, &mut out.paths) {
            from.clone_from(base);
        }
        out.folder = folder.to_owned();
        out
    }

    /// What `path` extends, overridden by what it says itself.
    fn apply(&self, path: &str, leaf: &str, left: usize, out: &mut Mapping) {
        let Some(config) = self.configs.get(path).filter(|_| left > 0) else {
            return;
        };
        for to in &config.extends {
            let mut places = self.extended(path, to).into_iter();
            if let Some(place) = places.find(|place| self.configs.contains_key(place)) {
                self.apply(&place, leaf, left - 1, out);
            }
        }
        let own = dir_of(path);
        let place = |text: &str| match text.strip_prefix("${configDir}") {
            Some(rest) => joined(leaf, rest.trim_start_matches('/')),
            None => joined(own, text),
        };
        if let Some(base) = &config.base_url {
            out.base_url = place(base).map(|base| slashed(&base));
        }
        if let Some(paths) = &config.paths {
            let mut paths = paths.clone();
            for target in paths.values_mut().flatten() {
                if target.starts_with("${configDir}")
                    && let Some(at) = place(target)
                {
                    *target = format!("/{at}");
                }
            }
            out.paths = Some((own.to_owned(), paths));
        }
    }

    /// The places `extends: to` in `path` may mean.
    fn extended(&self, path: &str, to: &str) -> Vec<String> {
        let place = if to.starts_with('.') {
            joined(dir_of(path), to)
        } else {
            // A package that holds shared settings: `@scope/name/base.json`.
            let (name, rest) = split_name(to);
            let rest = if rest.is_empty() {
                "tsconfig.json"
            } else {
                rest.trim_start_matches('/')
            };
            only(self.named.get(name)).and_then(|manifest| joined(dir_of(&manifest), rest))
        };
        place.map_or(Vec::new(), |place| {
            vec![place.clone(), format!("{place}.json")]
        })
    }
}

fn replace<T: PartialEq>(map: &mut BTreeMap<String, T>, path: &str, next: Option<T>) -> bool {
    if map.get(path) == next.as_ref() {
        return false;
    }
    match next {
        Some(next) => map.insert(path.to_owned(), next),
        None => map.remove(path),
    };
    true
}

fn only(paths: Option<&Vec<String>>) -> Option<String> {
    match paths?.as_slice() {
        [path] => Some(path.clone()),
        _ => None,
    }
}

/// The files `references: to` in `path` may mean.
fn referred(path: &str, to: &str) -> Vec<String> {
    joined(dir_of(path), to).map_or(Vec::new(), |place| {
        vec![place.clone(), format!("{}tsconfig.json", slashed(&place))]
    })
}

/// The folders around a file, each with its slash, from its own to the root.
fn folders_above(from: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(dir_of(from));
    std::iter::from_fn(move || {
        let folder = next?;
        next = (!folder.is_empty()).then(|| dir_of(folder.trim_end_matches('/')));
        Some(folder)
    })
}

fn slashed(folder: &str) -> String {
    match folder {
        "" => String::new(),
        folder => format!("{folder}/"),
    }
}

/// A package's name, `@scope/name` or `name`, and what follows it.
fn split_name(spelling: &str) -> (&str, &str) {
    let slashes = usize::from(spelling.starts_with('@'));
    let end = spelling.match_indices('/').nth(slashes);
    spelling.split_at(end.map_or(spelling.len(), |(at, _)| at))
}

/// The source `place` is built from in the package of `folder`.
fn built_from(files: &HashSet<String>, folder: &str, place: &str) -> Option<String> {
    let mut sources = sources(place.strip_prefix(folder)?).into_iter();
    sources.find_map(|source| script(files, &format!("{folder}{source}")))
}

/// Where the source of a built file may be, the closest first.
fn sources(built: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some((first, mut rest)) = built.split_once('/') else {
        return out;
    };
    if !OUTPUTS.contains(&first) {
        return out;
    }
    loop {
        out.extend([format!("src/{rest}"), rest.to_owned()]);
        match rest.split_once('/') {
            Some((inner, below)) if INNER_OUTPUTS.contains(&inner) => rest = below,
            _ => return out,
        }
    }
}

/// The indexed file a script import of `base` means: as written, with an
/// ending, as a folder's index, or as the source of the name it has once
/// built.
pub(crate) fn script(files: &HashSet<String>, base: &str) -> Option<String> {
    const ENDINGS: [&str; 19] = [
        "",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".mts",
        ".cts",
        ".d.ts",
        "/index.ts",
        "/index.tsx",
        "/index.js",
        "/index.jsx",
        "/index.mjs",
        "/index.cjs",
        "/index.mts",
        "/index.cts",
        "/index.d.ts",
    ];
    const BUILT: [&str; 7] = [".d.ts", ".d.mts", ".d.cts", ".js", ".jsx", ".mjs", ".cjs"];
    const SOURCES: [&str; 4] = [".ts", ".tsx", ".mts", ".cts"];
    const PAGES: [&str; 3] = [".vue", ".svelte", ".astro"];
    let mut place = String::with_capacity(base.len() + 12);
    let mut held = |stem: &str, ending: &str| {
        place.clear();
        place.push_str(stem);
        place.push_str(ending);
        files.contains(&place).then(|| place.clone())
    };
    let mut first = |stem: &str, endings: &[&str]| endings.iter().find_map(|end| held(stem, end));
    let built = BUILT.iter().find_map(|ending| base.strip_suffix(ending));
    first(base, &ENDINGS)
        .or_else(|| first(built?, &SOURCES))
        .or_else(|| first(base, &PAGES))
}
