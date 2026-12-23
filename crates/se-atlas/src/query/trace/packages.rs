//! JavaScript and TypeScript import spellings the index leaves alone: names a
//! `tsconfig.json` maps to a folder, a package's own `#name`s, and packages
//! of the same workspace by the name in their `package.json`.
use super::{imports::Bound, resolve::Code, source::Source};
use crate::index::Result;
use crate::query::dir_of;
use serde_json::Value;
use std::{collections::HashMap, rc::Rc};

const MAX_PACKAGES: i64 = 512;
/// Conditions of an `exports` entry, the ones naming source first.
const CONDITIONS: [&str; 9] = [
    "source",
    "development",
    "bun",
    "import",
    "module",
    "default",
    "types",
    "node",
    "require",
];
const ENDINGS: [&str; 14] = [
    "",
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".d.ts",
    "/index.ts",
    "/index.tsx",
    "/index.js",
    "/index.jsx",
];

struct Package {
    folder: String,
    manifest: Value,
}

#[derive(Default)]
pub(super) struct Packages {
    by_name: Option<Rc<HashMap<String, Package>>>,
    /// Parsed settings files by path; `None` when there is none.
    settings: HashMap<String, Option<Rc<Value>>>,
    found: HashMap<(String, String), Option<i64>>,
}

impl Code<'_> {
    /// The file `spelling` reaches when a file of the folder of `from`
    /// imports it.
    pub(super) fn package_file(&mut self, from: &str, spelling: &str) -> Result<Option<i64>> {
        if spelling.starts_with("node:") {
            return Ok(None);
        }
        // A file importing itself, to name its own exports.
        if spelling.starts_with('.') {
            return self.script_at(&within(dir_of(from), spelling));
        }
        let key = (dir_of(from).to_owned(), spelling.to_owned());
        if let Some(known) = self.packages.found.get(&key) {
            return Ok(*known);
        }
        let mut found = self.mapped(&key.0, spelling)?;
        if found.is_none() {
            found = self.workspace(spelling)?;
        }
        self.packages.found.insert(key, found);
        Ok(found)
    }

    /// `paths` of the nearest `tsconfig.json`, or `imports` of the nearest
    /// `package.json`.
    fn mapped(&mut self, folder: &str, spelling: &str) -> Result<Option<i64>> {
        let mut folder = folder;
        loop {
            for name in ["tsconfig.json", "jsconfig.json"] {
                let path = within(folder, name);
                let Some(settings) = self.settings(&path)? else {
                    continue;
                };
                let options = &settings["compilerOptions"];
                let base = options["baseUrl"].as_str().unwrap_or(".");
                let base = within(folder, base);
                for target in targets(&options["paths"], spelling) {
                    if let Some(file) = self.script_at(&within(&base, &target))? {
                        return Ok(Some(file));
                    }
                }
            }
            if spelling.starts_with('#')
                && let Some(manifest) = self.settings(&within(folder, "package.json"))?
            {
                for target in targets(&manifest["imports"], spelling) {
                    if let Some(file) = self.script_at(&within(folder, &target))? {
                        return Ok(Some(file));
                    }
                }
            }
            if folder.is_empty() {
                return Ok(None);
            }
            folder = dir_of(folder);
        }
    }

    fn workspace(&mut self, spelling: &str) -> Result<Option<i64>> {
        let slashes = if spelling.starts_with('@') { 2 } else { 1 };
        let end = spelling
            .match_indices('/')
            .nth(slashes - 1)
            .map_or(spelling.len(), |(at, _)| at);
        let (name, rest) = spelling.split_at(end);
        let packages = self.by_name()?;
        let Some(package) = packages.get(name) else {
            return Ok(None);
        };
        let mut places = match &package.manifest["exports"] {
            Value::String(only) if rest.is_empty() => vec![only.clone()],
            Value::Object(map) if map.keys().all(|key| !key.starts_with('.')) => {
                chosen(&package.manifest["exports"])
            }
            exports => targets(exports, &format!(".{rest}")),
        };
        if rest.is_empty() {
            for field in ["source", "module", "main", "types"] {
                places.extend(package.manifest[field].as_str().map(str::to_owned));
            }
            places.extend(["src/index".to_owned(), "index".to_owned()]);
        } else {
            places.extend([rest.to_owned(), format!("src{rest}")]);
        }
        for place in places {
            // What a package publishes is built from its `src`.
            let built = ["dist/", "lib/", "build/"].iter().find_map(|output| {
                let rest = place.trim_start_matches("./").strip_prefix(output)?;
                Some(format!("src/{rest}"))
            });
            for place in std::iter::once(place).chain(built) {
                if let Some(file) = self.script_at(&within(&package.folder, &place))? {
                    return Ok(Some(file));
                }
            }
        }
        Ok(None)
    }

    /// The file holding `namespace name { .. }` that `file` declares or
    /// passes on.
    pub(super) fn namespace(&mut self, file: i64, name: &str, left: usize) -> Result<Option<i64>> {
        if self
            .sources
            .get(file)?
            .is_some_and(|source| source.has_inline(name))
        {
            return Ok(Some(file));
        }
        let Some(imports) = self.imports_of(file)?.filter(|_| left > 0) else {
            return Ok(None);
        };
        for bound in imports.exported(name) {
            if let Bound::Name { file, name } = bound
                && let Some(home) = self.namespace(*file, name, left - 1)?
            {
                return Ok(Some(home));
            }
        }
        for &from in &imports.export_globs {
            if let Some(home) = self.namespace(from, name, left - 1)? {
                return Ok(Some(home));
            }
        }
        Ok(None)
    }

    fn by_name(&mut self) -> Result<Rc<HashMap<String, Package>>> {
        if let Some(known) = &self.packages.by_name {
            return Ok(Rc::clone(known));
        }
        let files = self
            .snapshot
            .connection()
            .prepare_cached(
                "SELECT id FROM files WHERE path='package.json' OR path GLOB '*/package.json'
                 ORDER BY length(path) LIMIT ?1",
            )?
            .query_map([MAX_PACKAGES], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        self.sources.load(&files)?;
        let mut out = HashMap::new();
        for file in files {
            let Some(source) = self.sources.get(file)? else {
                continue;
            };
            let Some(manifest) = parsed(&source) else {
                continue;
            };
            if let Some(name) = manifest["name"].as_str() {
                out.entry(name.to_owned()).or_insert_with(|| Package {
                    folder: dir_of(&source.path).to_owned(),
                    manifest: manifest.clone(),
                });
            }
        }
        let out = Rc::new(out);
        self.packages.by_name = Some(Rc::clone(&out));
        Ok(out)
    }

    fn settings(&mut self, path: &str) -> Result<Option<Rc<Value>>> {
        if let Some(known) = self.packages.settings.get(path) {
            return Ok(known.clone());
        }
        let value = match self.defs.file_at(path)? {
            Some(file) => self.sources.get(file)?.and_then(|source| parsed(&source)),
            None => None,
        };
        let value = value.map(Rc::new);
        self.packages
            .settings
            .insert(path.to_owned(), value.clone());
        Ok(value)
    }

    /// The source file at `path`, its ending left off or written as built.
    fn script_at(&mut self, path: &str) -> Result<Option<i64>> {
        let bare = [".js", ".jsx", ".mjs", ".cjs", ".d.ts"]
            .iter()
            .find_map(|ending| path.strip_suffix(ending));
        for stem in std::iter::once(path).chain(bare) {
            for ending in ENDINGS {
                if let Some(file) = self.defs.file_at(&format!("{stem}{ending}"))? {
                    return Ok(Some(file));
                }
            }
        }
        Ok(None)
    }
}

/// What a pattern map gives for `spelling`, the closest pattern first: an
/// exact key, then the longest `prefix*suffix`.
fn targets(map: &Value, spelling: &str) -> Vec<String> {
    let Some(map) = map.as_object() else {
        return Vec::new();
    };
    if let Some(exact) = map.get(spelling) {
        return chosen(exact);
    }
    let mut best: Option<(usize, &Value, &str)> = None;
    for (pattern, value) in map {
        let Some((before, after)) = pattern.split_once('*') else {
            continue;
        };
        let middle = spelling
            .strip_prefix(before)
            .and_then(|rest| rest.strip_suffix(after));
        if let Some(middle) = middle
            && best.is_none_or(|(length, ..)| before.len() > length)
        {
            best = Some((before.len(), value, middle));
        }
    }
    best.map_or(Vec::new(), |(_, value, middle)| {
        chosen(value)
            .iter()
            .map(|target| target.replace('*', middle))
            .collect()
    })
}

/// The paths of one entry, conditions in [`CONDITIONS`] order.
fn chosen(value: &Value) -> Vec<String> {
    match value {
        Value::String(path) => vec![path.clone()],
        Value::Array(list) => list.iter().flat_map(chosen).collect(),
        Value::Object(map) => CONDITIONS
            .iter()
            .filter_map(|condition| map.get(*condition))
            .flat_map(chosen)
            .collect(),
        _ => Vec::new(),
    }
}

/// `path` as written in a file of `folder`.
fn within(folder: &str, path: &str) -> String {
    super::modules::joined(folder, path)
}

/// Settings files may hold comments and trailing commas.
fn parsed(source: &Source) -> Option<Value> {
    let raw = source.raw();
    serde_json::from_str(raw)
        .or_else(|_| serde_json::from_str(&strict(raw)))
        .ok()
}

fn strict(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match (quoted, c, chars.peek()) {
            (true, '\\', _) => {
                out.push(c);
                out.extend(chars.next());
                continue;
            }
            (_, '"', _) => quoted = !quoted,
            (false, '/', Some('/')) => {
                while chars.next_if(|c| *c != '\n').is_some() {}
                continue;
            }
            (false, '/', Some('*')) => {
                let mut last = ' ';
                for c in chars.by_ref() {
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
                continue;
            }
            (false, '}' | ']', _) => {
                let kept = out.trim_end().trim_end_matches(',').len();
                out.truncate(kept);
            }
            _ => {}
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_closest_pattern_and_the_source_condition_win() {
        let map = json!({
            ".": "./src/index.ts",
            "./*": "./src/*.ts",
            "./ui/*": { "types": "./dist/ui/*.d.ts", "import": "./src/ui/*.tsx" },
        });
        assert_eq!(targets(&map, "."), ["./src/index.ts"]);
        assert_eq!(targets(&map, "./log"), ["./src/log.ts"]);
        assert_eq!(
            targets(&map, "./ui/icon"),
            ["./src/ui/icon.tsx", "./dist/ui/icon.d.ts"]
        );
        assert!(targets(&map, "none").is_empty());
    }

    #[test]
    fn settings_with_comments_and_trailing_commas_are_read() {
        let text = "{ // paths\n \"a\": [1, 2,], /* x, */ \"b\": \"// no, \\\" }\", }";
        let value: Value = serde_json::from_str(&strict(text)).unwrap_or_default();
        assert_eq!(value, json!({ "a": [1, 2], "b": "// no, \" }" }));
    }
}
