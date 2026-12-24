//! What the settings files of JavaScript and TypeScript projects say about
//! imports, as written: `tsconfig.json` and what it extends, `package.json`
//! and `pnpm-workspace.yaml`.
use crate::index::extract::{Grammar, lex};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Past this a settings file is not one written by hand.
const MAX_BYTES: usize = 1 << 20;
/// Conditions of an `exports` or `imports` entry, those naming source first.
/// Any other follows, as only files of the repository are taken.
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
/// How a dependency says it is not from a registry.
const LOCAL: [&str; 4] = ["workspace:", "file:", "link:", "portal:"];
/// Conditions and lists inside one another in one entry.
const MAX_NESTED: usize = 8;

/// A `tsconfig.json`, or a file one extends.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Config {
    pub extends: Vec<String>,
    pub references: Vec<String>,
    pub base_url: Option<String>,
    pub paths: Option<BTreeMap<String, Vec<String>>>,
}

/// A `package.json`.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Package {
    pub name: Option<String>,
    /// Folder patterns of the workspace this is the root of.
    pub workspaces: Vec<String>,
    /// What it depends on, and how it says where that is in the repository.
    /// Empty for a version of a registry, so that a new one changes nothing.
    pub dependencies: BTreeMap<String, String>,
    exports: Value,
    imports: Value,
    /// Where the package starts, for one without `exports`.
    entries: Vec<String>,
}

impl Config {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let file = parsed(bytes)?;
        let options = &file["compilerOptions"];
        let paths = options["paths"].as_object().map(|paths| {
            let entry = |(name, to): (&String, &Value)| (name.clone(), texts(to));
            paths.iter().map(entry).collect()
        });
        let references = file["references"].as_array().into_iter().flatten();
        Some(Self {
            extends: texts(&file["extends"]),
            references: references
                .filter_map(|entry| Some(entry["path"].as_str()?.to_owned()))
                .collect(),
            base_url: options["baseUrl"].as_str().map(str::to_owned),
            paths,
        })
    }
}

impl Package {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let file = parsed(bytes)?;
        let workspaces = match &file["workspaces"] {
            Value::Object(map) => map.get("packages").map_or(Vec::new(), texts),
            list => texts(list),
        };
        let mut dependencies = BTreeMap::new();
        for field in [
            "peerDependencies",
            "optionalDependencies",
            "devDependencies",
            "dependencies",
        ] {
            for (name, from) in file[field].as_object().into_iter().flatten() {
                let from = from.as_str().unwrap_or_default();
                let local = LOCAL.iter().any(|lead| from.starts_with(lead));
                // A peer is also listed where it comes from.
                if local || !dependencies.contains_key(name) {
                    let from = if local { from } else { "" };
                    dependencies.insert(name.clone(), from.to_owned());
                }
            }
        }
        let entries = ["source", "module", "main", "types", "typings"];
        Some(Self {
            name: file["name"].as_str().map(str::to_owned),
            workspaces,
            dependencies,
            exports: file["exports"].clone(),
            imports: file["imports"].clone(),
            entries: entries
                .iter()
                .filter_map(|field| file[*field].as_str().map(str::to_owned))
                .collect(),
        })
    }

    /// What `#name` stands for inside the package.
    pub fn import(&self, spelling: &str) -> Vec<String> {
        self.imports
            .as_object()
            .map_or(Vec::new(), |map| entry(map, spelling))
    }

    /// What `rest` after the package's name reaches in it: `/part`, or
    /// nothing for the package itself.
    pub fn export(&self, rest: &str) -> Vec<String> {
        let mut out = Vec::new();
        match &self.exports {
            Value::Null if rest.is_empty() => out.clone_from(&self.entries),
            Value::Null => {
                let rest = rest.trim_start_matches('/');
                return vec![rest.to_owned(), format!("src/{rest}")];
            }
            Value::Object(map) if map.keys().any(|key| key.starts_with('.')) => {
                out = entry(map, &format!(".{rest}"));
            }
            exports if rest.is_empty() => chosen(exports, MAX_NESTED, &mut out),
            // Only the package itself is published.
            _ => {}
        }
        if rest.is_empty() {
            out.extend(["src/index".to_owned(), "index".to_owned()]);
        }
        out
    }
}

/// The `packages:` of a `pnpm-workspace.yaml`.
pub(super) fn pnpm_folders(bytes: &[u8]) -> Option<Vec<String>> {
    let text = String::from_utf8_lossy(bytes.get(..MAX_BYTES).unwrap_or(bytes));
    let mut lines = text.lines();
    let first = lines.find_map(|line| line.strip_prefix("packages:"))?;
    let bare = |item: &str| {
        let item = item.split(" #").next().unwrap_or(item).trim();
        item.trim_matches(['"', '\'']).to_owned()
    };
    let inline = first.trim().trim_start_matches('[').trim_end_matches(']');
    let mut out: Vec<String> = inline.split(',').map(bare).collect();
    for line in lines {
        let line = line.trim_end();
        if line.trim_start().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let Some(item) = line.trim_start().strip_prefix('-') else {
            break;
        };
        out.push(bare(item));
    }
    out.retain(|item| !item.is_empty() && !item.starts_with('#'));
    Some(out)
}

/// The entry of `map` that names `spelling`: an exact one, else the pattern
/// with the longest text before its `*`.
fn entry(map: &Map<String, Value>, spelling: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some((pattern, middle)) = closest(map.keys(), spelling) {
        chosen(&map[pattern], MAX_NESTED, &mut out);
        for path in &mut out {
            *path = path.replace('*', middle);
        }
    }
    out
}

/// The pattern closest to `text`, and what its `*` stands for.
pub(super) fn closest<'a>(
    patterns: impl Iterator<Item = &'a String>,
    text: &'a str,
) -> Option<(&'a str, &'a str)> {
    let fits = patterns.filter_map(|pattern| match pattern.split_once('*') {
        _ if pattern == text => Some((usize::MAX, pattern, "*")),
        Some((lead, tail)) => {
            let middle = text.strip_prefix(lead)?.strip_suffix(tail)?;
            Some((lead.len(), pattern, middle))
        }
        None => None,
    });
    let (_, pattern, middle) = fits.max_by_key(|(lead, ..)| *lead)?;
    Some((pattern, middle))
}

/// The paths of one entry, the conditions that name source first.
fn chosen(value: &Value, left: usize, out: &mut Vec<String>) {
    if left == 0 {
        return;
    }
    match value {
        Value::String(path) => out.push(path.clone()),
        Value::Array(list) => list.iter().for_each(|item| chosen(item, left - 1, out)),
        Value::Object(map) => {
            let known = CONDITIONS.iter().filter_map(|one| map.get(*one));
            let other = map
                .iter()
                .filter(|(one, _)| !CONDITIONS.contains(&one.as_str()));
            for to in known.chain(other.map(|(_, to)| to)) {
                chosen(to, left - 1, out);
            }
        }
        _ => {}
    }
}

/// One text, or every text of a list.
fn texts(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(list) => list
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

/// These files may hold comments and trailing commas.
fn parsed(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim_start_matches('\u{feff}');
    serde_json::from_str(text)
        .or_else(|_| serde_json::from_str(&strict(text)))
        .ok()
}

/// `text` without its comments and trailing commas.
fn strict(text: &str) -> String {
    let mut out = lex::mask_comments_for(Grammar::Json, text);
    let code = lex::mask_for(Grammar::Json, text);
    for (at, _) in code.match_indices(',') {
        if code[at + 1..].trim_start().starts_with(['}', ']']) {
            out.replace_range(at..=at, " ");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_closest_entry_and_the_source_condition_come_first() {
        let package = json!({ "exports": {
            ".": "./src/index.ts",
            "./*": "./src/*.ts",
            "./ui/*": { "types": "./dist/ui/*.d.ts", "import": "./src/ui/*.tsx" },
            "./hidden/*": null,
        }});
        let package = Package::read(package.to_string().as_bytes()).unwrap_or_default();
        assert_eq!(package.export("/log"), ["./src/log.ts"]);
        assert_eq!(
            package.export("/ui/icon"),
            ["./src/ui/icon.tsx", "./dist/ui/icon.d.ts"]
        );
        assert!(package.export("/hidden/key").is_empty());
    }

    #[test]
    fn settings_with_comments_and_trailing_commas_are_read() {
        let text = "{ // paths\n \"a\": [1, 2,], /*/ x, */ \"b\": \"// no, \\\" }\", }";
        let value: Value = serde_json::from_str(&strict(text)).unwrap_or_default();
        assert_eq!(value, json!({ "a": [1, 2], "b": "// no, \" }" }));
    }

    #[test]
    fn pnpm_folders_are_read_from_either_list_form() {
        let block = "catalog:\n  a: 1\npackages:\n  # apps\n  - 'apps/*' # all\n  - \"!apps/old\"\n\n  - tools\nother:\n  - x\n";
        assert_eq!(
            pnpm_folders(block.as_bytes()),
            Some(vec!["apps/*".into(), "!apps/old".into(), "tools".into()])
        );
        assert_eq!(
            pnpm_folders(b"packages: ['a', \"b/**\"]\n"),
            Some(vec!["a".into(), "b/**".into()])
        );
        assert_eq!(pnpm_folders(b"catalog: {}\n"), None);
    }
}
