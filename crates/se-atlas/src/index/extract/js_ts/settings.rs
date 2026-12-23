//! What the settings files of JavaScript and TypeScript projects say about
//! imports, as written: `tsconfig.json` and what it extends, `package.json`
//! and `pnpm-workspace.yaml`.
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

/// Where a package gets one it depends on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Source {
    /// `file:`, `link:` or `portal:` and a folder.
    Folder(String),
    /// `workspace:`, always a package of the same repository.
    Workspace,
    /// A version, tag or address.
    Registry,
}

/// A `package.json`.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Package {
    pub name: Option<String>,
    /// Folder patterns of the workspace this is the root of.
    pub workspaces: Vec<String>,
    pub dependencies: BTreeMap<String, Source>,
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
                let from = Source::of(from.as_str().unwrap_or_default());
                // A peer is also listed where it comes from.
                if from != Source::Registry || !dependencies.contains_key(name) {
                    dependencies.insert(name.clone(), from);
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

impl Source {
    fn of(version: &str) -> Self {
        let folder = ["file:", "link:", "portal:"]
            .iter()
            .find_map(|lead| version.strip_prefix(lead));
        match folder {
            Some(folder) => Self::Folder(folder.to_owned()),
            None if version.starts_with("workspace:") => Self::Workspace,
            None => Self::Registry,
        }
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
    if let Some(exact) = map.get(spelling) {
        chosen(exact, MAX_NESTED, &mut out);
        return out;
    }
    let before = |pattern: &str| pattern.find('*').unwrap_or(0);
    let mut best: Option<(&str, &str, &Value)> = None;
    for (pattern, to) in map {
        if let Some(middle) = fits(pattern, spelling)
            && best.is_none_or(|(known, ..)| before(pattern) > before(known))
        {
            best = Some((pattern, middle, to));
        }
    }
    if let Some((_, middle, to)) = best {
        chosen(to, MAX_NESTED, &mut out);
        for path in &mut out {
            *path = path.replace('*', middle);
        }
    }
    out
}

/// What the `*` of `pattern` stands for in `text`.
pub(super) fn fits<'t>(pattern: &str, text: &'t str) -> Option<&'t str> {
    let (before, after) = pattern.split_once('*')?;
    text.strip_prefix(before)?.strip_suffix(after)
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
            for condition in CONDITIONS {
                if let Some(to) = map.get(condition) {
                    chosen(to, left - 1, out);
                }
            }
            for (condition, to) in map {
                if !CONDITIONS.contains(&condition.as_str()) {
                    chosen(to, left - 1, out);
                }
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
                for c in chars.by_ref().skip(1) {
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
