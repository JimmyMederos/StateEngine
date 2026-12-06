//! A `.rs` file under `src/` that no module loads is never compiled: its tests
//! never run and its code silently rots while still looking alive. Every such
//! file must be reachable in the module graph rustc builds (`module_graph.rs`)
//! from the crate's Cargo targets, which are read from the real manifest with
//! the `toml` crate and found the way Cargo finds them: `[lib]` or
//! `src/lib.rs`; explicit `[[bin]]`/`[[test]]`/`[[bench]]`/`[[example]]` with a
//! `path` or Cargo's inferred one; auto-discovered targets only while their
//! `auto*` flag allows (default on, or off in edition 2015 once a target of
//! that kind is listed) and no explicit target shadows them; and the build
//! script unless `build = false`. A test that `#[path]`-mounts a source file
//! therefore also counts.
use toml::{Table, Value};

use super::module_graph::{join, reachable};
use super::*;

#[derive(Clone, Copy)]
enum Kind {
    Bin,
    Test,
    Bench,
    Example,
}

impl Kind {
    const ALL: [Kind; 4] = [Kind::Bin, Kind::Test, Kind::Bench, Kind::Example];

    fn section(self) -> &'static str {
        match self {
            Kind::Bin => "bin",
            Kind::Test => "test",
            Kind::Bench => "bench",
            Kind::Example => "example",
        }
    }

    fn auto_flag(self) -> &'static str {
        match self {
            Kind::Bin => "autobins",
            Kind::Test => "autotests",
            Kind::Bench => "autobenches",
            Kind::Example => "autoexamples",
        }
    }

    fn dir(self) -> &'static str {
        match self {
            Kind::Bin => "src/bin",
            Kind::Test => "tests",
            Kind::Bench => "benches",
            Kind::Example => "examples",
        }
    }
}

/// One crate's manifest and the files that exist under its directory.
struct Package<'a> {
    dir: &'a str,
    manifest: &'a Table,
    workspace_edition: Option<&'a str>,
    files: BTreeSet<String>,
}

impl Package<'_> {
    fn package(&self, key: &str) -> Option<&Value> {
        self.manifest.get("package")?.get(key)
    }

    fn name(&self) -> &str {
        self.package("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    fn edition(&self) -> &str {
        match self.package("edition") {
            Some(Value::String(edition)) => edition,
            Some(Value::Table(_)) => self.workspace_edition.unwrap_or("2015"),
            _ => "2015",
        }
    }

    fn exists(&self, relative: &str) -> bool {
        self.files.contains(relative)
    }

    /// Auto-discovered `(name, path)` targets of `kind` that exist.
    fn discovered(&self, kind: Kind) -> Vec<(String, String)> {
        let prefix = format!("{}/", kind.dir());
        let mut found: Vec<(String, String)> = self
            .files
            .iter()
            .filter_map(|file| {
                let rest: Vec<&str> = file.strip_prefix(&prefix)?.split('/').collect();
                match rest.as_slice() {
                    [leaf] => Some((leaf.strip_suffix(".rs")?.to_owned(), file.clone())),
                    [name, "main.rs"] => Some(((*name).to_owned(), file.clone())),
                    _ => None,
                }
            })
            .collect();
        if matches!(kind, Kind::Bin) && self.exists("src/main.rs") {
            found.push((self.name().to_owned(), "src/main.rs".to_owned()));
        }
        found
    }

    /// Cargo's inferred path for an explicit target without `path`.
    fn inferred(&self, kind: Kind, name: &str) -> Option<String> {
        let main =
            (matches!(kind, Kind::Bin) && name == self.name()).then(|| "src/main.rs".to_owned());
        main.into_iter()
            .chain([
                format!("{}/{name}.rs", kind.dir()),
                format!("{}/{name}/main.rs", kind.dir()),
            ])
            .find(|candidate| self.exists(candidate))
    }

    fn kind_roots(&self, kind: Kind, roots: &mut BTreeSet<String>) {
        let explicit: Vec<&Table> = self
            .manifest
            .get(kind.section())
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_table)
            .collect();
        let mut names = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for target in &explicit {
            let name = target.get("name").and_then(Value::as_str);
            let path = match target.get("path").and_then(Value::as_str) {
                Some(path) => Some(path.to_owned()),
                None => name.and_then(|name| self.inferred(kind, name)),
            };
            names.extend(name.map(str::to_owned));
            if let Some(path) = path {
                let path = join("", &path);
                paths.insert(path.clone());
                roots.insert(join(self.dir, &path));
            }
        }
        let auto = self
            .package(kind.auto_flag())
            .and_then(Value::as_bool)
            .unwrap_or(self.edition() != "2015" || explicit.is_empty());
        if auto {
            for (name, path) in self.discovered(kind) {
                if !names.contains(&name) && !paths.contains(&path) {
                    roots.insert(join(self.dir, &path));
                }
            }
        }
    }

    fn roots(&self) -> BTreeSet<String> {
        let mut roots = BTreeSet::new();
        let lib = match self.manifest.get("lib").and_then(Value::as_table) {
            Some(lib) => Some(
                lib.get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("src/lib.rs"),
            ),
            None if self.package("autolib").and_then(Value::as_bool) != Some(false)
                && self.exists("src/lib.rs") =>
            {
                Some("src/lib.rs")
            }
            None => None,
        };
        roots.extend(lib.map(|path| join(self.dir, path)));
        for kind in Kind::ALL {
            self.kind_roots(kind, &mut roots);
        }
        let build = match self.package("build") {
            Some(Value::Boolean(false)) => None,
            Some(Value::String(path)) => Some(path.as_str()),
            _ => self.exists("build.rs").then_some("build.rs"),
        };
        roots.extend(build.map(|path| join(self.dir, path)));
        roots
    }
}

/// Every crate's target roots; `manifests` maps `crates/<name>` to its
/// parsed `Cargo.toml`.
fn roots(
    inventory: &BTreeMap<String, Vec<u8>>,
    manifests: &BTreeMap<String, Table>,
    workspace_edition: Option<&str>,
) -> BTreeSet<String> {
    let mut roots = BTreeSet::new();
    for (dir, manifest) in manifests {
        let prefix = format!("{dir}/");
        let package = Package {
            dir,
            manifest,
            workspace_edition,
            files: inventory
                .keys()
                .filter_map(|file| file.strip_prefix(&prefix).map(str::to_owned))
                .collect(),
        };
        roots.extend(package.roots());
    }
    roots
}

fn orphans(
    inventory: &BTreeMap<String, Vec<u8>>,
    manifests: &BTreeMap<String, Table>,
    workspace_edition: Option<&str>,
) -> Result<Vec<String>, String> {
    let found = reachable(inventory, &roots(inventory, manifests, workspace_edition))?;
    Ok(inventory
        .keys()
        .filter(|file| in_src(file) && !found.contains(*file))
        .cloned()
        .collect())
}

fn parse_manifest(path: &Path) -> Result<Option<Table>, String> {
    match fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text)
            .map(Some)
            .map_err(|error| format!("cannot parse {}: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("cannot read {}: {error}", path.display())),
    }
}

#[test]
fn every_source_file_is_mounted_by_a_module() -> Result<(), Box<dyn Error>> {
    let root = workspace_root();
    let inventory = rust_source_inventory(&root)?;
    let workspace =
        parse_manifest(&root.join("Cargo.toml"))?.ok_or("workspace manifest missing")?;
    let edition = workspace
        .get("workspace")
        .and_then(|table| table.get("package"))
        .and_then(|table| table.get("edition"))
        .and_then(Value::as_str);
    let mut manifests = BTreeMap::new();
    let crate_dirs: BTreeSet<String> = inventory
        .keys()
        .filter_map(|file| {
            let mut parts = file.split('/');
            Some(format!("{}/{}", parts.next()?, parts.next()?))
        })
        .collect();
    for dir in crate_dirs {
        if let Some(manifest) = parse_manifest(&root.join(&dir).join("Cargo.toml"))? {
            manifests.insert(dir, manifest);
        }
    }
    let found = orphans(&inventory, &manifests, edition)?;
    if found.is_empty() {
        return Ok(());
    }
    Err(format!(
        "never compiled, no module loads them; mount them with mod or delete them:\n{}",
        found.join("\n")
    )
    .into())
}

fn demo(files: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
    files
        .iter()
        .map(|(path, text)| (format!("crates/demo/{path}"), text.as_bytes().to_vec()))
        .collect()
}

fn demo_orphans(manifest: &str, files: &[(&str, &str)]) -> Result<Vec<String>, Box<dyn Error>> {
    let manifests = BTreeMap::from([("crates/demo".to_owned(), toml::from_str(manifest)?)]);
    Ok(orphans(&demo(files), &manifests, Some("2024"))?)
}

#[test]
fn a_commented_lib_header_quoted_path_and_autobins_false_are_honoured() -> Result<(), Box<dyn Error>>
{
    let manifest = "[package] # the crate\nname = 'demo'\nedition.workspace = true\nautobins = false\n\n[lib] # the library\npath = 'src/core.rs'\n";
    let found = demo_orphans(
        manifest,
        &[
            ("src/core.rs", "mod kept;"),
            ("src/kept.rs", ""),
            ("src/lib.rs", ""),
            ("src/main.rs", "fn main() {}"),
            ("src/bin/unused.rs", "fn main() {}"),
        ],
    )?;
    assert_eq!(
        found,
        [
            "crates/demo/src/bin/unused.rs",
            "crates/demo/src/lib.rs",
            "crates/demo/src/main.rs",
        ]
    );
    Ok(())
}

#[test]
fn explicit_targets_shadow_auto_ones_and_the_build_flag_is_read() -> Result<(), Box<dyn Error>> {
    let files = [
        ("src/lib.rs", ""),
        ("src/main.rs", "mod cli;"),
        ("src/cli.rs", ""),
        ("src/bin/tool.rs", "fn main() {}"),
        ("src/bin/alt/main.rs", "mod part;"),
        ("src/bin/alt/part.rs", ""),
        ("src/bin/shadowed.rs", "fn main() {}"),
        ("src/elsewhere.rs", "fn main() {}"),
        ("build.rs", "mod generated; fn main() {}"),
        ("generated.rs", ""),
        (
            "tests/suite.rs",
            "#[path = \"../src/tested.rs\"] mod tested;",
        ),
        ("src/tested.rs", ""),
    ];
    let manifest = "[package]\nname = \"demo\"\nedition = \"2024\"\n\n[[bin]]\nname = \"shadowed\"\npath = \"src/elsewhere.rs\"\n";
    assert_eq!(
        demo_orphans(manifest, &files)?,
        ["crates/demo/src/bin/shadowed.rs"]
    );

    let legacy = "[package]\nname = \"demo\"\nbuild = false\n\n[[bin]]\nname = \"demo\"\n";
    assert_eq!(
        demo_orphans(legacy, &files)?,
        [
            "crates/demo/src/bin/alt/main.rs",
            "crates/demo/src/bin/alt/part.rs",
            "crates/demo/src/bin/shadowed.rs",
            "crates/demo/src/bin/tool.rs",
            "crates/demo/src/elsewhere.rs",
        ]
    );
    Ok(())
}

#[test]
fn unmounted_files_are_found_and_mounted_ones_are_not() -> Result<(), Box<dyn Error>> {
    let found = demo_orphans(
        "[package]\nname = \"demo\"\nedition = \"2024\"\n",
        &[
            (
                "src/lib.rs",
                "mod area;\n// mod commented;\nconst S: &str = \"mod quoted;\";\nmod inline_twin { }\n",
            ),
            ("src/area/mod.rs", "mod inner;"),
            ("src/area/inner.rs", ""),
            ("src/area/token_tests.rs", ""),
            ("src/inner.rs", ""),
            ("src/commented.rs", ""),
            ("src/quoted.rs", ""),
            ("src/inline_twin.rs", ""),
        ],
    )?;
    assert_eq!(
        found,
        [
            "crates/demo/src/area/token_tests.rs",
            "crates/demo/src/commented.rs",
            "crates/demo/src/inline_twin.rs",
            "crates/demo/src/inner.rs",
            "crates/demo/src/quoted.rs",
        ]
    );
    Ok(())
}
