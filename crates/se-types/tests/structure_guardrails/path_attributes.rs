//! A `#[path]` that leaves its own directory mounts code the module tree does
//! not own: production code reached from a sibling folder (`../rebind/x.rs`)
//! or test code laundered out of a budgeted module (`../tests/support/x.rs`).
//! The sites under `src/` today are listed in `path-attr-ratchet.json` and the
//! list may only shrink: a new escaping `#[path]` is refused, and a listed site
//! that no longer exists is a stale entry that must be deleted.
//!
//! A forward `#[path]` can jump sideways too: `read.rs` mounting
//! `rebind/head.rs` reaches into a sibling module's folder without a `..`.
//! A module owns its own folder: `foo/` for `foo.rs`, and for a `mod.rs`,
//! `lib.rs` or `main.rs` the folder it sits in, where a child `bar` owns
//! `bar/`. Forward targets outside that are listed under `forward_sites` in the
//! same file, and that list may only shrink as well.
use super::attributes::{Meta, attributes};
use super::module_graph::{join, parent, path_attributes};
use super::*;
use syn::visit::Visit;

const RATCHET: &str = include_str!("../path-attr-ratchet.json");
const RATCHET_PATH: &str = "crates/se-types/tests/path-attr-ratchet.json";
const UNREADABLE: &str = "<non-literal path>";

type Sites = BTreeMap<String, Vec<String>>;

fn listed(source: &str, section: &str) -> Result<Sites, String> {
    let document: Value =
        serde_json::from_str(source).map_err(|error| format!("{RATCHET_PATH}: {error}"))?;
    let files = required_object(&document[section], section)?;
    let mut out = BTreeMap::new();
    for (file, targets) in files {
        let mut targets = required_array(targets, file)?
            .iter()
            .map(|target| required_str(target, file))
            .collect::<Result<Vec<_>, _>>()?;
        if targets.is_empty() {
            return Err(format!("{RATCHET_PATH}: {file} lists no sites; delete it"));
        }
        targets.sort();
        out.insert(file.clone(), targets);
    }
    Ok(out)
}

/// A target leaves the declaring directory when any component is `..` or it
/// is absolute; an unreadable value counts too, since it cannot be checked.
fn escapes(target: &str) -> bool {
    target == UNREADABLE
        || target.starts_with(['/', '\\'])
        || target.contains(':')
        || target.split(['/', '\\']).any(|component| component == "..")
}

/// Every escaping `#[path]` target per `src/` file, sorted.
fn found(inventory: &BTreeMap<String, Vec<u8>>) -> Result<Sites, String> {
    let mut out = BTreeMap::new();
    for (file, bytes) in inventory.iter().filter(|(file, _)| in_src(file)) {
        let mut targets: Vec<String> = attributes(bytes)
            .map_err(|error| format!("{file}: {error}"))?
            .into_iter()
            .filter_map(|meta| match meta {
                Meta::NameValue(name, value) if name == "path" => {
                    Some(value.unwrap_or_else(|| UNREADABLE.to_owned()))
                }
                _ => None,
            })
            .filter(|target| escapes(target))
            .collect();
        if !targets.is_empty() {
            targets.sort();
            out.insert(file.clone(), targets);
        }
    }
    Ok(out)
}

/// The folder a file's own module owns, and whether it is a `mod.rs`-like root.
fn owned_folder(file: &str) -> (String, bool) {
    let name = file.rsplit('/').next().unwrap_or(file);
    match name.strip_suffix(".rs") {
        Some("mod" | "lib" | "main") | None => (parent(file).to_owned(), true),
        Some(stem) => (join(parent(file), stem), false),
    }
}

/// Forward `#[path]` targets that leave the declaring module's folder.
struct Forward {
    /// Where relative paths resolve, and the folder the current module owns.
    stack: Vec<(String, String, bool)>,
    found: Vec<String>,
}

impl<'ast> Visit<'ast> for Forward {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        let Some((base, owned, root)) = self.stack.last().cloned() else {
            return;
        };
        let name = super::attributes::plain(&module.ident);
        let (paths, _) = path_attributes(&module.attrs);
        for target in paths.iter().filter(|target| !escapes(target)) {
            if !target.contains(['/', '\\']) {
                continue;
            }
            let folder = parent(&join(&base, target)).to_owned();
            let child = join(&owned, &name);
            let inside = |dir: &str| folder == dir || folder.starts_with(&format!("{dir}/"));
            let kept = if root {
                folder == owned || inside(&child)
            } else {
                inside(&owned)
            };
            if !kept {
                self.found.push(target.clone());
            }
        }
        if let Some((_, items)) = &module.content {
            let nested = join(&owned, &name);
            self.stack.push((nested.clone(), nested, true));
            for item in items {
                self.visit_item(item);
            }
            self.stack.pop();
        }
    }
}

/// Every forward `#[path]` target per `src/` file that jumps into a folder
/// its module does not own, sorted.
fn forward(inventory: &BTreeMap<String, Vec<u8>>) -> Result<Sites, String> {
    let mut out = BTreeMap::new();
    for (file, bytes) in inventory.iter().filter(|(file, _)| in_src(file)) {
        let text = std::str::from_utf8(bytes).map_err(|error| format!("{file}: {error}"))?;
        let (owned, root) = owned_folder(file);
        let mut visitor = Forward {
            stack: vec![(parent(file).to_owned(), owned, root)],
            found: Vec::new(),
        };
        // A ratcheted `include!` fragment may be a single expression.
        match syn::parse_file(text) {
            Ok(parsed) => visitor.visit_file(&parsed),
            Err(error) => visitor.visit_expr(
                &syn::parse_str::<syn::Expr>(text).map_err(|_| format!("{file}: {error}"))?,
            ),
        }
        if !visitor.found.is_empty() {
            visitor.found.sort();
            out.insert(file.clone(), visitor.found);
        }
    }
    Ok(out)
}

/// Removes each `listed` occurrence from `now` once; what is left is new.
fn surplus(now: &[String], listed: &[String]) -> Vec<String> {
    let mut remaining = listed.to_vec();
    now.iter()
        .filter(
            |target| match remaining.iter().position(|seen| seen == *target) {
                Some(index) => {
                    remaining.swap_remove(index);
                    false
                }
                None => true,
            },
        )
        .cloned()
        .collect()
}

const ESCAPING: &str = "leaves its directory; declare the module where it lives (a test helper belongs in a crate or a mod of its own)";
const SIDEWAYS: &str = "jumps into a folder its module does not own; move the file under its module, or declare the module in the folder's own parent";

fn compare(found: &Sites, allowed: &Sites, refusal: &str, section: &str) -> Vec<String> {
    let empty = Vec::new();
    let mut problems = Vec::new();
    for (file, targets) in found {
        for target in surplus(targets, allowed.get(file).unwrap_or(&empty)) {
            problems.push(format!("{file}: new #[path = \"{target}\"] {refusal}"));
        }
    }
    for (file, targets) in allowed {
        for target in surplus(targets, found.get(file).unwrap_or(&empty)) {
            problems.push(format!(
                "{file}: #[path = \"{target}\"] is gone; delete it from {section} in {RATCHET_PATH}"
            ));
        }
    }
    problems
}

#[test]
fn escaping_path_attributes_only_shrink() -> Result<(), Box<dyn Error>> {
    let inventory = rust_source_inventory(&workspace_root())?;
    let problems = compare(
        &found(&inventory)?,
        &listed(RATCHET, "sites")?,
        ESCAPING,
        "sites",
    );
    if problems.is_empty() {
        return Ok(());
    }
    Err(problems.join("\n").into())
}

#[test]
fn sideways_forward_path_attributes_only_shrink() -> Result<(), Box<dyn Error>> {
    let inventory = rust_source_inventory(&workspace_root())?;
    let problems = compare(
        &forward(&inventory)?,
        &listed(RATCHET, "forward_sites")?,
        SIDEWAYS,
        "forward_sites",
    );
    if problems.is_empty() {
        return Ok(());
    }
    Err(problems.join("\n").into())
}

#[test]
fn forward_paths_stay_inside_the_folder_their_module_owns() -> Result<(), Box<dyn Error>> {
    let read = br#"
#[path = "read/own.rs"] mod own;
#[path = "read/deep/leaf.rs"] mod leaf;
#[path = "sibling.rs"] mod sibling;
#[path = "../escapes.rs"] mod escapes;
#[path = "rebind/head.rs"] mod head;
#[cfg_attr(windows, path = "other/win.rs")] mod win;
mod inline {
    #[path = "x.rs"] mod x;
    #[path = "elsewhere/y.rs"] mod y;
}
"#;
    let lib = br#"
#[path = "child/mod.rs"] mod child;
#[path = "child/deep/inner.rs"] mod inner;
#[path = "flat.rs"] mod flat;
#[path = "rebind/control.rs"] mod control;
"#;
    let inventory = BTreeMap::from([
        ("crates/demo/src/read.rs".to_owned(), read.to_vec()),
        ("crates/demo/src/lib.rs".to_owned(), lib.to_vec()),
        (
            "crates/demo/tests/suite.rs".to_owned(),
            br#"#[path = "other/x.rs"] mod x;"#.to_vec(),
        ),
    ]);
    let now = forward(&inventory)?;
    let expected = BTreeMap::from([
        (
            "crates/demo/src/lib.rs".to_owned(),
            vec![
                "child/deep/inner.rs".to_owned(),
                "rebind/control.rs".to_owned(),
            ],
        ),
        (
            "crates/demo/src/read.rs".to_owned(),
            vec![
                "elsewhere/y.rs".to_owned(),
                "other/win.rs".to_owned(),
                "rebind/head.rs".to_owned(),
            ],
        ),
    ]);
    assert_eq!(now, expected);
    assert!(compare(&now, &now, SIDEWAYS, "forward_sites").is_empty());
    let added = compare(&now, &BTreeMap::new(), SIDEWAYS, "forward_sites");
    assert_eq!(added.len(), 5);
    assert!(added.iter().all(|p| p.contains("does not own")));
    Ok(())
}

#[test]
fn new_and_stale_escaping_paths_are_refused() -> Result<(), Box<dyn Error>> {
    let inventory = BTreeMap::from([
        (
            "crates/demo/src/lib.rs".to_owned(),
            br#"
#[path = "inner/kept.rs"] mod kept;
#[cfg(test)]
#[path = "../tests/support/fixture.rs"]
mod fixture;
#[cfg_attr(windows, path = "../platform/windows.rs")]
mod platform;
"#
            .to_vec(),
        ),
        (
            "crates/demo/tests/suite.rs".to_owned(),
            br#"#[path = "../src/outside.rs"] mod outside;"#.to_vec(),
        ),
    ]);
    let now = found(&inventory)?;
    let lib = vec![
        "../platform/windows.rs".to_owned(),
        "../tests/support/fixture.rs".to_owned(),
    ];
    assert_eq!(
        now,
        BTreeMap::from([("crates/demo/src/lib.rs".to_owned(), lib.clone())])
    );
    assert!(compare(&now, &now, ESCAPING, "sites").is_empty());

    let fewer = BTreeMap::from([("crates/demo/src/lib.rs".to_owned(), lib[..1].to_vec())]);
    let added = compare(&now, &fewer, ESCAPING, "sites");
    assert_eq!(added.len(), 1);
    assert!(added[0].contains("new #[path = \"../tests/support/fixture.rs\"]"));

    let stale = BTreeMap::from([(
        "crates/demo/src/lib.rs".to_owned(),
        [lib.clone(), lib[..1].to_vec()].concat(),
    )]);
    let gone = compare(&now, &stale, ESCAPING, "sites");
    assert_eq!(gone.len(), 1);
    assert!(gone[0].contains("is gone; delete it"));
    Ok(())
}

#[test]
fn only_targets_outside_the_directory_escape() {
    assert!(escapes("../x.rs"));
    assert!(escapes("a/../../x.rs"));
    assert!(escapes("..\\x.rs"));
    assert!(escapes("/abs/x.rs"));
    assert!(escapes("C:/x.rs"));
    assert!(escapes(UNREADABLE));
    assert!(!escapes("x.rs"));
    assert!(!escapes("inner/x.rs"));
    assert!(!escapes("a..b.rs"));
}

#[test]
fn escaped_spellings_of_an_escaping_path_are_refused() -> Result<(), Box<dyn Error>> {
    let source = b"
#[path = \"\\x2e\\x2e/hex.rs\"] mod hex;
#[path = \".\\x2e/half.rs\"] mod half;
#[path = \"\\u{2e}\\u{2e}/unicode.rs\"] mod unicode;
#[path = \".\\\n        ./continued.rs\"] mod continued;
#[cfg_attr(unix, r#path = \"\\u{2E}./raw_name.rs\")] mod raw_name;
#[path = concat!(\"..\", \"/macro.rs\")] mod unreadable;
#[path = \"inner\\x2fstays.rs\"] mod stays;
";
    let inventory = BTreeMap::from([("crates/demo/src/lib.rs".to_owned(), source.to_vec())]);
    let mut expected = vec![
        "../hex.rs".to_owned(),
        "../half.rs".to_owned(),
        "../unicode.rs".to_owned(),
        "../continued.rs".to_owned(),
        "../raw_name.rs".to_owned(),
        UNREADABLE.to_owned(),
    ];
    expected.sort();
    let now = found(&inventory)?;
    assert_eq!(
        now,
        BTreeMap::from([("crates/demo/src/lib.rs".to_owned(), expected)])
    );
    assert_eq!(compare(&now, &BTreeMap::new(), ESCAPING, "sites").len(), 6);

    let unlexable = BTreeMap::from([(
        "crates/demo/src/lib.rs".to_owned(),
        br#"#[path = "\q/unclean.rs"] mod unclean;"#.to_vec(),
    )]);
    assert!(found(&unlexable).is_err_and(|error| error.contains("crates/demo/src/lib.rs")));
    Ok(())
}
