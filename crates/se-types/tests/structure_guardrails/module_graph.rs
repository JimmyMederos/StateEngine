//! The files rustc actually loads, found by parsing each file with `syn` and
//! walking its real `mod` items from every Cargo target root the way rustc
//! resolves them. Macro token trees are never entered, so a `mod` inside an
//! unexpanded `macro_rules!` template cannot pass for a mounted module.
//!
//! A module's children live in its directory, plus, for a non-`mod.rs` file
//! `foo.rs`, a pending `foo/` component (rustc's directory ownership). An
//! out-of-line `mod bar;` loads `bar.rs` or `bar/mod.rs` there, or the target
//! of its `#[path]` relative to the declaring module's directory; a `#[path]`
//! file then behaves like a `mod.rs`. An inline `mod bar { ... }` loads no
//! file: it only pushes `bar/` (or its `#[path]` directory) for the out-of-line
//! modules inside it. A `#[path]` reachable only through `cfg_attr` adds its
//! target without removing the default one, since either may be compiled.
//! One file can be loaded under two directory contexts (a library's `mod x;`
//! and a binary's `#[path]`), and each context resolves its own children.
//! Ratcheted `include!` fragments are read as part of their carrier.
//!
//! A `cfg` that can never hold (`any()`, `not(all())` and their compositions)
//! keeps code in the tree that rustc never compiles, so the graph would count
//! a dead module as loaded; such an attribute is refused anywhere in `crates/`.
use syn::visit::Visit;

use super::attributes::{Meta, attributes, convert, expand, plain};
use super::*;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ModDir {
    dir: String,
    relative: Option<String>,
}

impl ModDir {
    fn owned(dir: &str) -> Self {
        Self {
            dir: dir.to_owned(),
            relative: None,
        }
    }

    /// The directory default child files live in: `dir`, then `relative`.
    fn child_base(&self) -> String {
        match &self.relative {
            Some(relative) => join(&self.dir, relative),
            None => self.dir.clone(),
        }
    }
}

pub(crate) fn parent(file: &str) -> &str {
    file.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// `base/target` with `.` and `..` folded; a `..` above the repository root
/// is kept as a component, so it can never name a file in the inventory.
pub(crate) fn join(base: &str, target: &str) -> String {
    let mut parts: Vec<&str> = base.split('/').filter(|part| !part.is_empty()).collect();
    for part in target.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// `#[path]` values on one item, and whether one applies unconditionally.
pub(crate) fn path_attributes(attrs: &[syn::Attribute]) -> (Vec<String>, bool) {
    let raw: Vec<Meta> = attrs.iter().map(|attr| convert(&attr.meta)).collect();
    let unconditional = raw
        .iter()
        .any(|meta| matches!(meta, Meta::NameValue(name, _) if name == "path"));
    let mut opened = Vec::new();
    expand(raw, &mut opened);
    let paths = opened
        .into_iter()
        .filter_map(|meta| match meta {
            Meta::NameValue(name, Some(value)) if name == "path" => Some(value),
            _ => None,
        })
        .collect();
    (paths, unconditional)
}

/// The files a parsed file's `mod` items load, under the module directory
/// on top of `stack`.
struct Loader {
    stack: Vec<ModDir>,
    loads: Vec<(String, ModDir)>,
}

impl Loader {
    fn out_of_line(&mut self, name: &str, owner: &ModDir, attrs: &[syn::Attribute]) {
        let (paths, unconditional) = path_attributes(attrs);
        for path in paths {
            let file = join(&owner.dir, &path);
            let dir = ModDir::owned(parent(&file));
            self.loads.push((file, dir));
        }
        if !unconditional {
            let base = owner.child_base();
            let sibling = ModDir {
                dir: base.clone(),
                relative: Some(name.to_owned()),
            };
            self.loads
                .push((join(&base, &format!("{name}.rs")), sibling));
            let nested = join(&base, name);
            self.loads
                .push((join(&nested, "mod.rs"), ModDir::owned(&nested)));
        }
    }
}

impl<'ast> Visit<'ast> for Loader {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        let Some(owner) = self.stack.last().cloned() else {
            return;
        };
        let name = plain(&module.ident);
        let Some((_, items)) = &module.content else {
            self.out_of_line(&name, &owner, &module.attrs);
            return;
        };
        let (paths, unconditional) = path_attributes(&module.attrs);
        let mut owners: Vec<ModDir> = paths
            .iter()
            .map(|path| ModDir::owned(&join(&owner.dir, path)))
            .collect();
        if !unconditional {
            owners.push(ModDir::owned(&join(&owner.child_base(), &name)));
        }
        for inner in owners {
            self.stack.push(inner);
            for item in items {
                self.visit_item(item);
            }
            self.stack.pop();
        }
    }
}

/// The module loads in `text` (a whole file, or an `include!` fragment that
/// may also be a single expression), read under `owner`.
fn loads_of(text: &str, owner: &ModDir, fragment: bool) -> Result<Vec<(String, ModDir)>, String> {
    let mut loader = Loader {
        stack: vec![owner.clone()],
        loads: Vec::new(),
    };
    match syn::parse_file(text) {
        Ok(file) => loader.visit_file(&file),
        Err(error) if !fragment => return Err(format!("cannot parse: {error}")),
        Err(error) => {
            let expression = syn::parse_str::<syn::Expr>(text).map_err(|_| {
                format!("include! fragment is neither items nor an expression: {error}")
            })?;
            loader.visit_expr(&expression);
        }
    }
    Ok(loader.loads)
}

fn text_of<'a>(inventory: &'a BTreeMap<String, Vec<u8>>, file: &str) -> Result<&'a str, String> {
    let bytes = inventory
        .get(file)
        .ok_or_else(|| format!("{file} is not in the census"))?;
    std::str::from_utf8(bytes).map_err(|error| format!("{file}: not UTF-8: {error}"))
}

/// Every inventory file reachable from `roots`, roots and fragments included.
pub(crate) fn reachable(
    inventory: &BTreeMap<String, Vec<u8>>,
    roots: &BTreeSet<String>,
) -> Result<BTreeSet<String>, String> {
    let fragments: BTreeMap<String, BTreeSet<String>> = super::includes::stitched(inventory)?
        .into_iter()
        .map(|(carrier, listed)| (carrier, listed.fragments))
        .collect();
    let mut visited: BTreeSet<(String, ModDir)> = BTreeSet::new();
    let mut found = BTreeSet::new();
    let mut queue: Vec<(String, ModDir)> = roots
        .iter()
        .map(|root| (root.clone(), ModDir::owned(parent(root))))
        .collect();
    while let Some((file, owner)) = queue.pop() {
        if !inventory.contains_key(&file) || !visited.insert((file.clone(), owner.clone())) {
            continue;
        }
        found.insert(file.clone());
        queue.extend(
            loads_of(text_of(inventory, &file)?, &owner, false)
                .map_err(|error| format!("{file}: {error}"))?,
        );
        for fragment in fragments.get(&file).into_iter().flatten() {
            found.insert(fragment.clone());
            queue.extend(
                loads_of(text_of(inventory, fragment)?, &owner, true)
                    .map_err(|error| format!("{fragment}: {error}"))?,
            );
        }
    }
    Ok(found)
}

/// A configuration predicate that is false under every configuration.
fn never(predicate: &Meta) -> bool {
    match predicate {
        Meta::Word(name) if name == "false" => true,
        Meta::List(name, items) if name == "any" => items.iter().all(never),
        Meta::List(name, items) if name == "all" => items.iter().any(never),
        Meta::List(name, items) if name == "not" => {
            matches!(items.as_slice(), [item] if always(item))
        }
        _ => false,
    }
}

/// A configuration predicate that is true under every configuration.
fn always(predicate: &Meta) -> bool {
    match predicate {
        Meta::Word(name) if name == "true" => true,
        Meta::List(name, items) if name == "all" => items.iter().all(always),
        Meta::List(name, items) if name == "any" => items.iter().any(always),
        Meta::List(name, items) if name == "not" => {
            matches!(items.as_slice(), [item] if never(item))
        }
        _ => false,
    }
}

/// Every file with a `cfg` (including one inside `cfg_attr`) that never holds.
fn never_compiled(inventory: &BTreeMap<String, Vec<u8>>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (file, bytes) in inventory {
        let dead = attributes(bytes)
            .map_err(|error| format!("{file}: {error}"))?
            .iter()
            .any(|meta| matches!(meta, Meta::List(name, items) if name == "cfg" && items.iter().any(never)));
        if dead {
            out.push(file.clone());
        }
    }
    Ok(out)
}

#[test]
fn no_code_hides_behind_a_cfg_that_never_holds() -> Result<(), Box<dyn Error>> {
    let found = never_compiled(&rust_source_inventory(&workspace_root())?)?;
    if found.is_empty() {
        return Ok(());
    }
    Err(format!(
        "a cfg that never holds keeps uncompiled code in the tree; delete the code instead: {}",
        found.join(", ")
    )
    .into())
}

#[test]
fn always_false_cfg_spellings_are_refused() -> Result<(), Box<dyn Error>> {
    let refused = [
        "#[cfg(any())] fn a() {}",
        "#[cfg(false)] fn a_false() {}",
        "#[cfg(not(true))] fn a_not_true() {}",
        "#[cfg(not(all()))] mod b;",
        "#[cfg(all(unix, any()))] fn c() {}",
        "#[cfg_attr(unix, cfg(any(any(), not(all(not(any()))))))] fn d() {}",
        "mod e {\n    #![cfg(any())]\n}",
    ];
    let kept = [
        "#[cfg(any(unix, windows))] fn a() {}",
        "#[cfg(not(any()))] fn b() {}",
        "#[cfg(all())] fn c() {}",
        "#[cfg(test)] mod d;",
        "const S: &str = \"#[cfg(any())]\";",
    ];
    let inventory = |sources: &[&str]| -> BTreeMap<String, Vec<u8>> {
        sources
            .iter()
            .enumerate()
            .map(|(n, text)| (format!("crates/demo/src/f{n}.rs"), text.as_bytes().to_vec()))
            .collect()
    };
    assert_eq!(never_compiled(&inventory(&refused))?.len(), refused.len());
    assert!(never_compiled(&inventory(&kept))?.is_empty());
    Ok(())
}

fn unreached(files: &[(&str, &str)], roots: &[&str]) -> Result<Vec<String>, String> {
    let inventory: BTreeMap<String, Vec<u8>> = files
        .iter()
        .map(|(path, text)| ((*path).to_owned(), text.as_bytes().to_vec()))
        .collect();
    let roots = roots.iter().map(|root| (*root).to_owned()).collect();
    let found = reachable(&inventory, &roots)?;
    Ok(inventory
        .into_keys()
        .filter(|file| !found.contains(file))
        .collect())
}

#[test]
fn rustc_directory_ownership_is_followed() -> Result<(), Box<dyn Error>> {
    let lib = "mod a; mod dir; mod r#raw;\n#[path = \"elsewhere/p.rs\"] mod p;\n\
               #[cfg_attr(windows, path = \"win.rs\")] mod plat;\n\
               mod inline { mod deep; #[path = \"x.rs\"] mod x; }\n\
               #[path = \"pushed\"] mod pushed_inline { mod q; }\n\
               mod stray { fn f() {} }\n";
    let files = [
        ("crates/demo/src/lib.rs", lib),
        ("crates/demo/src/a.rs", "mod child;"),
        ("crates/demo/src/a/child.rs", ""),
        ("crates/demo/src/dir/mod.rs", "mod leaf;"),
        ("crates/demo/src/dir/leaf.rs", ""),
        ("crates/demo/src/raw.rs", ""),
        ("crates/demo/src/elsewhere/p.rs", "mod sib;"),
        ("crates/demo/src/elsewhere/sib.rs", ""),
        ("crates/demo/src/win.rs", ""),
        ("crates/demo/src/plat.rs", ""),
        ("crates/demo/src/inline/deep.rs", ""),
        ("crates/demo/src/inline/x.rs", ""),
        ("crates/demo/src/pushed/q.rs", ""),
        ("crates/demo/src/child.rs", ""),
        ("crates/demo/src/deep.rs", ""),
        ("crates/demo/src/sib.rs", ""),
        ("crates/demo/src/stray.rs", ""),
    ];
    assert_eq!(
        unreached(&files, &["crates/demo/src/lib.rs"])?,
        [
            "crates/demo/src/child.rs",
            "crates/demo/src/deep.rs",
            "crates/demo/src/sib.rs",
            "crates/demo/src/stray.rs",
        ]
    );
    Ok(())
}

#[test]
fn one_file_mounted_in_two_contexts_resolves_children_in_both() -> Result<(), Box<dyn Error>> {
    let files = [
        ("crates/demo/src/lib.rs", "mod shared;"),
        (
            "crates/demo/src/bin/tool.rs",
            "#[path = \"../shared.rs\"] mod shared; fn main() {}",
        ),
        ("crates/demo/src/shared.rs", "mod child;"),
        ("crates/demo/src/shared/child.rs", ""),
        ("crates/demo/src/child.rs", ""),
    ];
    let roots = ["crates/demo/src/lib.rs", "crates/demo/src/bin/tool.rs"];
    assert!(unreached(&files, &roots)?.is_empty());
    assert_eq!(
        unreached(&files, &roots[..1])?,
        ["crates/demo/src/bin/tool.rs", "crates/demo/src/child.rs"]
    );
    Ok(())
}

#[test]
fn macro_templates_never_mount_a_module() -> Result<(), Box<dyn Error>> {
    let lib = "macro_rules! m { () => { mod ghost; }; }\n\
               #[cfg(any())] const _: () = ();\n\
               some_macro! { mod phantom; }\n";
    let files = [
        ("crates/demo/src/lib.rs", lib),
        ("crates/demo/src/ghost.rs", ""),
        ("crates/demo/src/phantom.rs", ""),
    ];
    assert_eq!(
        unreached(&files, &["crates/demo/src/lib.rs"])?,
        ["crates/demo/src/ghost.rs", "crates/demo/src/phantom.rs"]
    );
    Ok(())
}

#[test]
fn a_file_syn_cannot_parse_is_refused_by_name() {
    let refused = unreached(
        &[("crates/demo/src/lib.rs", "mod a")],
        &["crates/demo/src/lib.rs"],
    );
    assert!(refused.is_err_and(|error| error.contains("crates/demo/src/lib.rs")));
}

#[test]
fn paths_fold_without_climbing_out_of_the_tree() {
    assert_eq!(join("crates/a/src", "../tests/x.rs"), "crates/a/tests/x.rs");
    assert_eq!(join("crates/a/src", "./b\\c.rs"), "crates/a/src/b/c.rs");
    assert_eq!(join("a", "../../x.rs"), "../x.rs");
}
