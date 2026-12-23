//! Which type each block that reopens one belongs to: a Rust `impl`, a Swift
//! extension. The index lists such a block under its type's name, so a name
//! with one type and six blocks would read as seven definitions.
use super::{SymbolRef, WalkBounds, dir_of, leftovers::module_of, symbol_importers};
use crate::index::{
    Result,
    extract::{Grammar, SymbolKind, impl_path, reexport::ReexportSpec},
    store::{ReadSnapshot, Reader},
};
use crate::search::Budget;
use rusqlite::OptionalExtension as _;
use std::{
    cell::{OnceCell, RefCell},
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

/// Types whose importers are read to find the one a block means.
const MAX_WALKED: usize = 16;
/// Files that mark the folder of one crate or package.
const MANIFESTS: [&str; 6] = [
    "Cargo.toml",
    "Package.swift",
    "package.json",
    "go.mod",
    "pubspec.yaml",
    "pyproject.toml",
];

/// Where one entry of a same-named list belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Home {
    /// It is a declaration of its own.
    Own,
    /// A block of the type at this place in the list.
    Of(usize),
    /// A block of a type declared elsewhere.
    Elsewhere,
    /// A block that could belong to several types, or to one not listed.
    Unclear,
}

/// Whether `symbol` is a block that adds to the type it is named after. Other
/// languages list blocks of the same kind under a name of their own: a
/// Haskell instance under its class, a Dart extension under the extension.
pub fn is_block(symbol: &SymbolRef) -> bool {
    symbol.kind == Some(SymbolKind::Impl) && matches!(symbol.file.lang.as_str(), "rust" | "swift")
}

/// The home of each of `symbols`, all of one name and `capped` when it has
/// more: by its own file, then by what its file imports, then by its crate
/// and module.
pub fn homes(
    reader: &Reader,
    symbols: &[SymbolRef],
    capped: bool,
    deadline: Instant,
) -> Result<Vec<Home>> {
    let snapshot = reader.snapshot()?;
    if !symbols.iter().any(is_block) {
        return Ok(vec![Home::Own; symbols.len()]);
    }
    let types = symbols.iter().enumerate().filter(|(_, symbol)| {
        matches!(
            symbol.kind,
            Some(
                SymbolKind::Struct
                    | SymbolKind::Enum
                    | SymbolKind::Type
                    | SymbolKind::Interface
                    | SymbolKind::Class
            )
        )
    });
    let finder = Finder {
        snapshot: &snapshot,
        types: types.collect(),
        capped,
        deadline,
        importers: OnceCell::new(),
        packages: RefCell::default(),
    };
    symbols
        .iter()
        .map(|symbol| match is_block(symbol) {
            true => finder.home(symbol),
            false => Ok(Home::Own),
        })
        .collect()
}

type Types<'a> = Vec<(usize, &'a SymbolRef)>;
/// By file, the names it reaches one type through: a module's, or none when
/// it imports the type itself.
type Importers = BTreeMap<i64, BTreeSet<Option<String>>>;

struct Finder<'a> {
    snapshot: &'a ReadSnapshot<'a>,
    /// The types of the name, by their place in the list.
    types: Types<'a>,
    capped: bool,
    deadline: Instant,
    /// How each type is imported, first asked for by a block whose own file
    /// has none, and whether every importer was found.
    importers: OnceCell<(Vec<Importers>, bool)>,
    /// The package of each folder seen.
    packages: RefCell<BTreeMap<String, String>>,
}

impl Finder<'_> {
    fn home(&self, block: &SymbolRef) -> Result<Home> {
        let mut left: Types<'_> = self.types.clone();
        left.retain(|(_, one)| one.file.lang == block.file.lang);
        let here: Types<'_> = only(&left, |one| one.file.id == block.file.id);
        if !here.is_empty() {
            let parent = self.parent(block)?;
            let mut beside = Vec::new();
            for one in &here {
                if self.parent(one.1)? == parent {
                    beside.push(*one);
                }
            }
            return Ok(self.the_one(if beside.is_empty() { &here } else { &beside }));
        }
        let rust = Grammar::detect(&block.file.path) == Grammar::Rust;
        let within = named_module(block).filter(|_| rust);
        if rust && within.is_none() {
            // What `use` takes by this name is believed before any glob.
            match self.taken(block)? {
                Some(None) => return Ok(Home::Elsewhere),
                Some(Some(file)) => {
                    let there = only(&left, |one| one.file.id == file);
                    if !there.is_empty() {
                        return Ok(self.the_one(&there));
                    }
                }
                None => {}
            }
        }
        let imported = self.imported(block, within, &left)?;
        if !imported.is_empty() {
            return Ok(self.the_one(&imported));
        }
        if let Some(within) = within {
            // `impl store::Session`: only a type of that module or crate.
            let mut there = Vec::new();
            for (at, one) in left {
                let package = self.package(&one.file.path)?;
                if module_of(&one.file.path) == Some(within) || crate_name(&package) == within {
                    there.push((at, one));
                }
            }
            left = there;
        }
        let package = self.package(&block.file.path)?;
        let mut near = Vec::new();
        for (at, one) in &left {
            if self.package(&one.file.path)? == package {
                near.push((*at, *one));
            }
        }
        if near.is_empty() {
            // Rust names what it takes from another crate; others need not.
            return Ok(if rust {
                self.none()
            } else {
                self.the_one(&left)
            });
        }
        if near.len() > 1 {
            // A child module sees its parents' names with `super`.
            let depth = |one: &SymbolRef| {
                let folder = module_folder(&one.file.path);
                block.file.path.starts_with(&folder).then_some(folder.len())
            };
            let deepest = near.iter().filter_map(|(_, one)| depth(one)).max();
            if deepest.is_some() {
                near.retain(|(_, one)| depth(one) == deepest);
            }
        }
        Ok(self.the_one(&near))
    }

    fn the_one(&self, types: &[(usize, &SymbolRef)]) -> Home {
        match types {
            [] => self.none(),
            [(at, _)] => Home::Of(*at),
            _ => Home::Unclear,
        }
    }

    /// No listed type fits; one not listed or not looked at still could.
    fn none(&self) -> Home {
        let cut = self.importers.get().is_some_and(|(_, whole)| !whole);
        if self.capped || cut {
            Home::Unclear
        } else {
            Home::Elsewhere
        }
    }

    fn parent(&self, symbol: &SymbolRef) -> Result<Option<i64>> {
        let mut select = self
            .snapshot
            .connection()
            .prepare_cached("SELECT parent FROM sym WHERE id=?1")?;
        let parent = select.query_row([symbol.id], |row| row.get(0)).optional()?;
        Ok(parent.flatten())
    }

    /// The types among `types` that the block's file imports as it names
    /// them: through the module `within`, or by themselves.
    fn imported<'t>(
        &self,
        block: &SymbolRef,
        within: Option<&str>,
        types: &[(usize, &'t SymbolRef)],
    ) -> Result<Types<'t>> {
        if self.importers.get().is_none() {
            // Set once: nothing else sets it in between.
            let _ = self.importers.set(self.read_importers(&block.name)?);
        }
        let Some((importers, _)) = self.importers.get() else {
            return Ok(Vec::new());
        };
        let known = self.types.iter().zip(importers);
        let known: BTreeSet<usize> = known
            .filter(|(_, files)| {
                let ways = files.get(&block.file.id).into_iter().flatten();
                ways.into_iter().any(|way| way.as_deref() == within)
            })
            .map(|((at, _), _)| *at)
            .collect();
        let types = types.iter().copied();
        Ok(types.filter(|(at, _)| known.contains(at)).collect())
    }

    fn read_importers(&self, name: &str) -> Result<(Vec<Importers>, bool)> {
        let mut whole = self.types.len() <= MAX_WALKED;
        let mut found = Vec::new();
        for (_, one) in self.types.iter().take(MAX_WALKED) {
            let left = self.deadline.saturating_duration_since(Instant::now());
            let budget = Budget::start(left);
            let bounds = WalkBounds::new(Some(&budget));
            let (importers, stop) = symbol_importers(self.snapshot, one.file.id, name, bounds)?;
            whole &= !stop.truncated && !stop.deadline_reached;
            let ways = importers.into_iter().map(|(file, matches)| {
                let named = matches.into_iter().filter(|one| one.scan == name);
                (file, named.map(|one| one.required_namespace).collect())
            });
            found.push(ways.collect());
        }
        Ok((found, whole))
    }

    /// The file that a `use` naming the block's type takes it from, inside
    /// `None` when that is not indexed, or `None` without such a `use`.
    fn taken(&self, block: &SymbolRef) -> Result<Option<Option<i64>>> {
        let mut select = self.snapshot.connection().prepare_cached(
            "SELECT spelling, target_file, reexport, reexport_names FROM imp WHERE file=?1",
        )?;
        let mut rows = select.query([block.file.id])?;
        while let Some(row) = rows.next()? {
            let names: Option<String> = row.get(3)?;
            let spec = ReexportSpec::decode(row.get(2)?, names.as_deref());
            let mut takes = spec.import_aliases.iter();
            if !takes.any(|(_, local)| *local == block.name) {
                continue;
            }
            let from: Option<i64> = row.get(1)?;
            let spelling: String = row.get(0)?;
            let own = matches!(
                spelling.split("::").next(),
                Some("crate" | "self" | "super")
            );
            // A path of this crate that leads nowhere says nothing.
            return Ok((from.is_some() || !own).then_some(from));
        }
        Ok(None)
    }

    /// The folder of the crate or package that holds `path`.
    fn package(&self, path: &str) -> Result<String> {
        let home = dir_of(path);
        if let Some(known) = self.packages.borrow().get(home) {
            return Ok(known.clone());
        }
        let dir = package_of(self.snapshot, path)?;
        let mut packages = self.packages.borrow_mut();
        packages.insert(home.to_owned(), dir.clone());
        Ok(dir)
    }
}

/// The nearest folder above `path` that holds a package's manifest, empty for
/// the repository's own.
pub(super) fn package_of(snapshot: &ReadSnapshot<'_>, path: &str) -> Result<String> {
    let mut select = snapshot
        .connection()
        .prepare_cached("SELECT 1 FROM files WHERE path=?1")?;
    let mut dir = dir_of(path);
    while !dir.is_empty() {
        for manifest in MANIFESTS {
            if select.exists([format!("{dir}/{manifest}")])? {
                return Ok(dir.to_owned());
            }
        }
        dir = dir_of(dir);
    }
    Ok(String::new())
}

fn only<'a>(types: &[(usize, &'a SymbolRef)], keep: impl Fn(&SymbolRef) -> bool) -> Types<'a> {
    types.iter().copied().filter(|(_, one)| keep(one)).collect()
}

/// The module or crate written before the type an `impl` names, unless it is
/// only a way to say this crate.
fn named_module(block: &SymbolRef) -> Option<&str> {
    let (_, after) = block.sig.as_deref()?.split_once("impl")?;
    let (module, _) = impl_path(after).rsplit_once("::")?;
    let module = module.rsplit("::").next()?;
    (!matches!(module, "crate" | "self" | "super")).then_some(module)
}

/// A crate's name as code spells it, taken from its folder.
fn crate_name(package: &str) -> String {
    let name = package.rsplit('/').next().unwrap_or(package);
    name.replace('-', "_")
}

/// The folder that holds a file's child modules: `src/store/` for
/// `src/store.rs` and for `src/store/mod.rs`.
fn module_folder(path: &str) -> String {
    let stem = path.rsplit_once('.').map_or(path, |(stem, _)| stem);
    let (dir, name) = stem.rsplit_once('/').unwrap_or(("", stem));
    if matches!(name, "mod" | "lib" | "main") {
        return if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
    }
    format!("{stem}/")
}

#[cfg(test)]
mod tests {
    use super::super::{
        fixture::{Repo, TestResult},
        target::symbols_named,
    };
    use super::*;
    use std::time::Duration;

    /// Each block of `name` in `files`, by its file, with the file of the
    /// type it is given to.
    fn found(name: &str, files: &[(&str, &str)]) -> Result<Vec<(String, String)>> {
        let repo = Repo::build(files)?;
        let reader = repo.reader()?;
        let (symbols, capped) = symbols_named(&reader.snapshot()?, name)?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let homes = homes(&reader, &symbols, capped, deadline)?;
        let pairs = symbols.iter().zip(&homes);
        Ok(pairs
            .filter(|(_, home)| **home != Home::Own)
            .map(|(block, home)| {
                let to = match home {
                    Home::Of(at) => symbols.get(*at).map(|one| one.file.path.clone()),
                    Home::Own | Home::Elsewhere | Home::Unclear => None,
                };
                (
                    block.file.path.clone(),
                    to.unwrap_or_else(|| format!("{home:?}")),
                )
            })
            .collect())
    }

    #[test]
    fn a_block_belongs_to_the_type_its_file_crate_or_path_names() -> TestResult {
        let files = [
            ("a/Cargo.toml", "[package]\nname = \"a\"\n"),
            (
                "a/src/lib.rs",
                "pub mod one;\npub mod two;\nmod by_module;\nmod by_path;\nmod by_use;\nmod neither;\nmod outside;\n",
            ),
            (
                "a/src/one.rs",
                "mod child;\npub struct Seat;\nimpl Seat {}\n",
            ),
            ("a/src/one/child.rs", "impl super::Seat {}\n"),
            ("a/src/two.rs", "pub struct Seat;\n"),
            ("a/src/by_path.rs", "impl Clone for crate::two::Seat {}\n"),
            ("a/src/by_use.rs", "use crate::two::Seat;\nimpl Seat {}\n"),
            ("a/src/neither.rs", "impl Seat {}\n"),
            (
                "a/src/by_module.rs",
                "use crate::two as second;\nimpl second::Seat {}\n",
            ),
            (
                "a/src/outside.rs",
                "use other::Seat;\nimpl crate::one::Show for Seat {}\n",
            ),
            ("b/Cargo.toml", "[package]\nname = \"b\"\n"),
            ("b/src/lib.rs", "impl Seat {}\n"),
        ];
        let expected = [
            ("a/src/by_module.rs", "a/src/two.rs"),
            ("a/src/by_path.rs", "a/src/two.rs"),
            ("a/src/by_use.rs", "a/src/two.rs"),
            ("a/src/neither.rs", "Unclear"),
            ("a/src/one/child.rs", "a/src/one.rs"),
            ("a/src/one.rs", "a/src/one.rs"),
            ("a/src/outside.rs", "Elsewhere"),
            ("b/src/lib.rs", "Elsewhere"),
        ];
        let mut found = found("Seat", &files)?;
        found.sort();
        let mut expected = expected.map(|(block, to)| (block.to_owned(), to.to_owned()));
        expected.sort();
        assert_eq!(found, expected);
        Ok(())
    }
}
