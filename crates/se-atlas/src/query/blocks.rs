//! Which type each block that reopens one belongs to: a Rust `impl`, a Swift
//! extension. The index lists such a block under its type's name, so a name
//! with one type and six blocks would read as seven definitions.
use super::{SymbolRef, dir_of};
use crate::index::{
    Result,
    extract::SymbolKind,
    store::{ReadSnapshot, Reader},
};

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
/// more: the one type in its own file, else the only one in its crate.
pub fn homes(reader: &Reader, symbols: &[SymbolRef], capped: bool) -> Result<Vec<Home>> {
    let snapshot = reader.snapshot()?;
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
    let types: Vec<(usize, &SymbolRef)> = types.collect();
    let home = |block: &SymbolRef| -> Result<Home> {
        let mut near: Vec<usize> = types
            .iter()
            .filter(|(_, one)| one.file.id == block.file.id)
            .map(|(at, _)| *at)
            .collect();
        if near.is_empty() && !capped {
            let package = package_of(&snapshot, &block.file.path)?;
            for (at, one) in &types {
                if one.file.lang == block.file.lang
                    && package_of(&snapshot, &one.file.path)? == package
                {
                    near.push(*at);
                }
            }
        }
        Ok(match near.as_slice() {
            [one] => Home::Of(*one),
            _ => Home::Unclear,
        })
    };
    let homes = symbols.iter().map(|symbol| match is_block(symbol) {
        true => home(symbol),
        false => Ok(Home::Own),
    });
    homes.collect()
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

#[cfg(test)]
mod tests {
    use super::super::{
        fixture::{Repo, TestResult},
        target::symbols_named,
    };
    use super::*;

    #[test]
    fn a_block_belongs_to_the_type_in_its_file_or_the_only_one_in_its_crate() -> TestResult {
        let repo = Repo::build(&[
            ("a/Cargo.toml", "[package]\nname = \"a\"\n"),
            ("a/src/one.rs", "pub struct Seat;\nimpl Seat {}\n"),
            ("a/src/two.rs", "pub struct Seat;\nimpl Seat {}\n"),
            ("a/src/neither.rs", "impl Seat {}\n"),
            ("b/Cargo.toml", "[package]\nname = \"b\"\n"),
            ("b/src/lib.rs", "pub struct Seat;\n"),
            ("b/src/more.rs", "impl Seat {}\n"),
            ("c/Cargo.toml", "[package]\nname = \"c\"\n"),
            ("c/src/lib.rs", "impl a::Seat {}\n"),
        ])?;
        let reader = repo.reader()?;
        let (symbols, capped) = symbols_named(&reader.snapshot()?, "Seat")?;
        let homes = homes(&reader, &symbols, capped)?;
        let mut found = Vec::new();
        for (block, home) in symbols.iter().zip(&homes) {
            let to = match home {
                Home::Own => continue,
                Home::Of(at) => symbols[*at].file.path.as_str(),
                Home::Unclear => "unclear",
            };
            found.push((block.file.path.as_str(), to));
        }
        found.sort_unstable();
        let expected = [
            ("a/src/neither.rs", "unclear"),
            ("a/src/one.rs", "a/src/one.rs"),
            ("a/src/two.rs", "a/src/two.rs"),
            ("b/src/more.rs", "b/src/lib.rs"),
            ("c/src/lib.rs", "unclear"),
        ];
        assert_eq!(found, expected);
        Ok(())
    }
}
