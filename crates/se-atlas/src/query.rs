//! Code-navigation queries over the Atlas v5 index: target resolution,
//! outlines, references, impact, edit hooks, recent changes and an
//! orientation map.
//!
//! Every answer reads the store inside one [`Reader::snapshot`], so all of
//! its sections come from the same committed state. Only [`refs`], impact's
//! same-file walk and [`same_file_callers`] read source files, and only
//! through [`IndexSourceRoot`] custody; [`hooks`] never touches the disk.
//!
//! [`Reader::snapshot`]: crate::index::store::Reader::snapshot
//! [`IndexSourceRoot`]: crate::index::custody::IndexSourceRoot
#![forbid(unsafe_code)]

pub mod blocks;
pub mod changes;
pub mod cochange;
pub mod coverage;
mod covering;
mod ending;
mod go_pkg;
mod homonyms;
pub mod hooks;
pub mod impact;
mod impact_history;
mod intra;
pub mod leftovers;
pub(crate) mod made;
pub mod map;
pub mod names;
pub mod outline;
pub mod outlines;
mod pick;
mod profile;
mod reexports;
pub mod refs;
pub mod target;
pub mod threads;
pub mod touched;
pub mod trace;

pub use ending::{paths_ending, paths_inside};
pub use intra::{SAME_FILE_CALLERS, SameFileCallers, same_file_callers};
pub(crate) use reexports::{
    WalkBounds, WalkStop, importers, importers_with_chains, match_qualifiers, matched_scan_names,
    matched_symbol_entries, symbol_importers, symbol_importers_with_chains,
};
pub use target::{FileRef, Resolved, SymbolRef, Target, resolve};

use crate::index::{
    Result,
    extract::{Grammar, SymbolKind, imports_unknown},
    store::{ReadSnapshot, Reader},
};
use se_types::code;
use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};

/// The kind of a declaration as answers name it.
pub fn wire_kind(kind: SymbolKind) -> code::SymbolKind {
    match kind {
        SymbolKind::Module | SymbolKind::Section | SymbolKind::Table | SymbolKind::Stage => {
            code::SymbolKind::Module
        }
        SymbolKind::Function | SymbolKind::Target | SymbolKind::Test => code::SymbolKind::Function,
        SymbolKind::Method => code::SymbolKind::Method,
        SymbolKind::Struct => code::SymbolKind::Struct,
        SymbolKind::Enum => code::SymbolKind::Enum,
        SymbolKind::Interface => code::SymbolKind::Interface,
        SymbolKind::Impl | SymbolKind::Namespace => code::SymbolKind::Namespace,
        SymbolKind::Class => code::SymbolKind::Class,
        SymbolKind::Type => code::SymbolKind::TypeAlias,
        SymbolKind::Const => code::SymbolKind::Constant,
        SymbolKind::Variable => code::SymbolKind::Variable,
        SymbolKind::Macro => code::SymbolKind::Macro,
        SymbolKind::Variant => code::SymbolKind::EnumVariant,
        SymbolKind::Key | SymbolKind::Item | SymbolKind::Field => code::SymbolKind::Field,
    }
}

/// A query's answer about its target. `Refused` (the private-file policy)
/// and `NotFound` (nothing indexed answers to the name) are distinct facts,
/// and neither is an error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer<T> {
    Found(T),
    /// The target names a path the private-file policy never indexes.
    Refused {
        path: String,
    },
    /// Nothing indexed matches; up to three close spellings.
    NotFound {
        suggestions: Vec<String>,
    },
}

impl<T> Answer<T> {
    /// Carry a non-`Found` resolution over to another answer type.
    fn unresolved(resolved: Resolved) -> std::result::Result<TargetOf, Self> {
        match resolved {
            Resolved::File(file) => Ok(TargetOf::File(file)),
            Resolved::Symbols { symbols, capped } => Ok(TargetOf::Symbols { symbols, capped }),
            Resolved::Refused { path } => Err(Self::Refused { path }),
            Resolved::NotFound { suggestions } => Err(Self::NotFound { suggestions }),
        }
    }
}

/// A resolved target: a file, or every definition sharing a name.
#[derive(Clone, Debug)]
pub(crate) enum TargetOf {
    File(FileRef),
    Symbols {
        symbols: Vec<SymbolRef>,
        capped: bool,
    },
}

impl TargetOf {
    /// The files that define the target, in resolution order, deduplicated.
    pub fn files(&self) -> Vec<&FileRef> {
        match self {
            Self::File(file) => vec![file],
            Self::Symbols { symbols, .. } => {
                let mut seen = HashSet::new();
                symbols
                    .iter()
                    .map(|symbol| &symbol.file)
                    .filter(|file| seen.insert(file.id))
                    .collect()
            }
        }
    }

    pub fn symbols(&self) -> &[SymbolRef] {
        match self {
            Self::File(_) => &[],
            Self::Symbols { symbols, .. } => symbols,
        }
    }

    /// The name has more definitions than were resolved.
    pub fn capped(&self) -> bool {
        matches!(self, Self::Symbols { capped: true, .. })
    }
}

/// Up to a cap of items, and how many more matched past it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section<T> {
    pub items: Vec<T>,
    pub more: usize,
    /// A bound stopped the count, so `more` is a floor, not a total.
    pub more_is_floor: bool,
}

impl<T> Default for Section<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            more: 0,
            more_is_floor: false,
        }
    }
}

impl<T> Section<T> {
    fn capped(mut items: Vec<T>, cap: usize) -> Self {
        let more = items.len().saturating_sub(cap);
        items.truncate(cap);
        Self {
            items,
            more,
            more_is_floor: false,
        }
    }
}

/// Run `read` with the reader's statements interrupted, and its lock waits
/// cut short, at `deadline`; the reader defaults return afterwards, whatever
/// `read` returned.
pub fn within<T>(
    reader: &mut Reader,
    deadline: Instant,
    read: impl FnOnce(&Reader) -> Result<T>,
) -> Result<T> {
    reader.interrupt_at(Some(deadline))?;
    let result = read(reader);
    reader.interrupt_at(None)?;
    result
}

/// A page size: zero picks the default, anything else is capped.
pub(crate) fn page_limit(limit: usize, default: usize, max: usize) -> usize {
    match limit {
        0 => default,
        n => n.min(max),
    }
}

/// Files holding `name` in `vocab` (all indexed tokens, including synthetic
/// `.`-prefixed member tokens, are stored lowercase).
pub(crate) fn cached_postings<'c>(
    snapshot: &ReadSnapshot<'_>,
    cache: &'c mut HashMap<String, HashSet<i64>>,
    name: &str,
) -> Result<&'c HashSet<i64>> {
    let key = name.to_lowercase();
    if !cache.contains_key(&key) {
        let mut files = HashSet::new();
        if let Some(token) = snapshot.token_id(&key)? {
            files.extend(snapshot.read_postings(token)?.into_iter().map(|(f, _)| f));
        }
        cache.insert(key.clone(), files);
    }
    Ok(&cache[&key])
}

/// Files holding the target's name token, from the index alone. Empty when
/// the target is a file or its name was never indexed.
pub(crate) fn name_postings(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
) -> Result<HashSet<i64>> {
    let Some(symbol) = target.symbols().first() else {
        return Ok(HashSet::new());
    };
    let Some(token) = snapshot.token_id(&symbol.name.to_lowercase())? else {
        return Ok(HashSet::new());
    };
    Ok(snapshot
        .read_postings(token)?
        .into_iter()
        .map(|(file, _)| file)
        .collect())
}

/// The first of `files` that others may use in a way the index cannot see.
pub(crate) fn unfollowed<'a>(files: impl IntoIterator<Item = &'a FileRef>) -> Option<String> {
    let mut files = files.into_iter();
    let file = files.find(|file| imports_unknown(&file.path))?;
    Some(file.path.clone())
}

/// The directory part of a root-relative path, empty at the root.
pub(crate) fn dir_of(path: &str) -> &str {
    path.rfind('/').map_or("", |at| &path[..at])
}

/// Whether a file of this language has only the names it declares or imports,
/// so standing beside another file gives it none.
fn imports_by_name(path: &str) -> bool {
    matches!(
        Grammar::detect(path).base(),
        Grammar::Rust | Grammar::TypeScript | Grammar::JavaScript | Grammar::Python
    )
}

/// A throwaway repository and store for this module's unit tests.
#[cfg(test)]
pub(crate) mod fixture {
    use crate::index::{
        custody::IndexSourceRoot,
        extract::imports::Resolver,
        store::{BuildOptions, Reader, Store, StoreIdentity},
    };
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::atomic::{AtomicU32, Ordering},
    };

    pub type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    pub struct Repo {
        dir: PathBuf,
        pub root: IndexSourceRoot,
        pub store: Store,
        db: PathBuf,
        resolver: Resolver,
    }

    impl Repo {
        pub fn build(files: &[(&str, &str)]) -> crate::index::Result<Self> {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "se-atlas-query-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("repo"))?;
            for (path, text) in files {
                write(&dir.join("repo"), path, text)?;
            }
            let root = IndexSourceRoot::open(&dir.join("repo"))?;
            let db = dir.join("atlas.db");
            let (mut store, _) = Store::open(&db, &StoreIdentity::default())?;
            store.cold_build(&root, &BuildOptions::default())?;
            let resolver = Resolver::from_root(&root, files.iter().map(|(path, _)| *path));
            Ok(Self {
                dir,
                root,
                store,
                db,
                resolver,
            })
        }

        pub fn reader(&self) -> crate::index::Result<Reader> {
            Reader::open(&self.db)
        }

        /// Write a file and index it as the watcher would.
        pub fn edit(&mut self, path: &str, text: &str) -> crate::index::Result<()> {
            write(&self.dir.join("repo"), path, text)?;
            self.store
                .index_path(&self.root, &mut self.resolver, path)?;
            Ok(())
        }

        /// Delete every source file, keeping the store.
        pub fn delete_sources(&self) -> std::io::Result<()> {
            fs::remove_dir_all(self.dir.join("repo"))
        }
    }

    fn write(root: &Path, path: &str, text: &str) -> std::io::Result<()> {
        let path = root.join(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, text)
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}
