//! The imports that mean the file a name was lost from. When that file is gone
//! the index links them to nothing, so each is resolved as if it were there.
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::{Grammar, ImportKind, ImportSpec, imports::Resolver, reexport::ReexportSpec},
    store::Reader,
};
use crate::query::{leftovers::module_of, names::NameDelta, target::file_by_path};
use std::collections::{BTreeSet, HashMap};

/// Every import of one file that lost names.
#[derive(Default)]
pub struct OldImports {
    pub(super) path: String,
    /// The file itself, while it is there.
    pub(super) home: Option<i64>,
    /// By the importing file, with its path.
    pub(super) files: HashMap<i64, (String, Vec<ImportSpec>)>,
}

impl OldImports {
    pub(super) fn read(reader: &Reader, root: &IndexSourceRoot, path: &str) -> Result<Self> {
        let snapshot = reader.snapshot()?;
        let connection = snapshot.connection();
        let home = file_by_path(&snapshot, path)?.map(|file| file.id);
        let mut out = Self {
            path: path.to_owned(),
            home,
            files: HashMap::new(),
        };
        let mut resolver = None;
        if home.is_none() {
            let mut select = connection.prepare_cached("SELECT path FROM files")?;
            let paths = select.query_map([], |row| row.get(0))?;
            let paths = paths.collect::<rusqlite::Result<Vec<String>>>()?;
            let found =
                resolver.insert(Resolver::from_root(root, paths.iter().map(String::as_str)));
            found.insert(path);
        }
        let mut select = connection.prepare_cached(
            "SELECT i.file, f.path, i.spelling, i.kind, i.reexport, i.reexport_names, t.path
             FROM imp i JOIN files f ON f.id = i.file LEFT JOIN files t ON t.id = i.target_file
             WHERE i.target_file = ?1 OR ?1 IS NULL",
        )?;
        let mut rows = select.query([home])?;
        while let Some(row) = rows.next()? {
            let (from, names): (String, Option<String>) = (row.get(1)?, row.get(5)?);
            let (reexport, now): (bool, Option<String>) = (row.get(4)?, row.get(6)?);
            let import = ImportSpec {
                spelling: row.get(2)?,
                kind: ImportKind::from_code(row.get(3)?).unwrap_or(ImportKind::Import),
                reexport,
                reexport_spec: ReexportSpec::decode(reexport, names.as_deref()),
            };
            // Another file may answer now. A Rust path is linked to the module
            // above one that is gone, and a Go one to the rest of its package.
            let missing = now.is_none_or(|now| match Grammar::detect(&from) {
                Grammar::Rust => module_of(&now) != module_of(path),
                other => other == Grammar::Go,
            });
            let meant = resolver.as_ref().is_none_or(|resolver| {
                missing
                    && resolver
                        .resolve_all(&from, &import)
                        .iter()
                        .any(|to| to == path)
            });
            if meant {
                let known = out.files.entry(row.get(0)?);
                known.or_insert((from, Vec::new())).1.push(import);
            }
        }
        Ok(out)
    }

    /// Whether `spelling` in the file `from` means the old file, now gone.
    pub(super) fn meant(&self, from: i64, spelling: &str) -> bool {
        let imports = self.files.get(&from).filter(|_| self.home.is_none());
        imports.is_some_and(|(_, all)| all.iter().any(|one| one.spelling == spelling))
    }

    /// The files whose import of the old one, now gone, may take the lost
    /// name: all but those that name only others. A Go package outlives a file.
    pub(super) fn importers(&self, delta: &NameDelta) -> BTreeSet<&str> {
        let lost = delta.container.as_ref().unwrap_or(&delta.name);
        let takes = |import: &ImportSpec| {
            let spec = &import.reexport_spec;
            let mut names = spec.import_aliases.iter().chain(&spec.bindings).peekable();
            let open = spec.import_defaults.len() + spec.import_namespaces.len() > 0
                || spec.wildcard
                || spec.import_wildcard;
            open || names.peek().is_none() || names.any(|(of, _)| of == lost || of == "default")
        };
        let gone = self
            .files
            .values()
            .filter(|_| self.home.is_none() && !delta.private);
        gone.filter(|(path, all)| !path.ends_with(".go") && all.iter().any(takes))
            .map(|(path, _)| path.as_str())
            .collect()
    }
}
