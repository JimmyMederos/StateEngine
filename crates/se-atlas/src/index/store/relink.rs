//! Cross-file links an incremental batch leaves behind. One update resolves
//! its own imports against the files indexed so far, so a batch that creates
//! `b.rs` after `a.rs` (alphabetical order), or an atomic save that deletes
//! and recreates a file, leaves `imp.target_file` unresolved; a helper edit
//! leaves the covering edges of the tests that import it stale. Updates note
//! that work here and [`Store::relink`] settles it once the batch is written.
use super::{
    Store,
    incremental::{file_id, refresh_covers},
};
use crate::index::{
    IndexError, Result,
    extract::{
        ImportKind, ImportSpec, covers::name_candidates, flags, imports::Resolver, reexport,
    },
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::{BTreeMap, BTreeSet};

/// Link work noted by updates since the last [`Store::relink`].
#[derive(Debug, Default)]
pub(super) struct Relink {
    /// Paths created since the last relink: unresolved imports and
    /// name-convention tests may now name them.
    pub created: BTreeSet<String>,
    /// A file was removed: imports that named it may resolve elsewhere.
    pub removed: bool,
    /// Files whose import edges changed: tests importing them (as a shared
    /// helper) recompute their covering edges, as do they themselves.
    pub changed: BTreeSet<i64>,
}

impl Relink {
    fn is_empty(&self) -> bool {
        self.created.is_empty() && !self.removed && self.changed.is_empty()
    }
}

impl Store {
    /// Re-resolve imports and recompute covering edges that depend on files
    /// written since the last call, against the full indexed set in
    /// `resolver`. Idle when no update noted any work; on an error the work
    /// stays noted, so the next call retries it. It commits in its own
    /// transaction after the batch's writes and does not bump `generation`.
    pub fn relink(&mut self, resolver: &Resolver) -> Result<()> {
        let current_digest = resolver.manifest_digest();
        let persisted: Option<Vec<u8>> = self
            .connection()
            .query_row(
                "SELECT manifest_digest FROM meta WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let manifests_changed = persisted.as_deref() != Some(current_digest.as_slice());
        if self.relink.is_empty() && !manifests_changed {
            return Ok(());
        }
        let work = std::mem::take(&mut self.relink);
        let settled = settle(
            self.connection_mut(),
            resolver,
            &work,
            manifests_changed,
            &current_digest,
        );
        if settled.is_err() {
            self.relink = work;
        }
        settled
    }
}

fn settle(
    conn: &mut Connection,
    resolver: &Resolver,
    work: &Relink,
    manifests_changed: bool,
    manifest_digest: &[u8; 32],
) -> Result<()> {
    let tx = conn.transaction()?;
    let mut changed = work.changed.clone();
    if !work.created.is_empty() || work.removed || manifests_changed {
        changed.extend(reresolve(&tx, resolver)?);
    }
    let test_flag = i64::from(flags::TEST);
    let mut tests = changed.clone();
    let mut helped = tx.prepare_cached(
        "SELECT DISTINCT i.file FROM imp i JOIN files f ON f.id = i.file
         WHERE i.target_file=?1 AND f.flags & ?2 != 0",
    )?;
    for file in &changed {
        for test in helped.query_map(params![file, test_flag], |row| row.get(0))? {
            tests.insert(test?);
        }
    }
    drop(helped);
    if !work.created.is_empty() {
        let mut select = tx.prepare_cached("SELECT id, path FROM files WHERE flags & ?1 != 0")?;
        let rows = select.query_map([test_flag], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (test, path) = row?;
            if name_candidates(&path)
                .iter()
                .any(|candidate| work.created.contains(candidate))
            {
                tests.insert(test);
            }
        }
    }
    for test in tests {
        refresh_covers(&tx, test)?;
    }
    if manifests_changed {
        tx.execute(
            "UPDATE meta SET manifest_digest=?1 WHERE singleton=1",
            [&manifest_digest[..]],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Resolve every import again against the full set; returns the importing
/// files whose targets moved.
fn reresolve(tx: &Transaction<'_>, resolver: &Resolver) -> Result<BTreeSet<i64>> {
    let mut select = tx.prepare_cached(
        "SELECT i.file, f.path, i.spelling, i.kind, i.reexport, i.reexport_names, i.target_file
         FROM imp i JOIN files f ON f.id = i.file",
    )?;
    type Group = (String, i64, bool, Option<String>, BTreeSet<i64>);
    let mut grouped: BTreeMap<(i64, String), Group> = BTreeMap::new();
    for row in select.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, bool>(4)?,
            row.get::<_, Option<String>>(5)?,
            row.get::<_, Option<i64>>(6)?,
        ))
    })? {
        let (file, path, spelling, kind, re, names, target) = row?;
        let entry = grouped
            .entry((file, spelling))
            .or_insert_with(|| (path, kind, re, names.clone(), BTreeSet::new()));
        if let Some(id) = target {
            entry.4.insert(id);
        }
        reexport::merge_encoded(&mut entry.2, &mut entry.3, re, names);
    }
    drop(select);
    // A module that a package has only now was no import of its own before.
    let mut fresh = Vec::new();
    for ((file, spelling), (path, _, re, names, _)) in &grouped {
        let import = ImportSpec {
            spelling: spelling.clone(),
            kind: ImportKind::Import,
            reexport: *re,
            reexport_spec: reexport::ReexportSpec::decode(*re, names.as_deref()),
        };
        fresh.extend(resolver.modules(path, &import).into_iter().map(|module| {
            let names = module.reexport_spec.encode();
            let group = (
                path.clone(),
                module.kind as i64,
                false,
                names,
                BTreeSet::new(),
            );
            ((*file, module.spelling), group)
        }));
    }
    for (key, group) in fresh {
        grouped.entry(key).or_insert(group);
    }
    let mut delete = tx.prepare_cached("DELETE FROM imp WHERE file=?1 AND spelling=?2")?;
    let mut insert = tx.prepare_cached(
        "INSERT OR IGNORE INTO imp(file, spelling, target_file, kind, reexport, reexport_names)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    let mut moved = BTreeSet::new();
    for ((file, spelling), (path, kind_code, re, reexport_names, before)) in grouped {
        let kind = ImportKind::from_code(kind_code)
            .ok_or(IndexError::Corrupt("imp.kind is not an import kind"))?;
        let spec = ImportSpec {
            spelling,
            kind,
            reexport: re,
            reexport_spec: reexport::ReexportSpec::decode(re, reexport_names.as_deref()),
        };
        let mut after = BTreeSet::new();
        for target in resolver.resolve_all(&path, &spec) {
            if let Some(id) = file_id(tx, &target)? {
                after.insert(id);
            }
        }
        if after != before {
            delete.execute(params![file, spec.spelling])?;
            if after.is_empty() {
                insert.execute(params![
                    file,
                    spec.spelling,
                    None::<i64>,
                    kind_code,
                    re,
                    reexport_names
                ])?;
            } else {
                for target in after {
                    insert.execute(params![
                        file,
                        spec.spelling,
                        Some(target),
                        kind_code,
                        re,
                        reexport_names
                    ])?;
                }
            }
            moved.insert(file);
        }
    }
    Ok(moved)
}
