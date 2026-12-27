//! Cross-file links an incremental batch leaves behind. When manifests have
//! not changed, re-resolution is scoped to edges affected by created, removed,
//! or modified files instead of scanning the full import graph.
use super::{
    Store,
    incremental::{file_id, refresh_covers},
    write::write_imp_targets,
};
use crate::index::{
    IndexError, Result,
    extract::{
        ImportKind, ImportSpec, covers::name_candidates, flags, imports::Resolver, manifests,
        reexport,
    },
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::{BTreeMap, BTreeSet};

const SCOPED_TOUCH_LIMIT: usize = 64;
const IMP_COLS: &str = "SELECT i.file, f.path, i.spelling, i.kind, i.reexport, i.reexport_names, \
     i.target_file FROM imp i JOIN files f ON f.id = i.file";

#[derive(Debug, Default)]
pub(super) struct Relink {
    pub created: BTreeSet<String>,
    pub removed: BTreeSet<String>,
    pub full: bool,
    pub changed: BTreeSet<i64>,
}

impl Relink {
    fn is_empty(&self) -> bool {
        self.created.is_empty() && self.removed.is_empty() && !self.full && self.changed.is_empty()
    }
}

impl Store {
    pub fn relink(&mut self, resolver: &Resolver) -> Result<()> {
        let current_digest = resolver.manifest_digest();
        let persisted: Option<Vec<u8>> = self
            .connection()
            .query_row(
                "SELECT manifest_digest FROM meta WHERE singleton=1",
                [],
                |r| r.get(0),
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
    if manifests_changed || work.full || !work.created.is_empty() || !work.removed.is_empty() {
        let full = manifests_changed
            || work.full
            || work.created.len() + work.removed.len() > SCOPED_TOUCH_LIMIT
            || work
                .created
                .iter()
                .chain(&work.removed)
                .any(|p| requires_full(p));
        changed.extend(apply_reresolve(&tx, resolver, load_imp(&tx, work, full)?)?);
    }
    let test_flag = i64::from(flags::TEST);
    let mut tests = changed.clone();
    let mut helped = tx.prepare_cached(
        "SELECT DISTINCT i.file FROM imp i JOIN files f ON f.id = i.file
         WHERE i.target_file=?1 AND f.flags & ?2 != 0",
    )?;
    for file in &changed {
        for test in helped.query_map(params![file, test_flag], |r| r.get(0))? {
            tests.insert(test?);
        }
    }
    drop(helped);
    if !work.created.is_empty() {
        let mut sel = tx.prepare_cached("SELECT id, path FROM files WHERE flags & ?1 != 0")?;
        for row in sel.query_map([test_flag], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })? {
            let (test, path) = row?;
            if name_candidates(&path)
                .iter()
                .any(|c| work.created.contains(c))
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

fn requires_full(path: &str) -> bool {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    manifests::is_manifest(path)
        || leaf.ends_with(".json")
        || matches!(leaf, "pnpm-workspace.yaml" | "__init__.py")
        || path == "src/lib.rs"
        || path.ends_with("/src/lib.rs")
}

fn is_direct(path: &str) -> bool {
    path.ends_with(".rs") || path.ends_with(".go") || path.ends_with(".zig")
}

type Grouped = BTreeMap<(i64, String), (String, i64, bool, Option<String>, BTreeSet<i64>)>;

fn collect_rows(mut rows: rusqlite::Rows<'_>, grouped: &mut Grouped) -> Result<()> {
    while let Some(r) = rows.next()? {
        let (file, path, sp, kind, re, names, target) = (
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<i64>>(6)?,
        );
        let e = grouped
            .entry((file, sp))
            .or_insert_with(|| (path, kind, re, names.clone(), BTreeSet::new()));
        e.4.extend(target);
        reexport::merge_encoded(&mut e.2, &mut e.3, re, names);
    }
    Ok(())
}

fn load_imp(tx: &Transaction<'_>, work: &Relink, full: bool) -> Result<Grouped> {
    let mut grouped = Grouped::new();
    if full {
        collect_rows(tx.prepare_cached(IMP_COLS)?.query([])?, &mut grouped)?;
        return Ok(grouped);
    }
    let mut files = work.changed.clone();
    let new_paths: Vec<&str> = work
        .created
        .difference(&work.removed)
        .map(String::as_str)
        .collect();
    let removed_indirect = work
        .removed
        .difference(&work.created)
        .any(|p| !is_direct(p));
    if !new_paths.is_empty() {
        let mut by_target =
            tx.prepare_cached("SELECT DISTINCT file FROM imp WHERE target_file=?1")?;
        for target in affected_targets(tx, &new_paths)? {
            for f in by_target.query_map([target], |r| r.get::<_, i64>(0))? {
                files.insert(f?);
            }
        }
    }
    let mut by_file = tx.prepare_cached(&format!("{IMP_COLS} WHERE i.file=?1"))?;
    for file in files {
        collect_rows(by_file.query([file])?, &mut grouped)?;
    }
    if !new_paths.is_empty() || removed_indirect {
        collect_rows(
            tx.prepare_cached(&format!("{IMP_COLS} WHERE i.target_file IS NULL"))?
                .query([])?,
            &mut grouped,
        )?;
    }
    Ok(grouped)
}

fn affected_targets(tx: &Transaction<'_>, paths: &[&str]) -> Result<BTreeSet<i64>> {
    let mut targets = BTreeSet::new();
    let mut in_dir = tx.prepare_cached(
        "SELECT id FROM files WHERE (?1 = '' AND instr(path, '/') = 0)
         OR (?1 != '' AND path > ?1 || '/' AND path < ?1 || '0'
             AND instr(substr(path, length(?1) + 2), '/') = 0)",
    )?;
    let (mut stems, mut dirs) = (BTreeSet::new(), BTreeSet::new());
    for &path in paths {
        let (dir, leaf) = path.rsplit_once('/').unwrap_or(("", path));
        for id in in_dir.query_map([dir], |r| r.get(0))? {
            targets.insert(id?);
        }
        if path.ends_with(".rs") {
            let mut probe = |c: &str| -> Result<()> {
                targets.extend(file_id(tx, c)?);
                Ok(())
            };
            if let Some((base, _)) = path.rsplit_once('.') {
                probe(&format!("{base}/mod.rs"))?;
            }
            let mut cur = path;
            while let Some((p, _)) = cur.rsplit_once('/') {
                for s in [".rs", "/mod.rs", "/lib.rs", "/main.rs"] {
                    probe(&format!("{p}{s}"))?;
                }
                cur = p;
            }
            for r in ["lib.rs", "main.rs", "mod.rs", "src/lib.rs", "src/main.rs"] {
                probe(r)?;
            }
        } else if !is_direct(path) {
            stems.insert(leaf.split('.').next().unwrap_or(leaf).to_ascii_lowercase());
            let mut cur = path;
            while let Some((p, _)) = cur.rsplit_once('/') {
                dirs.insert(p.to_owned());
                if let Some(seg) = p.rsplit('/').next().filter(|s| !s.is_empty()) {
                    stems.insert(seg.to_ascii_lowercase());
                }
                cur = p;
            }
        }
    }
    drop(in_dir);
    if !stems.is_empty() {
        let mut all = tx.prepare_cached("SELECT id, path FROM files")?;
        for row in all.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))? {
            let (id, fp) = row?;
            let (fd, fl) = fp.rsplit_once('/').unwrap_or(("", fp.as_str()));
            let fs = fl.split('.').next().unwrap_or(fl).to_ascii_lowercase();
            let hit = stems.contains(&fs)
                || dirs.contains(fd)
                || fd
                    .rsplit('/')
                    .next()
                    .is_some_and(|p| stems.contains(&p.to_ascii_lowercase()));
            if hit {
                targets.insert(id);
            }
        }
    }
    Ok(targets)
}

fn apply_reresolve(
    tx: &Transaction<'_>,
    resolver: &Resolver,
    mut grouped: Grouped,
) -> Result<BTreeSet<i64>> {
    let mut fresh = Vec::new();
    for ((file, sp), (path, _, re, names, _)) in &grouped {
        let imp = ImportSpec {
            spelling: sp.clone(),
            kind: ImportKind::Import,
            reexport: *re,
            reexport_spec: reexport::ReexportSpec::decode(*re, names.as_deref()),
        };
        for m in resolver.modules(path, &imp) {
            let group = (
                path.clone(),
                m.kind as i64,
                false,
                m.reexport_spec.encode(),
                BTreeSet::new(),
            );
            fresh.push(((*file, m.spelling), group));
        }
    }
    for (k, g) in fresh {
        grouped.entry(k).or_insert(g);
    }
    let mut delete = tx.prepare_cached("DELETE FROM imp WHERE file=?1 AND spelling=?2")?;
    let mut insert = tx.prepare_cached(
        "INSERT OR IGNORE INTO imp(file, spelling, target_file, kind, reexport, reexport_names)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    let mut moved = BTreeSet::new();
    for ((file, spelling), (path, kind_code, re, names, before)) in grouped {
        let kind = ImportKind::from_code(kind_code)
            .ok_or(IndexError::Corrupt("imp.kind is not an import kind"))?;
        let spec = ImportSpec {
            spelling,
            kind,
            reexport: re,
            reexport_spec: reexport::ReexportSpec::decode(re, names.as_deref()),
        };
        let mut after = BTreeSet::new();
        for target in resolver.resolve_all(&path, &spec) {
            after.extend(file_id(tx, &target)?);
        }
        if after != before {
            delete.execute(params![file, spec.spelling])?;
            let ids: Vec<i64> = after.into_iter().collect();
            write_imp_targets(
                &mut insert,
                file,
                &spec.spelling,
                &ids,
                kind_code,
                re,
                names.as_deref(),
            )?;
            moved.insert(file);
        }
    }
    Ok(moved)
}
