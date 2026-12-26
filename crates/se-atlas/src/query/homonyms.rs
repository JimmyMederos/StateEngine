//! Files that hold a target's name but bind it to another definition.
//!
//! Two unrelated `mergePath` functions share every index posting. A file that
//! imports one of them, or declares its own, does not use the other, so it is
//! never offered as a possible user of it. A test often carries the name of
//! what it tests, so a test file's own declaration says nothing of the kind.
use super::{
    TargetOf, WalkBounds, dir_of,
    made::{Judge, Verdict},
    matched_symbol_entries, symbol_importers_with_chains,
    target::symbol_scope,
};
use crate::index::{
    Result,
    extract::{SymbolKind, display_name, flags, reexport::ReexportSpec, rust::macros::CallArg},
    store::ReadSnapshot,
};
use crate::search::Budget;
use std::collections::{HashMap, HashSet};

/// Other definitions of one name whose importers are followed. Past it their
/// users stay possible users of the target: more to read, nothing lost.
const MAX_RIVALS: usize = 64;

struct Rival {
    file: i64,
    path: String,
}

/// The files among `holders` whose bare use of the name reaches a definition
/// outside `target`. Empty for a method, field or other member: a call through
/// a value (`store.save()`) says nothing about which definition it reaches.
pub(crate) fn bound_elsewhere(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    holders: &HashSet<i64>,
    budget: &Budget,
) -> Result<HashSet<i64>> {
    let mut bound = HashSet::new();
    let Some(symbol) = target.symbols().first() else {
        return Ok(bound);
    };
    for symbol in target.symbols() {
        if symbol_scope(snapshot, symbol)?.0 {
            return Ok(bound);
        }
    }
    let mut rivals = rivals(snapshot, target, &symbol.name)?;
    rivals.extend(aliases(snapshot, target, holders, &symbol.name)?);
    let mut postings = HashMap::from([(symbol.name.to_lowercase(), holders.clone())]);
    for rival in &rivals {
        if budget.expired() {
            return Ok(bound);
        }
        bound.insert(rival.file);
        let (importers, _) = symbol_importers_with_chains(
            snapshot,
            rival.file,
            &symbol.name,
            WalkBounds::new(Some(budget)),
        )?;
        for (importer, matches) in importers {
            if !matched_symbol_entries(snapshot, &mut postings, importer, &matches)?.is_empty() {
                bound.insert(importer);
            }
        }
    }
    bind_go_packages(snapshot, target, &rivals, holders, &mut bound)?;
    for file in target.files() {
        bound.remove(&file.id);
    }
    Ok(bound)
}

/// Whether `file` imports `name` by name, and never from a file that `gives`
/// the one asked about. That beats whatever an open import may bring, or a
/// path in its code to something beside it.
pub(crate) fn named_elsewhere(
    snapshot: &ReadSnapshot<'_>,
    file: i64,
    name: &str,
    gives: impl Fn(i64) -> bool,
) -> Result<bool> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT target_file, reexport, reexport_names FROM imp
         WHERE file=?1 AND instr(reexport_names, ?2) > 0",
    )?;
    let mut rows = select.query(rusqlite::params![file, name])?;
    let mut elsewhere = false;
    while let Some(row) = rows.next()? {
        let names: Option<String> = row.get(2)?;
        let spec = ReexportSpec::decode(row.get(1)?, names.as_deref());
        if spec.import_aliases.iter().any(|(_, local)| local == name) {
            if row.get::<_, Option<i64>>(0)?.is_some_and(&gives) {
                return Ok(false);
            }
            elsewhere = true;
        }
    }
    Ok(elsewhere)
}

/// Other files declaring `name` at their top level, those of the target's
/// language first, as they are who it is confused with. A Rust `impl` block names
/// a type declared elsewhere, and a C header declares what its source defines,
/// so neither is a definition of its own. Nor is a test, or anything in a test
/// file, unless the target itself is declared only in test files.
fn rivals(snapshot: &ReadSnapshot<'_>, target: &TargetOf, name: &str) -> Result<Vec<Rival>> {
    let defining = target.files();
    let own: HashSet<i64> = defining.iter().map(|file| file.id).collect();
    let among_tests = defining.iter().all(|file| file.flags & flags::TEST != 0);
    let lower = name.to_lowercase();
    let mut select = snapshot.connection().prepare_cached(
        "SELECT s.file, f.path, s.sig, s.accuracy FROM sym s
         JOIN vocab v ON v.id = s.name JOIN files f ON f.id = s.file
         WHERE v.tok=?1 AND s.parent IS NULL AND COALESCE(s.kind, 0) != ?2
           AND f.lang NOT IN ('c', 'cpp')
           AND (?3 OR (COALESCE(f.flags, 0) & ?4 = 0 AND COALESCE(s.kind, 0) != ?5))
         ORDER BY f.lang != ?7, f.path, s.line LIMIT ?6",
    )?;
    let limit = i64::try_from(MAX_RIVALS + own.len()).unwrap_or(i64::MAX);
    let rows = select.query_map(
        rusqlite::params![
            lower,
            SymbolKind::Impl.code(),
            among_tests,
            flags::TEST,
            SymbolKind::Test.code(),
            limit,
            defining.first().map(|file| &file.lang)
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        },
    )?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut judge = Judge::default();
    for row in rows {
        let (file, path, sig, accuracy) = row?;
        // A name merely passed to a macro is a use of it.
        if let Some(arg) = accuracy.and_then(CallArg::from_code)
            && !matches!(
                judge.verdict(
                    snapshot.connection(),
                    &path,
                    sig.as_deref().unwrap_or(""),
                    arg
                )?,
                Verdict::Declares { .. }
            )
        {
            continue;
        }
        if !own.contains(&file) && display_name(sig.as_deref(), &lower) == name && seen.insert(file)
        {
            out.push(Rival { file, path });
        }
    }
    Ok(out)
}

/// Files re-exporting some other symbol under `name`
/// (`export { y as name } from './def'`).
fn aliases(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    holders: &HashSet<i64>,
    name: &str,
) -> Result<Vec<Rival>> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT f.path, i.reexport_names FROM imp i JOIN files f ON f.id = i.file
         WHERE i.file=?1 AND i.reexport != 0 AND i.reexport_names IS NOT NULL",
    )?;
    let own: HashSet<i64> = target.files().into_iter().map(|file| file.id).collect();
    let mut files: Vec<i64> = holders.difference(&own).copied().collect();
    files.sort_unstable();
    let mut out = Vec::new();
    for file in files {
        let (mut renamed, mut kept) = (None, false);
        for row in select.query_map([file], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })? {
            let (path, names) = row?;
            for (source, alias) in ReexportSpec::decode(true, Some(&names)).bindings {
                if alias == name {
                    kept |= source == name;
                    renamed.get_or_insert(path.clone());
                }
            }
        }
        if let Some(path) = renamed.filter(|_| !kept)
            && out.len() < MAX_RIVALS
        {
            out.push(Rival { file, path });
        }
    }
    Ok(out)
}

/// A Go package shares its names without imports: every file beside a rival
/// uses the rival, unless the target is declared there too.
fn bind_go_packages(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    rivals: &[Rival],
    holders: &HashSet<i64>,
    bound: &mut HashSet<i64>,
) -> Result<()> {
    let own: HashSet<&str> = target.files().iter().map(|f| dir_of(&f.path)).collect();
    let packages: HashSet<&str> = rivals
        .iter()
        .filter(|rival| rival.path.ends_with(".go"))
        .map(|rival| dir_of(&rival.path))
        .filter(|dir| !own.contains(dir))
        .collect();
    if packages.is_empty() {
        return Ok(());
    }
    let mut path_of = snapshot
        .connection()
        .prepare_cached("SELECT path FROM files WHERE id=?1")?;
    for &file in holders {
        let path: String = path_of.query_row([file], |row| row.get(0))?;
        if path.ends_with(".go") && packages.contains(dir_of(&path)) {
            bound.insert(file);
        }
    }
    Ok(())
}
