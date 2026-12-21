//! Verified Go same-package sibling and test discovery for `query::impact`.
use super::{
    dir_of,
    impact::{ImpactIncomplete, Postings},
    target::{FileRef, file_symbols},
};
use crate::index::{
    Result,
    custody::{GuardedRead, IndexSourceRoot},
    extract::{Grammar, find_word, find_words, flags, lex},
    store::ReadSnapshot,
};
use crate::search::Budget;
use std::collections::{HashMap, HashSet};

/// Extract the Go `package <name>` identifier from comment/string-masked Go source.
pub(crate) fn package_name(masked: &str) -> Option<&str> {
    let trimmed = masked.trim_start();
    let rest = trimmed.strip_prefix("package")?;
    let first = rest.as_bytes().first().copied()?;
    if !first.is_ascii_whitespace() {
        return None;
    }
    let after = rest.trim_start();
    let end = after
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(after.len());
    let name = &after[..end];
    (!name.is_empty()).then_some(name)
}

pub(crate) fn read_source(
    root: &IndexSourceRoot,
    path: &str,
    incomplete: &mut ImpactIncomplete,
) -> Option<(String, String)> {
    match root.read_guarded_file(path) {
        Ok(GuardedRead::Source(file)) => {
            if file.prefix_only {
                incomplete.partial_source = true;
            }
            let raw = String::from_utf8_lossy(&file.bytes).into_owned();
            let masked = lex::mask_for(Grammar::Go, &raw);
            Some((raw, masked))
        }
        _ => {
            incomplete.unreadable_source = true;
            None
        }
    }
}

pub(crate) fn read_masked(
    root: &IndexSourceRoot,
    path: &str,
    incomplete: &mut ImpactIncomplete,
) -> Option<String> {
    read_source(root, path, incomplete).map(|(_, masked)| masked)
}

/// How a Go file binds an imported package locally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GoImportBinding {
    /// Named qualifier (`demo.TargetFn` or `alias.TargetFn`).
    Named(String),
    /// Dot import (`import . "pkg"`): unqualified `TargetFn` is in scope.
    Dot,
    /// Blank import (`import _ "pkg"`): side-effects only.
    Blank,
}

pub(crate) fn resolved_import_spellings(
    snapshot: &ReadSnapshot<'_>,
    file_id: i64,
    target_id: i64,
) -> Result<Vec<String>> {
    let mut select = snapshot
        .connection()
        .prepare_cached("SELECT spelling FROM imp WHERE file=?1 AND target_file=?2")?;
    let rows = select.query_map(rusqlite::params![file_id, target_id], |row| row.get(0))?;
    rows.collect::<rusqlite::Result<Vec<String>>>()
        .map_err(Into::into)
}

fn is_go_ident(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_alphabetic() || first == '_') && chars.all(|c| c.is_alphanumeric() || c == '_')
}

fn default_pkg_segment(import_path: &str) -> Option<&str> {
    let mut parts = import_path.trim_end_matches('/').rsplit('/');
    let last = parts.next().filter(|s| !s.is_empty())?;
    let is_major_version = last
        .strip_prefix('v')
        .and_then(|d| d.parse::<u32>().ok())
        .is_some_and(|n| n >= 2);
    if is_major_version && let Some(prev) = parts.next().filter(|s| !s.is_empty()) {
        return Some(prev);
    }
    Some(last)
}

fn parse_go_import_spec<'a>(
    raw: &'a str,
    masked: &'a str,
    start: usize,
    end: usize,
) -> Option<(&'a str, &'a str)> {
    let seg = masked.get(start..end)?;
    let rel_open = seg.find(['"', '`'])?;
    let open = start + rel_open;
    let quote = *masked.as_bytes().get(open)?;
    let rel_close = masked.get(open + 1..end)?.find(quote as char)?;
    let close = open + 1 + rel_close;
    let import_path = raw.get(open + 1..close)?;
    let prefix = masked.get(start..open)?.trim();
    Some((prefix, import_path))
}

fn parse_go_import_entries<'a>(raw: &'a str, masked: &'a str) -> Vec<(&'a str, &'a str)> {
    let bytes = masked.as_bytes();
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut entries = Vec::new();
    for (at, _) in masked.match_indices("import") {
        let before_ok = at.checked_sub(1).is_none_or(|p| !ident(bytes[p]));
        let after_ok = bytes.get(at + 6).is_none_or(|&b| !ident(b));
        if !before_ok || !after_ok {
            continue;
        }
        let rest = masked[at + 6..].trim_start();
        let start = masked.len() - rest.len();
        if rest.starts_with('(') {
            let body_start = start + 1;
            let end = masked[body_start..]
                .find(')')
                .map_or(masked.len(), |c| body_start + c);
            let mut seg_start = body_start;
            for (rel, b) in masked.as_bytes()[body_start..end].iter().enumerate() {
                if matches!(b, b'\n' | b';') {
                    let seg_end = body_start + rel;
                    if let Some(spec) = parse_go_import_spec(raw, masked, seg_start, seg_end) {
                        entries.push(spec);
                    }
                    seg_start = seg_end + 1;
                }
            }
            if let Some(spec) = parse_go_import_spec(raw, masked, seg_start, end) {
                entries.push(spec);
            }
        } else {
            let end = masked[start..]
                .find(['\n', ';'])
                .map_or(masked.len(), |c| start + c);
            if let Some(spec) = parse_go_import_spec(raw, masked, start, end) {
                entries.push(spec);
            }
        }
    }
    entries
}

/// Local Go import bindings for `spellings` (or fallback `target_pkg` when unresolved).
pub(crate) fn import_bindings(
    raw: &str,
    masked: &str,
    spellings: &[String],
    target_pkg: Option<&str>,
) -> Vec<GoImportBinding> {
    let mut out = Vec::new();
    for (prefix, import_path) in parse_go_import_entries(raw, masked) {
        let matched = if !spellings.is_empty() {
            spellings.iter().any(|s| s == import_path)
        } else {
            target_pkg.is_some_and(|pkg| default_pkg_segment(import_path) == Some(pkg))
        };
        if !matched {
            continue;
        }
        let binding = if prefix == "." {
            Some(GoImportBinding::Dot)
        } else if prefix == "_" {
            Some(GoImportBinding::Blank)
        } else if prefix.is_empty() {
            target_pkg
                .or_else(|| default_pkg_segment(import_path))
                .map(|pkg| GoImportBinding::Named(pkg.to_owned()))
        } else if is_go_ident(prefix) {
            Some(GoImportBinding::Named(prefix.to_owned()))
        } else {
            None
        };
        if let Some(b) = binding
            && !out.contains(&b)
        {
            out.push(b);
        }
    }
    out
}

/// True when `masked` references `name` through one of `bindings` (`<qual>.name`
/// for named/default imports, or unqualified `name` for dot-imports).
pub(crate) fn uses_qualified_symbol(
    masked: &str,
    bindings: &[GoImportBinding],
    name: &str,
) -> bool {
    if bindings.is_empty() {
        return false;
    }
    let allow_dot = bindings.iter().any(|b| matches!(b, GoImportBinding::Dot));
    for (start, _) in find_words(masked, name, true) {
        let before = masked[..start].trim_end();
        if let Some(before_dot) = before.strip_suffix('.').filter(|p| !p.ends_with('.')) {
            let before_dot = before_dot.trim_end();
            let qual_start = before_dot
                .char_indices()
                .rev()
                .find(|(_, c)| !(c.is_alphanumeric() || *c == '_'))
                .map_or(0, |(i, c)| i + c.len_utf8());
            let qual = &before_dot[qual_start..];
            let before_qual = before_dot[..qual_start].trim_end();
            if !qual.is_empty()
                && !before_qual.ends_with('.')
                && bindings
                    .iter()
                    .any(|b| matches!(b, GoImportBinding::Named(n) if n == qual))
            {
                return true;
            }
        } else if allow_dot {
            return true;
        }
    }
    false
}

pub(crate) struct SiblingQuery<'a> {
    pub snapshot: &'a ReadSnapshot<'a>,
    pub root: Option<&'a IndexSourceRoot>,
    pub files: &'a [FileRef],
    pub symbol_name: Option<&'a str>,
    pub postings: &'a Postings,
    pub seen: &'a HashSet<i64>,
    pub budget: &'a Budget,
}

fn dir_go_candidates(
    query: &SiblingQuery<'_>,
    dirs: &HashSet<&str>,
    deadline_reached: &mut bool,
) -> Result<Vec<(i64, String)>> {
    let mut candidates = Vec::new();
    let mut in_root = query.snapshot.connection().prepare_cached(
        r"SELECT id, path FROM files
         WHERE instr(path, '/') = 0 AND path LIKE '%.go' AND path NOT LIKE '%\_test.go' ESCAPE '\'",
    )?;
    let mut in_dir = query.snapshot.connection().prepare_cached(
        r"SELECT id, path FROM files
         WHERE path > ?1 AND path < ?2 AND path LIKE '%.go' AND path NOT LIKE '%\_test.go' ESCAPE '\'",
    )?;
    for &dir in dirs {
        if query.budget.expired() {
            *deadline_reached = true;
            return Ok(Vec::new());
        }
        let rows: Vec<(i64, String)> = if dir.is_empty() {
            in_root
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        } else {
            let (low, high) = (format!("{dir}/"), format!("{dir}0"));
            in_dir
                .query_map(rusqlite::params![low, high], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<rusqlite::Result<_>>()?
        };
        for (id, path) in rows {
            if query.seen.contains(&id) || dir_of(&path) != dir || path.ends_with("_test.go") {
                continue;
            }
            if query.symbol_name.is_some()
                && !query.postings.direct.contains(&id)
                && !query.postings.chain.contains(&id)
            {
                continue;
            }
            candidates.push((id, path));
        }
    }
    Ok(candidates)
}

/// Verified same-package non-test Go sibling callers of `query.files`.
/// Returns `(defining_file_id, sibling_file_id)` pairs.
pub(crate) fn same_package_siblings(
    query: &SiblingQuery<'_>,
    incomplete: &mut ImpactIncomplete,
    deadline_reached: &mut bool,
) -> Result<Vec<(i64, i64)>> {
    let defining_go: Vec<&FileRef> = query
        .files
        .iter()
        .filter(|f| f.path.ends_with(".go") && !f.path.ends_with("_test.go"))
        .collect();
    if defining_go.is_empty() {
        return Ok(Vec::new());
    }
    let defining_dirs: HashSet<&str> = defining_go.iter().map(|f| dir_of(&f.path)).collect();
    let candidates = dir_go_candidates(query, &defining_dirs, deadline_reached)?;
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let Some(root) = query.root else {
        incomplete.unreadable_source = true;
        return Ok(Vec::new());
    };
    let mut dir_defs: HashMap<&str, Vec<(i64, String)>> = HashMap::new();
    for file in defining_go {
        if query.budget.expired() {
            *deadline_reached = true;
            return Ok(Vec::new());
        }
        if let Some(masked) = read_masked(root, &file.path, incomplete)
            && let Some(pkg) = package_name(&masked)
        {
            dir_defs
                .entry(dir_of(&file.path))
                .or_default()
                .push((file.id, pkg.to_owned()));
        }
    }
    let mut out = Vec::new();
    for (id, path) in candidates {
        if query.budget.expired() {
            *deadline_reached = true;
            break;
        }
        let Some(defs) = dir_defs.get(dir_of(&path)) else {
            continue;
        };
        let Some(masked) = read_masked(root, &path, incomplete) else {
            continue;
        };
        let Some(sib_pkg) = package_name(&masked) else {
            continue;
        };
        if let Some(def_id) = defs.iter().find_map(|(def_id, pkg)| {
            if pkg != sib_pkg {
                return None;
            }
            let code_hit = match query.symbol_name {
                None => true,
                Some(sym) => std::iter::once(sym)
                    .chain(query.postings.extra_names_for(*def_id))
                    .any(|name| find_word(&masked, name).is_some()),
            };
            code_hit.then_some(*def_id)
        }) {
            out.push((def_id, id));
        }
    }
    Ok(out)
}

pub(crate) fn tests_in_dirs(
    snapshot: &ReadSnapshot<'_>,
    dirs: &HashSet<&str>,
    defining_ids: &HashSet<i64>,
    seen: &HashSet<i64>,
    budget: &Budget,
    deadline_reached: &mut bool,
) -> Result<Vec<(i64, String)>> {
    let test_flag = i64::from(flags::TEST);
    let mut all_tests = snapshot
        .connection()
        .prepare_cached("SELECT id, path FROM files WHERE flags & ?1 != 0")?;
    let mut candidates = Vec::new();
    for row in all_tests.query_map([test_flag], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })? {
        if budget.expired() {
            *deadline_reached = true;
            return Ok(Vec::new());
        }
        let (id, path) = row?;
        if defining_ids.contains(&id) || seen.contains(&id) {
            continue;
        }
        if path.ends_with("_test.go") && dirs.contains(dir_of(&path)) {
            candidates.push((id, path));
        }
    }
    Ok(candidates)
}

pub(crate) struct CallerTestQuery<'a> {
    pub snapshot: &'a ReadSnapshot<'a>,
    pub root: Option<&'a IndexSourceRoot>,
    pub defining_files: &'a [FileRef],
    pub symbol_name: Option<&'a str>,
    pub callers: &'a [i64],
    pub seen: &'a HashSet<i64>,
    pub budget: &'a Budget,
}

fn load_go_callers(
    snapshot: &ReadSnapshot<'_>,
    callers: &[i64],
    budget: &Budget,
    deadline_reached: &mut bool,
) -> Result<Vec<(i64, String)>> {
    let mut path_of = snapshot
        .connection()
        .prepare_cached("SELECT path FROM files WHERE id=?1")?;
    let mut go_callers = Vec::new();
    for &caller_id in callers {
        if budget.expired() {
            *deadline_reached = true;
            return Ok(Vec::new());
        }
        let path: String = path_of.query_row([caller_id], |row| row.get(0))?;
        if path.ends_with(".go") && !path.ends_with("_test.go") {
            go_callers.push((caller_id, path));
        }
    }
    Ok(go_callers)
}

pub(crate) fn is_go_exported(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_uppercase)
}

pub(crate) struct GoTestSource<'a> {
    pub id: i64,
    pub pkg: &'a str,
    pub raw: &'a str,
    pub masked: &'a str,
}

/// Match `test` against one candidate `(def_id, pkg)` in the same directory.
pub(crate) fn same_dir_test_matches<'n>(
    snapshot: &ReadSnapshot<'_>,
    test: &GoTestSource<'_>,
    def_id: i64,
    pkg: &str,
    mut names: impl Iterator<Item = &'n str>,
    symbol_mode: bool,
) -> Result<bool> {
    let same_pkg = pkg == test.pkg;
    let ext_pkg = !same_pkg
        && test
            .pkg
            .strip_suffix("_test")
            .is_some_and(|base| base == pkg);
    if !same_pkg && !ext_pkg {
        return Ok(false);
    }
    if !symbol_mode {
        return Ok(same_pkg);
    }
    if ext_pkg {
        let spellings = resolved_import_spellings(snapshot, test.id, def_id)?;
        let bindings = import_bindings(test.raw, test.masked, &spellings, Some(pkg));
        return Ok(names.any(|name| {
            is_go_exported(name) && uses_qualified_symbol(test.masked, &bindings, name)
        }));
    }
    Ok(names.any(|name| find_word(test.masked, name).is_some()))
}

fn match_caller_entry(
    snapshot: &ReadSnapshot<'_>,
    test: &GoTestSource<'_>,
    entries: &[(i64, String)],
    symbol_name: Option<&str>,
    sym_cache: &mut HashMap<i64, Vec<String>>,
) -> Result<Option<i64>> {
    for (caller_id, pkg) in entries {
        let same_pkg = pkg == test.pkg;
        let ext_pkg = !same_pkg
            && test
                .pkg
                .strip_suffix("_test")
                .is_some_and(|base| base == pkg);
        if !same_pkg && !ext_pkg {
            continue;
        }
        let syms = match sym_cache.entry(*caller_id) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(slot) => {
                let names = file_symbols(snapshot, *caller_id)?
                    .into_iter()
                    .map(|s| s.name)
                    .collect();
                slot.insert(names)
            }
        };
        let caller_hit = same_dir_test_matches(
            snapshot,
            test,
            *caller_id,
            pkg,
            syms.iter().map(String::as_str),
            true,
        )?;
        let target_hit =
            same_pkg && symbol_name.is_some_and(|sym| find_word(test.masked, sym).is_some());
        if caller_hit || target_hit {
            return Ok(Some(*caller_id));
        }
    }
    Ok(None)
}

/// Verified same-package `_test.go` hits for transitive Go callers.
/// Returns `(caller_id, test_id, test_path)` triples.
pub(crate) fn caller_tests(
    query: &CallerTestQuery<'_>,
    incomplete: &mut ImpactIncomplete,
    deadline_reached: &mut bool,
) -> Result<Vec<(i64, i64, String)>> {
    if query.callers.is_empty() {
        return Ok(Vec::new());
    }
    let go_callers = load_go_callers(
        query.snapshot,
        query.callers,
        query.budget,
        deadline_reached,
    )?;
    if go_callers.is_empty() {
        return Ok(Vec::new());
    }
    let caller_dirs: HashSet<&str> = go_callers.iter().map(|(_, p)| dir_of(p)).collect();
    let defining_ids: HashSet<i64> = query.defining_files.iter().map(|f| f.id).collect();
    let candidates = tests_in_dirs(
        query.snapshot,
        &caller_dirs,
        &defining_ids,
        query.seen,
        query.budget,
        deadline_reached,
    )?;
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let Some(root) = query.root else {
        incomplete.unreadable_source = true;
        return Ok(Vec::new());
    };
    let mut dir_callers: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    for (caller_id, path) in &go_callers {
        if query.budget.expired() {
            *deadline_reached = true;
            return Ok(Vec::new());
        }
        if let Some(masked) = read_masked(root, path, incomplete)
            && let Some(pkg) = package_name(&masked)
        {
            dir_callers
                .entry(dir_of(path).to_owned())
                .or_default()
                .push((*caller_id, pkg.to_owned()));
        }
    }
    let mut sym_cache: HashMap<i64, Vec<String>> = HashMap::new();
    let mut out = Vec::new();
    for (id, path) in candidates {
        if query.budget.expired() {
            *deadline_reached = true;
            break;
        }
        let dir = dir_of(&path);
        let Some(entries) = dir_callers.get(dir) else {
            continue;
        };
        let Some((raw, masked)) = read_source(root, &path, incomplete) else {
            continue;
        };
        let Some(test_pkg) = package_name(&masked) else {
            continue;
        };
        let test = GoTestSource {
            id,
            pkg: test_pkg,
            raw: &raw,
            masked: &masked,
        };
        if let Some(caller_id) = match_caller_entry(
            query.snapshot,
            &test,
            entries,
            query.symbol_name,
            &mut sym_cache,
        )? {
            out.push((caller_id, id, path));
        }
    }
    Ok(out)
}
