//! Verified Go same-package sibling and test discovery for `query::impact`.
use super::{
    dir_of,
    impact::{ImpactIncomplete, Postings},
    target::{FileRef, file_symbols},
};
use crate::index::{
    Result,
    custody::{GuardedRead, IndexSourceRoot},
    decode,
    extract::{Grammar, find_word, find_words, flags, go, lex, reexport::ReexportSpec},
    store::ReadSnapshot,
};
use crate::search::Budget;
use std::collections::{HashMap, HashSet};

pub(crate) use go::package_name;

/// Go package name stored as a synthetic `.@<pkg>` token in the index snapshot.
pub(crate) fn snapshot_package_name(
    snapshot: &ReadSnapshot<'_>,
    file_id: i64,
) -> Result<Option<String>> {
    Ok(snapshot
        .file_token_with_prefix(file_id, ".@", ".A")?
        .and_then(|tok| tok.strip_prefix(".@").map(str::to_owned)))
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
            let raw = decode::text(&file.bytes).unwrap_or_default().into_owned();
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

/// Snapshot-only Go import bindings decoded from `imp` edges for `(file_id, target_id)`.
pub(crate) fn snapshot_import_bindings(
    snapshot: &ReadSnapshot<'_>,
    file_id: i64,
    target_id: i64,
    target_pkg: Option<&str>,
) -> Result<Vec<GoImportBinding>> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT spelling, reexport, reexport_names FROM imp WHERE file=?1 AND target_file=?2",
    )?;
    let mut out = Vec::new();
    for row in select.query_map(rusqlite::params![file_id, target_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, bool>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })? {
        let (spelling, is_reexport, raw_names) = row?;
        let spec = ReexportSpec::decode(is_reexport, raw_names.as_deref());
        if spec.import_wildcard && !out.contains(&GoImportBinding::Dot) {
            out.push(GoImportBinding::Dot);
        }
        for ns in spec.import_namespaces {
            let binding = GoImportBinding::Named(ns);
            if !out.contains(&binding) {
                out.push(binding);
            }
        }
        if spec.import_pkg_default.is_present()
            && let Some(pkg) = target_pkg.or_else(|| go::default_pkg_segment(&spelling))
        {
            let binding = GoImportBinding::Named(pkg.to_owned());
            if !out.contains(&binding) {
                out.push(binding);
            }
        }
    }
    Ok(out)
}

/// Local Go import bindings for `spellings` (or fallback `target_pkg` when unresolved).
pub(crate) fn import_bindings(
    raw: &str,
    masked: &str,
    spellings: &[String],
    target_pkg: Option<&str>,
) -> Vec<GoImportBinding> {
    let mut out = Vec::new();
    for (prefix, import_path) in go::parse_go_import_entries(raw, masked) {
        let matched = if !spellings.is_empty() {
            spellings.iter().any(|s| s == import_path)
        } else {
            target_pkg.is_some_and(|pkg| go::default_pkg_segment(import_path) == Some(pkg))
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
                .or_else(|| go::default_pkg_segment(import_path))
                .map(|pkg| GoImportBinding::Named(pkg.to_owned()))
        } else if go::is_go_ident(prefix) {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SiblingMatch {
    /// Sibling code directly references the primary target symbol itself.
    Direct,
    /// Sibling code references only an indirect same-file wrapper declaration.
    Wrapper,
    /// Whole-file target: symbol usage was not checked.
    WholeFile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SiblingHit {
    pub def_id: i64,
    pub sibling_id: i64,
    pub kind: SiblingMatch,
}

pub(crate) struct SiblingQuery<'a> {
    pub snapshot: &'a ReadSnapshot<'a>,
    pub root: Option<&'a IndexSourceRoot>,
    pub files: &'a [FileRef],
    pub symbol_name: Option<&'a str>,
    pub is_member: bool,
    pub postings: &'a Postings,
    pub seen: &'a HashSet<i64>,
    pub budget: &'a Budget,
}

fn prev_go_ident(before: &str) -> &str {
    let start = before
        .char_indices()
        .rev()
        .find(|(_, c)| !(c.is_alphanumeric() || *c == '_'))
        .map_or(0, |(i, c)| i + c.len_utf8());
    &before[start..]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GoBraceKind {
    Struct,
    Interface,
}

/// If `pos` sits directly inside a `struct { ... }` or `interface { ... }`
/// block (not nested inside `(...)`, `[...]`, or another `{...}`), returns it.
fn enclosing_go_type_block(masked: &str, pos: usize) -> Option<GoBraceKind> {
    let bytes = masked.as_bytes();
    let (mut parens, mut brackets, mut braces) = (0usize, 0usize, 0usize);
    let mut i = pos;
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b')' => parens += 1,
            b'(' => {
                if parens == 0 {
                    return None;
                }
                parens -= 1;
            }
            b']' => brackets += 1,
            b'[' => {
                if brackets == 0 {
                    return None;
                }
                brackets -= 1;
            }
            b'}' => braces += 1,
            b'{' => {
                if braces == 0 {
                    return match prev_go_ident(masked[..i].trim_end()) {
                        "struct" => Some(GoBraceKind::Struct),
                        "interface" => Some(GoBraceKind::Interface),
                        _ => None,
                    };
                }
                braces -= 1;
            }
            _ => {}
        }
    }
    None
}

/// True when `before` ends with `func (<receiver>)` and `line_after` starts `(`.
fn is_go_method_decl_header(before: &str, line_after: &str) -> bool {
    if !line_after.starts_with('(') || !before.ends_with(')') {
        return false;
    }
    let bytes = before.as_bytes();
    let mut depth = 0usize;
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    return prev_go_ident(before[..i].trim_end()) == "func";
                }
            }
            b'{' | b'}' | b';' => return false,
            _ => {}
        }
    }
    false
}

fn starts_go_field_type(line_after: &str) -> bool {
    line_after.starts_with("[]")
        || line_after.starts_with("<-chan")
        || line_after.starts_with(',')
        || line_after.starts_with('*')
        || line_after
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
}

fn is_go_type_member_decl(masked: &str, start: usize, line_before: &str, line_after: &str) -> bool {
    let starts_field = line_before.is_empty() || line_before.ends_with(['{', ';', ',']);
    let starts_method = line_before.is_empty() || line_before.ends_with(['{', ';']);
    if !(starts_field && starts_go_field_type(line_after))
        && !(starts_method && line_after.starts_with('('))
    {
        return false;
    }
    match enclosing_go_type_block(masked, start) {
        Some(GoBraceKind::Struct) => starts_field && starts_go_field_type(line_after),
        Some(GoBraceKind::Interface) => starts_method && line_after.starts_with('('),
        None => false,
    }
}

/// True when `masked` Go source in the same package references `name` as an
/// actual use rather than an unambiguous non-use (dot-selected member on
/// another value for non-method targets, declaration header, short variable
/// declaration, or `struct`/`interface` member declaration).
fn uses_same_package_symbol(masked: &str, name: &str, is_member: bool) -> bool {
    for (start, end) in find_words(masked, name, true) {
        let before = masked[..start].trim_end();
        if !is_member && before.strip_suffix('.').is_some_and(|p| !p.ends_with('.')) {
            continue;
        }
        let prev = prev_go_ident(before);
        if matches!(prev, "package" | "func" | "type" | "var" | "const") {
            continue;
        }
        let line_start = masked[..start].rfind('\n').map_or(0, |i| i + 1);
        let line_end = masked[end..].find('\n').map_or(masked.len(), |i| end + i);
        let line_before = masked[line_start..start].trim_end();
        let line_after = masked[end..line_end].trim_start();
        if is_go_method_decl_header(before, line_after) {
            continue;
        }
        if line_after.starts_with(":=") {
            continue;
        }
        if is_go_type_member_decl(masked, start, line_before, line_after) {
            continue;
        }
        return true;
    }
    false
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
pub(crate) fn same_package_siblings(
    query: &SiblingQuery<'_>,
    incomplete: &mut ImpactIncomplete,
    deadline_reached: &mut bool,
) -> Result<Vec<SiblingHit>> {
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
        let mut best: Option<(i64, SiblingMatch)> = None;
        for (def_id, pkg) in defs {
            if pkg != sib_pkg {
                continue;
            }
            let hit = match query.symbol_name {
                None => Some(SiblingMatch::WholeFile),
                Some(sym) => {
                    if uses_same_package_symbol(&masked, sym, query.is_member) {
                        Some(SiblingMatch::Direct)
                    } else if query
                        .postings
                        .extra_names_for(*def_id)
                        .any(|name| uses_same_package_symbol(&masked, name, true))
                    {
                        Some(SiblingMatch::Wrapper)
                    } else {
                        None
                    }
                }
            };
            if let Some(kind) = hit {
                best = match best {
                    Some((_, SiblingMatch::Direct)) => best,
                    _ => Some((*def_id, kind)),
                };
                if matches!(kind, SiblingMatch::Direct | SiblingMatch::WholeFile) {
                    break;
                }
            }
        }
        if let Some((def_id, kind)) = best {
            out.push(SiblingHit {
                def_id,
                sibling_id: id,
                kind,
            });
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

#[cfg(test)]
mod tests {
    use super::uses_same_package_symbol;
    use crate::index::extract::{Grammar, lex};

    #[test]
    fn go_same_package_symbol_precision_and_recall() {
        let cases = [
            (
                "package p\nfunc f(k Kind) { switch k { case KindA, KindB: } }",
                "KindB",
                false,
                true,
            ),
            (
                "package p\nvar m = map[Kind]string{KindB: \"b\"}",
                "KindB",
                false,
                true,
            ),
            (
                "package p\nfunc f(b []byte) []byte { return b[HeaderLen:] }",
                "HeaderLen",
                false,
                true,
            ),
            (
                "package p\nfunc f(x int) int { return G(Target*x) }",
                "Target",
                false,
                true,
            ),
            ("package p\nfunc f(xs ...Target) {}", "Target", false, true),
            (
                "package p\ntype W struct {\n\tTarget\n}",
                "Target",
                false,
                true,
            ),
            (
                "package p\nfunc f(s *Store) { s.store() }",
                "store",
                true,
                true,
            ),
            (
                "package p\ntype C struct {\n\tTarget string\n}\nfunc f(c C) string { return c.Target }",
                "Target",
                false,
                false,
            ),
            (
                "package p\ntype B struct{}\nfunc (B) Target() int { return 1 }\nfunc f(b B) int { return b.\n\tTarget() }",
                "Target",
                false,
                false,
            ),
            (
                "package p\ntype I interface {\n\tTarget(int) error\n}",
                "Target",
                false,
                false,
            ),
            (
                "package p\nfunc f() { Target := 1 }",
                "Target",
                false,
                false,
            ),
        ];
        for (src, name, is_member, expected) in cases {
            let masked = lex::mask_for(Grammar::Go, src);
            assert_eq!(
                uses_same_package_symbol(&masked, name, is_member),
                expected,
                "{src}"
            );
        }
    }
}
