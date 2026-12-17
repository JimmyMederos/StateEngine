//! Fail-closed target path extraction for ACP workspace-containment checks.
use serde_json::{Map, Value};
use std::{collections::BTreeSet, path::Path};

/// Canonical lowercased, underscore-stripped path keys shared with tool summaries.
pub(crate) const PATH_KEYS_NORM: [&str; 8] = [
    "filepath",
    "path",
    "targetfile",
    "filename",
    "oldpath",
    "newpath",
    "notebookpath",
    "absolutepath",
];

const BASE_DIR_KEYS_NORM: [&str; 7] = [
    "cwd",
    "workdir",
    "workingdir",
    "workingdirectory",
    "basedir",
    "rootdir",
    "root",
];

const TARGET_DIR_KEYS_NORM: [&str; 4] = ["directory", "directorypath", "parentdir", "dir"];

pub(crate) const PATCH_KEYS_NORM: [&str; 3] = ["patchtext", "patch", "diff"];

const TARGET_MOVE_KEYS_NORM: [&str; 12] = [
    "oldpath",
    "newpath",
    "source",
    "destination",
    "from",
    "to",
    "target",
    "dest",
    "dst",
    "src",
    "targetpath",
    "destinationpath",
];

/// Compare `raw` against a canonical lowercase underscore-free key name.
pub(crate) fn eq_key_norm(raw: &str, canonical: &str) -> bool {
    let mut norm = raw
        .bytes()
        .filter(|b| *b != b'_')
        .map(|b| b.to_ascii_lowercase());
    let mut target = canonical.bytes();
    loop {
        match (norm.next(), target.next()) {
            (Some(a), Some(b)) if a == b => continue,
            (None, None) => return true,
            _ => return false,
        }
    }
}

pub(crate) fn matches_any_norm(raw: &str, canonicals: &[&str]) -> bool {
    canonicals.iter().any(|c| eq_key_norm(raw, c))
}

/// Unified result of a single walk over an ACP tool call: carries whether
/// strict enforcement verified every recognized field, all resolved candidates
/// for containment checks, and human-facing display paths without losing
/// base or directory context on unverifiable shapes.
pub(crate) struct TargetInspection {
    pub(crate) verified: bool,
    pub(crate) candidates: Vec<String>,
    pub(crate) display_paths: Vec<String>,
    pub(crate) has_patch: bool,
}

pub(crate) struct UniquePaths {
    pub(crate) list: Vec<String>,
    seen: BTreeSet<String>,
}

impl UniquePaths {
    pub(crate) fn new() -> Self {
        Self {
            list: Vec::new(),
            seen: BTreeSet::new(),
        }
    }

    pub(crate) fn push(&mut self, candidate: &str) {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() && self.seen.insert(trimmed.to_owned()) {
            self.list.push(trimmed.to_owned());
        }
    }
}

struct Extracted {
    targets: UniquePaths,
    display_targets: UniquePaths,
    target_dirs: UniquePaths,
    bases: UniquePaths,
    saw_patch: bool,
    strict_ok: bool,
}

impl Extracted {
    fn new() -> Self {
        Self {
            targets: UniquePaths::new(),
            display_targets: UniquePaths::new(),
            target_dirs: UniquePaths::new(),
            bases: UniquePaths::new(),
            saw_patch: false,
            strict_ok: true,
        }
    }

    fn push_target(&mut self, candidate: &str) {
        self.targets.push(candidate);
        self.display_targets.push(candidate);
    }
}

pub(crate) fn extract_patch_paths(patch: &str) -> Vec<String> {
    parse_patch_paths(patch, false).unwrap_or_default()
}

/// Parse a `*** ...` patch header line with flexible internal whitespace
/// (matching Hermes and apply_patch grammars). Returns `Some(true)` if handled,
/// `Some(false)` if not a `***` line, or `None` on an unknown/malformed
/// column-0 `***` header in strict mode.
fn parse_star_header(
    line: &str,
    trimmed: &str,
    out: &mut UniquePaths,
    strict: bool,
) -> Option<bool> {
    let Some(after_stars) = trimmed.strip_prefix("***") else {
        return Some(false);
    };
    let rest = after_stars.trim();
    let mut words = rest.split_whitespace();
    if let (Some(a), Some(b)) = (words.next(), words.next()) {
        let c = words.next();
        if c.is_none()
            && (a.eq_ignore_ascii_case("begin") || a.eq_ignore_ascii_case("end"))
            && b.eq_ignore_ascii_case("patch")
        {
            return Some(true);
        }
        if c.is_some_and(|w| w.eq_ignore_ascii_case("file"))
            && words.next().is_none()
            && a.eq_ignore_ascii_case("end")
            && b.eq_ignore_ascii_case("of")
        {
            return Some(true);
        }
    }
    if let Some((label, value)) = rest.split_once(':') {
        let mut lw = label.split_whitespace();
        if let (Some(a), Some(b), None) = (lw.next(), lw.next(), lw.next()) {
            if (a.eq_ignore_ascii_case("update")
                || a.eq_ignore_ascii_case("add")
                || a.eq_ignore_ascii_case("delete"))
                && b.eq_ignore_ascii_case("file")
            {
                push_patch_candidate(out, value, strict)?;
                return Some(true);
            }
            if a.eq_ignore_ascii_case("move") && b.eq_ignore_ascii_case("to") {
                push_patch_candidate(out, value, strict)?;
                return Some(true);
            }
            if a.eq_ignore_ascii_case("move") && b.eq_ignore_ascii_case("file") {
                let Some((lhs, rhs)) = value.split_once("->") else {
                    return (!strict).then_some(true);
                };
                push_patch_candidate(out, lhs, strict)?;
                push_patch_candidate(out, rhs, strict)?;
                return Some(true);
            }
        }
    }
    if strict && line.starts_with("***") {
        None
    } else {
        Some(true)
    }
}

/// Extract target file paths from apply_patch / unified diff / git rename
/// headers. When `strict` is true, unknown column-0 `***` headers and
/// quoted/unparseable headers fail closed (`None`), and `a/`/`b/` prefixes
/// preserve both raw and stripped forms so real `a/` or `b/` directories are
/// never mischecked.
fn parse_patch_paths(patch: &str, strict: bool) -> Option<Vec<String>> {
    let mut out = UniquePaths::new();
    for line in patch.lines() {
        let trimmed = line.trim();
        if parse_star_header(line, trimmed, &mut out, strict)? {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("diff --git ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() != 2 {
                if strict {
                    return None;
                }
                continue;
            }
            push_prefixed_diff(&mut out, parts[0], "a/", strict)?;
            push_prefixed_diff(&mut out, parts[1], "b/", strict)?;
            continue;
        }
        if let Some((prefix, rest)) = trimmed
            .strip_prefix("+++")
            .and_then(|r| r.strip_prefix([' ', '\t']).map(|s| ("b/", s)))
            .or_else(|| {
                trimmed
                    .strip_prefix("---")
                    .and_then(|r| r.strip_prefix([' ', '\t']).map(|s| ("a/", s)))
            })
        {
            let rest = rest.trim_start_matches([' ', '\t']);
            let path = rest.split('\t').next().unwrap_or(rest).trim();
            if path.is_empty() || path == "/dev/null" {
                continue;
            }
            push_prefixed_diff(&mut out, path, prefix, strict)?;
            continue;
        }
        if let Some(rest) = trimmed
            .strip_prefix("rename from ")
            .or_else(|| trimmed.strip_prefix("rename to "))
            .or_else(|| trimmed.strip_prefix("copy from "))
            .or_else(|| trimmed.strip_prefix("copy to "))
        {
            push_patch_candidate(&mut out, rest, strict)?;
        }
    }
    Some(out.list)
}

fn push_patch_candidate(out: &mut UniquePaths, raw: &str, strict: bool) -> Option<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return (!strict).then_some(());
    }
    if strict && (trimmed.starts_with('"') || trimmed.starts_with('\'')) {
        return None;
    }
    out.push(trimmed);
    Some(())
}

fn push_prefixed_diff(out: &mut UniquePaths, raw: &str, prefix: &str, strict: bool) -> Option<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return Some(());
    }
    if strict && (trimmed.starts_with('"') || trimmed.starts_with('\'')) {
        return None;
    }
    if let Some(stripped) = trimmed.strip_prefix(prefix) {
        if strict {
            out.push(trimmed);
        }
        out.push(stripped);
    } else {
        out.push(trimmed);
    }
    Some(())
}

/// Walk an ACP tool call once to produce both strict verification status and
/// resolved target paths for containment checks and Owner approval summaries.
pub(crate) fn inspect_target_paths(tool: &Value) -> TargetInspection {
    let mut acc = Extracted::new();
    if let Some(raw) = tool.get("rawInput")
        && !raw.is_null()
    {
        if let Some(obj) = raw.as_object() {
            collect_object(obj, &mut acc);
            for (key, args) in obj {
                if eq_key_norm(key, "arguments") && !args.is_null() {
                    if let Some(args_obj) = args.as_object() {
                        collect_object(args_obj, &mut acc);
                    } else {
                        acc.strict_ok = false;
                    }
                }
            }
        } else {
            acc.strict_ok = false;
        }
    }
    if let Some(locs_val) = tool.get("locations")
        && !locs_val.is_null()
    {
        if let Some(locs) = locs_val.as_array() {
            for loc in locs {
                match loc.get("path").and_then(Value::as_str).map(str::trim) {
                    Some(val) if !val.is_empty() => acc.push_target(val),
                    _ => acc.strict_ok = false,
                }
            }
        } else {
            acc.strict_ok = false;
        }
    }
    if let Some(content_val) = tool.get("content")
        && !content_val.is_null()
    {
        if let Some(content) = content_val.as_array() {
            for item in content {
                if item.get("type").and_then(Value::as_str) == Some("diff") {
                    match item.get("path").and_then(Value::as_str).map(str::trim) {
                        Some(val) if !val.is_empty() => {
                            if acc.saw_patch && val.contains(", ") {
                                for part in val.split(", ") {
                                    let p = part.trim();
                                    if p.is_empty() {
                                        acc.strict_ok = false;
                                    } else {
                                        acc.push_target(p);
                                    }
                                }
                            } else {
                                acc.push_target(val);
                            }
                        }
                        _ => acc.strict_ok = false,
                    }
                }
            }
        } else {
            acc.strict_ok = false;
        }
    }
    finalize_inspection(acc)
}

fn is_relative_target(path: &str) -> bool {
    let tp = Path::new(path);
    let has_prefix = matches!(
        tp.components().next(),
        Some(std::path::Component::Prefix(_))
    );
    !tp.has_root() && !has_prefix
}

fn join_utf8_path(base: &str, rel: &str) -> Option<String> {
    Path::new(base).join(rel).to_str().map(str::to_owned)
}

/// Resolve relative target directories against base directories (`cwd`,
/// `workdir`, ...), then resolve relative targets against both base and target
/// directories. `candidates` keeps every raw and joined form for strict
/// containment, while `display_paths` records one entry per real target.
fn finalize_inspection(mut acc: Extracted) -> TargetInspection {
    if acc.targets.list.is_empty() && acc.target_dirs.list.is_empty() {
        acc.strict_ok = false;
    }
    let mut candidates = UniquePaths::new();
    for base in &acc.bases.list {
        candidates.push(base);
    }
    let mut resolved_dirs = UniquePaths::new();
    let mut display_dirs = UniquePaths::new();
    for td in &acc.target_dirs.list {
        resolved_dirs.push(td);
        candidates.push(td);
        let mut joined_any = false;
        if is_relative_target(td) {
            for base in &acc.bases.list {
                if let Some(joined) = join_utf8_path(base, td) {
                    resolved_dirs.push(&joined);
                    candidates.push(&joined);
                    display_dirs.push(&joined);
                    joined_any = true;
                } else {
                    acc.strict_ok = false;
                }
            }
        }
        if !joined_any {
            display_dirs.push(td);
        }
    }
    for target in &acc.targets.list {
        candidates.push(target);
        if is_relative_target(target) {
            for base in &acc.bases.list {
                if let Some(joined) = join_utf8_path(base, target) {
                    candidates.push(&joined);
                } else {
                    acc.strict_ok = false;
                }
            }
            for dir in &resolved_dirs.list {
                if let Some(joined) = join_utf8_path(dir, target) {
                    candidates.push(&joined);
                } else {
                    acc.strict_ok = false;
                }
            }
        }
    }
    let mut display = UniquePaths::new();
    for target in &acc.display_targets.list {
        let mut joined_any = false;
        if is_relative_target(target) {
            for dir in &display_dirs.list {
                if let Some(joined) = join_utf8_path(dir, target) {
                    display.push(&joined);
                    joined_any = true;
                }
            }
            if !joined_any {
                for base in &acc.bases.list {
                    if let Some(joined) = join_utf8_path(base, target) {
                        display.push(&joined);
                        joined_any = true;
                    }
                }
            }
        }
        if !joined_any {
            display.push(target);
        }
    }
    if display.list.is_empty() {
        for dir in &display_dirs.list {
            display.push(dir);
        }
    }
    TargetInspection {
        verified: acc.strict_ok,
        candidates: candidates.list,
        display_paths: display.list,
        has_patch: acc.saw_patch,
    }
}

fn collect_key_group(
    obj: &Map<String, Value>,
    keys: &[&str],
    dest: &mut UniquePaths,
    display_dest: Option<&mut UniquePaths>,
    strict_ok: &mut bool,
) -> bool {
    let mut found = false;
    let mut display_dest = display_dest;
    for (key, val) in obj {
        if matches_any_norm(key, keys) && !val.is_null() {
            match val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => {
                    dest.push(s);
                    if let Some(out) = display_dest.as_deref_mut() {
                        out.push(s);
                    }
                    found = true;
                }
                None => *strict_ok = false,
            }
        }
    }
    found
}

fn collect_object(obj: &Map<String, Value>, acc: &mut Extracted) {
    let _ = collect_key_group(
        obj,
        &PATH_KEYS_NORM,
        &mut acc.targets,
        Some(&mut acc.display_targets),
        &mut acc.strict_ok,
    );
    let _ = collect_key_group(
        obj,
        &TARGET_MOVE_KEYS_NORM,
        &mut acc.targets,
        Some(&mut acc.display_targets),
        &mut acc.strict_ok,
    );
    let _ = collect_key_group(
        obj,
        &TARGET_DIR_KEYS_NORM,
        &mut acc.target_dirs,
        None,
        &mut acc.strict_ok,
    );
    let _ = collect_key_group(
        obj,
        &BASE_DIR_KEYS_NORM,
        &mut acc.bases,
        None,
        &mut acc.strict_ok,
    );
    for (key, val) in obj {
        if matches_any_norm(key, &["paths", "files"]) && !val.is_null() {
            if let Some(arr) = val.as_array() {
                for item in arr {
                    collect_array_path_item(item, acc);
                }
            } else {
                acc.strict_ok = false;
            }
        }
        if matches_any_norm(key, &PATCH_KEYS_NORM) && !val.is_null() {
            if let Some(patch) = val.as_str() {
                if !patch.trim().is_empty() {
                    acc.saw_patch = true;
                }
                let display_parsed = extract_patch_paths(patch);
                for p in &display_parsed {
                    acc.display_targets.push(p);
                }
                match parse_patch_paths(patch, true) {
                    Some(parsed) if !parsed.is_empty() => {
                        for p in parsed {
                            acc.targets.push(&p);
                        }
                    }
                    _ => {
                        acc.strict_ok = false;
                        for p in &display_parsed {
                            acc.targets.push(p);
                        }
                    }
                }
            } else {
                acc.strict_ok = false;
            }
        }
    }
}

fn collect_array_path_item(item: &Value, acc: &mut Extracted) {
    if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        acc.push_target(s);
        return;
    }
    let Some(obj) = item.as_object() else {
        acc.strict_ok = false;
        return;
    };
    let f_path = collect_key_group(
        obj,
        &PATH_KEYS_NORM,
        &mut acc.targets,
        Some(&mut acc.display_targets),
        &mut acc.strict_ok,
    );
    let f_move = collect_key_group(
        obj,
        &TARGET_MOVE_KEYS_NORM,
        &mut acc.targets,
        Some(&mut acc.display_targets),
        &mut acc.strict_ok,
    );
    let f_dir = collect_key_group(
        obj,
        &TARGET_DIR_KEYS_NORM,
        &mut acc.target_dirs,
        None,
        &mut acc.strict_ok,
    );
    let _ = collect_key_group(
        obj,
        &BASE_DIR_KEYS_NORM,
        &mut acc.bases,
        None,
        &mut acc.strict_ok,
    );
    if !(f_path || f_move || f_dir) {
        acc.strict_ok = false;
    }
}
