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

/// Outcome of extracting target file paths from an ACP tool call for
/// workspace-containment policy checks. Unparseable or unrecognized shapes
/// return `Unverifiable` so callers fail closed.
pub(crate) enum TargetExtraction {
    Verified(Vec<String>),
    Unverifiable,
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
    target_dirs: UniquePaths,
    bases: UniquePaths,
    saw_patch: bool,
}

impl Extracted {
    fn new() -> Self {
        Self {
            targets: UniquePaths::new(),
            target_dirs: UniquePaths::new(),
            bases: UniquePaths::new(),
            saw_patch: false,
        }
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

/// Extract target file/directory paths from recognized ACP tool call fields for
/// workspace-containment policy checks. Fails closed (`Unverifiable`) when a
/// recognized path-bearing field cannot be parsed or no target path is present.
pub(crate) fn extract_target_paths(tool: &Value) -> TargetExtraction {
    let mut acc = Extracted::new();
    if let Some(raw) = tool.get("rawInput")
        && !raw.is_null()
    {
        let Some(obj) = raw.as_object() else {
            return TargetExtraction::Unverifiable;
        };
        if !collect_strict_object(obj, &mut acc) {
            return TargetExtraction::Unverifiable;
        }
        for (key, args) in obj {
            if eq_key_norm(key, "arguments") && !args.is_null() {
                let Some(args_obj) = args.as_object() else {
                    return TargetExtraction::Unverifiable;
                };
                if !collect_strict_object(args_obj, &mut acc) {
                    return TargetExtraction::Unverifiable;
                }
            }
        }
    }
    if let Some(locs_val) = tool.get("locations")
        && !locs_val.is_null()
    {
        let Some(locs) = locs_val.as_array() else {
            return TargetExtraction::Unverifiable;
        };
        for loc in locs {
            let Some(val) = loc.get("path").and_then(Value::as_str).map(str::trim) else {
                return TargetExtraction::Unverifiable;
            };
            if val.is_empty() {
                return TargetExtraction::Unverifiable;
            }
            acc.targets.push(val);
        }
    }
    if let Some(content_val) = tool.get("content")
        && !content_val.is_null()
    {
        let Some(content) = content_val.as_array() else {
            return TargetExtraction::Unverifiable;
        };
        for item in content {
            if item.get("type").and_then(Value::as_str) == Some("diff") {
                let Some(val) = item.get("path").and_then(Value::as_str).map(str::trim) else {
                    return TargetExtraction::Unverifiable;
                };
                if val.is_empty() {
                    return TargetExtraction::Unverifiable;
                }
                if acc.saw_patch && val.contains(", ") {
                    for part in val.split(", ") {
                        let p = part.trim();
                        if p.is_empty() {
                            return TargetExtraction::Unverifiable;
                        }
                        acc.targets.push(p);
                    }
                } else {
                    acc.targets.push(val);
                }
            }
        }
    }
    finalize_extracted(acc)
}

fn is_relative_target(path: &str) -> bool {
    let tp = Path::new(path);
    let has_prefix = matches!(
        tp.components().next(),
        Some(std::path::Component::Prefix(_))
    );
    !tp.has_root() && !has_prefix
}

fn push_joined(out: &mut UniquePaths, base: &str, rel: &str) -> bool {
    let joined = Path::new(base).join(rel);
    let Some(text) = joined.to_str() else {
        return false;
    };
    out.push(text);
    true
}

/// Resolve relative target directories against base directories (`cwd`,
/// `workdir`, ...), then resolve relative targets against both base and target
/// directories. Base directories alone never satisfy the non-empty target check.
fn finalize_extracted(acc: Extracted) -> TargetExtraction {
    if acc.targets.list.is_empty() && acc.target_dirs.list.is_empty() {
        return TargetExtraction::Unverifiable;
    }
    let mut out = UniquePaths::new();
    for base in &acc.bases.list {
        out.push(base);
    }
    let mut resolved_dirs = UniquePaths::new();
    for td in &acc.target_dirs.list {
        resolved_dirs.push(td);
        out.push(td);
        if is_relative_target(td) {
            for base in &acc.bases.list {
                if !push_joined(&mut resolved_dirs, base, td) || !push_joined(&mut out, base, td) {
                    return TargetExtraction::Unverifiable;
                }
            }
        }
    }
    for target in &acc.targets.list {
        out.push(target);
        if is_relative_target(target) {
            for base in &acc.bases.list {
                if !push_joined(&mut out, base, target) {
                    return TargetExtraction::Unverifiable;
                }
            }
            for dir in &resolved_dirs.list {
                if !push_joined(&mut out, dir, target) {
                    return TargetExtraction::Unverifiable;
                }
            }
        }
    }
    TargetExtraction::Verified(out.list)
}

fn collect_key_group(
    obj: &Map<String, Value>,
    keys: &[&str],
    dest: &mut UniquePaths,
) -> Option<bool> {
    let mut found = false;
    for (key, val) in obj {
        if matches_any_norm(key, keys) && !val.is_null() {
            let s = val.as_str().map(str::trim).filter(|s| !s.is_empty())?;
            dest.push(s);
            found = true;
        }
    }
    Some(found)
}

fn collect_strict_object(obj: &Map<String, Value>, acc: &mut Extracted) -> bool {
    if collect_key_group(obj, &PATH_KEYS_NORM, &mut acc.targets).is_none()
        || collect_key_group(obj, &TARGET_MOVE_KEYS_NORM, &mut acc.targets).is_none()
        || collect_key_group(obj, &TARGET_DIR_KEYS_NORM, &mut acc.target_dirs).is_none()
        || collect_key_group(obj, &BASE_DIR_KEYS_NORM, &mut acc.bases).is_none()
    {
        return false;
    }
    for (key, val) in obj {
        if matches_any_norm(key, &["paths", "files"]) && !val.is_null() {
            let Some(arr) = val.as_array() else {
                return false;
            };
            for item in arr {
                if !collect_array_path_item(item, acc) {
                    return false;
                }
            }
        }
        if matches_any_norm(key, &PATCH_KEYS_NORM) && !val.is_null() {
            let Some(patch) = val.as_str() else {
                return false;
            };
            let Some(parsed) = parse_patch_paths(patch, true) else {
                return false;
            };
            if parsed.is_empty() {
                return false;
            }
            acc.saw_patch = true;
            for p in parsed {
                acc.targets.push(&p);
            }
        }
    }
    true
}

fn collect_array_path_item(item: &Value, acc: &mut Extracted) -> bool {
    if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        acc.targets.push(s);
        return true;
    }
    let Some(obj) = item.as_object() else {
        return false;
    };
    let Some(f_path) = collect_key_group(obj, &PATH_KEYS_NORM, &mut acc.targets) else {
        return false;
    };
    let Some(f_move) = collect_key_group(obj, &TARGET_MOVE_KEYS_NORM, &mut acc.targets) else {
        return false;
    };
    let Some(f_dir) = collect_key_group(obj, &TARGET_DIR_KEYS_NORM, &mut acc.target_dirs) else {
        return false;
    };
    if collect_key_group(obj, &BASE_DIR_KEYS_NORM, &mut acc.bases).is_none() {
        return false;
    }
    f_path || f_move || f_dir
}

/// Best-effort display targets collected with the same normalized key set and
/// traversal rules used by `extract_target_paths`, so approval summaries cannot
/// hide outside targets recognized by enforcement.
pub(crate) struct DisplayTargets {
    pub(crate) paths: Vec<String>,
    pub(crate) has_patch: bool,
}

pub(crate) fn collect_display_targets(tool: &Value) -> DisplayTargets {
    let mut targets = UniquePaths::new();
    let mut dirs = UniquePaths::new();
    let mut has_patch = false;
    if let Some(raw) = tool.get("rawInput").and_then(Value::as_object) {
        collect_display_object(raw, &mut targets, &mut dirs, &mut has_patch);
        for (key, args) in raw {
            if eq_key_norm(key, "arguments")
                && let Some(args_obj) = args.as_object()
            {
                collect_display_object(args_obj, &mut targets, &mut dirs, &mut has_patch);
            }
        }
    }
    for loc in tool
        .get("locations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(val) = loc.get("path").and_then(Value::as_str) {
            targets.push(val);
        }
    }
    for item in tool
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if item.get("type").and_then(Value::as_str) == Some("diff")
            && let Some(val) = item.get("path").and_then(Value::as_str)
        {
            if has_patch && val.contains(", ") {
                for part in val.split(", ") {
                    targets.push(part);
                }
            } else {
                targets.push(val);
            }
        }
    }
    let paths = if targets.list.is_empty() {
        dirs.list
    } else {
        targets.list
    };
    DisplayTargets { paths, has_patch }
}

fn collect_display_object(
    obj: &Map<String, Value>,
    targets: &mut UniquePaths,
    dirs: &mut UniquePaths,
    has_patch: &mut bool,
) {
    for (key, val) in obj {
        if matches_any_norm(key, &PATH_KEYS_NORM) || matches_any_norm(key, &TARGET_MOVE_KEYS_NORM) {
            if let Some(s) = val.as_str() {
                targets.push(s);
            }
        } else if matches_any_norm(key, &TARGET_DIR_KEYS_NORM) {
            if let Some(s) = val.as_str() {
                dirs.push(s);
            }
        } else if matches_any_norm(key, &["paths", "files"]) {
            if let Some(arr) = val.as_array() {
                for item in arr {
                    collect_display_array_item(item, targets, dirs);
                }
            }
        } else if matches_any_norm(key, &PATCH_KEYS_NORM)
            && let Some(patch) = val.as_str()
            && !patch.trim().is_empty()
        {
            *has_patch = true;
            for p in extract_patch_paths(patch) {
                targets.push(&p);
            }
        }
    }
}

fn collect_display_array_item(item: &Value, targets: &mut UniquePaths, dirs: &mut UniquePaths) {
    if let Some(s) = item.as_str() {
        targets.push(s);
        return;
    }
    let Some(obj) = item.as_object() else {
        return;
    };
    for (key, val) in obj {
        if matches_any_norm(key, &PATH_KEYS_NORM) || matches_any_norm(key, &TARGET_MOVE_KEYS_NORM) {
            if let Some(s) = val.as_str() {
                targets.push(s);
            }
        } else if matches_any_norm(key, &TARGET_DIR_KEYS_NORM)
            && let Some(s) = val.as_str()
        {
            dirs.push(s);
        }
    }
}
