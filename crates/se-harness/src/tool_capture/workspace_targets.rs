//! Fail-closed target path extraction for ACP workspace-containment checks.
use serde_json::{Map, Value};
use std::{collections::BTreeSet, path::Path};

pub(crate) const PATH_KEYS: [&str; 8] = [
    "filePath",
    "file_path",
    "path",
    "filepath",
    "target_file",
    "filename",
    "old_path",
    "new_path",
];

const DIR_KEYS: [&str; 10] = [
    "directory",
    "parentDir",
    "cwd",
    "workdir",
    "workingDirectory",
    "working_directory",
    "dir",
    "root",
    "baseDir",
    "base_dir",
];

const TARGET_MOVE_KEYS: [&str; 14] = [
    "oldPath",
    "newPath",
    "source",
    "destination",
    "from",
    "to",
    "target",
    "dest",
    "dst",
    "src",
    "target_path",
    "targetPath",
    "destination_path",
    "destinationPath",
];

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

pub(crate) fn extract_patch_paths(patch: &str) -> Vec<String> {
    parse_patch_paths(patch, false).unwrap_or_default()
}

/// Parse a `*** ...` patch header line with flexible internal whitespace
/// (matching Hermes and apply_patch grammars). Returns `Some(true)` if handled,
/// `Some(false)` if not a `***` line, or `None` on an unknown/malformed `***`
/// header in strict mode.
fn parse_star_header(trimmed: &str, out: &mut UniquePaths, strict: bool) -> Option<bool> {
    let Some(after_stars) = trimmed.strip_prefix("***") else {
        return Some(false);
    };
    let rest = after_stars.trim();
    let lower_words: Vec<String> = rest
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    if matches!(
        lower_words.as_slice(),
        [a, b] if (a == "begin" || a == "end") && b == "patch"
    ) || matches!(
        lower_words.as_slice(),
        [a, b, c] if a == "end" && b == "of" && c == "file"
    ) {
        return Some(true);
    }
    let Some((label, value)) = rest.split_once(':') else {
        return (!strict).then_some(true);
    };
    let label_words: Vec<String> = label
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    match label_words.as_slice() {
        [a, b] if matches!(a.as_str(), "update" | "add" | "delete") && b == "file" => {
            push_patch_candidate(out, value, strict)?;
            Some(true)
        }
        [a, b] if a == "move" && b == "to" => {
            push_patch_candidate(out, value, strict)?;
            Some(true)
        }
        [a, b] if a == "move" && b == "file" => {
            let Some((lhs, rhs)) = value.split_once("->") else {
                return (!strict).then_some(true);
            };
            push_patch_candidate(out, lhs, strict)?;
            push_patch_candidate(out, rhs, strict)?;
            Some(true)
        }
        _ => (!strict).then_some(true),
    }
}

/// Extract target file paths from apply_patch / unified diff / git rename
/// headers. When `strict` is true, unknown `***` headers and quoted/unparseable
/// headers fail closed (`None`), and `a/`/`b/` prefixes preserve both raw and
/// stripped forms so real `a/` or `b/` directories are never mischecked.
fn parse_patch_paths(patch: &str, strict: bool) -> Option<Vec<String>> {
    let mut out = UniquePaths::new();
    for line in patch.lines() {
        let trimmed = line.trim();
        if parse_star_header(trimmed, &mut out, strict)? {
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
    let mut out = UniquePaths::new();
    let mut dirs = UniquePaths::new();
    let mut saw_nested_patch = false;
    if let Some(raw) = tool.get("rawInput")
        && !raw.is_null()
    {
        let Some(obj) = raw.as_object() else {
            return TargetExtraction::Unverifiable;
        };
        if !collect_strict_object(obj, &mut out, &mut dirs, &mut saw_nested_patch) {
            return TargetExtraction::Unverifiable;
        }
        if let Some(args) = obj.get("arguments")
            && !args.is_null()
        {
            let Some(args_obj) = args.as_object() else {
                return TargetExtraction::Unverifiable;
            };
            if !collect_strict_object(args_obj, &mut out, &mut dirs, &mut saw_nested_patch) {
                return TargetExtraction::Unverifiable;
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
            out.push(val);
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
                if saw_nested_patch && val.contains(", ") {
                    for part in val.split(", ") {
                        let p = part.trim();
                        if p.is_empty() {
                            return TargetExtraction::Unverifiable;
                        }
                        out.push(p);
                    }
                } else {
                    out.push(val);
                }
            }
        }
    }
    combine_dirs_with_relative_targets(&mut out, &dirs);
    if out.list.is_empty() {
        TargetExtraction::Unverifiable
    } else {
        TargetExtraction::Verified(out.list)
    }
}

/// When an explicit working/base directory (`cwd`, `directory`, `baseDir`, ...)
/// is supplied alongside relative targets, also verify each `dir/target` join so
/// a symlink inside that subdirectory cannot escape unnoticed.
fn combine_dirs_with_relative_targets(out: &mut UniquePaths, dirs: &UniquePaths) {
    if dirs.list.is_empty() {
        return;
    }
    let existing = out.list.clone();
    for dir in &dirs.list {
        out.push(dir);
        let dir_path = Path::new(dir);
        for target in &existing {
            if target == dir {
                continue;
            }
            let tp = Path::new(target);
            let has_prefix = matches!(
                tp.components().next(),
                Some(std::path::Component::Prefix(_))
            );
            if !tp.has_root() && !has_prefix {
                let joined = dir_path.join(tp);
                if let Some(s) = joined.to_str() {
                    out.push(s);
                }
            }
        }
    }
}

fn collect_strict_object(
    obj: &Map<String, Value>,
    out: &mut UniquePaths,
    dirs: &mut UniquePaths,
    saw_patch: &mut bool,
) -> bool {
    for key in PATH_KEYS.iter().chain(TARGET_MOVE_KEYS.iter()) {
        if let Some(val) = obj.get(*key)
            && !val.is_null()
        {
            let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return false;
            };
            out.push(s);
        }
    }
    for key in DIR_KEYS {
        if let Some(val) = obj.get(key)
            && !val.is_null()
        {
            let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return false;
            };
            dirs.push(s);
        }
    }
    for key in ["paths", "files"] {
        if let Some(val) = obj.get(key)
            && !val.is_null()
        {
            let Some(arr) = val.as_array() else {
                return false;
            };
            for item in arr {
                if !collect_array_path_item(item, out, dirs) {
                    return false;
                }
            }
        }
    }
    for key in ["patchText", "patch", "diff"] {
        if let Some(val) = obj.get(key)
            && !val.is_null()
        {
            let Some(patch) = val.as_str() else {
                return false;
            };
            let Some(parsed) = parse_patch_paths(patch, true) else {
                return false;
            };
            if parsed.is_empty() {
                return false;
            }
            *saw_patch = true;
            for p in parsed {
                out.push(&p);
            }
        }
    }
    true
}

fn collect_array_path_item(item: &Value, out: &mut UniquePaths, dirs: &mut UniquePaths) -> bool {
    if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        out.push(s);
        return true;
    }
    let Some(obj) = item.as_object() else {
        return false;
    };
    let mut found = false;
    for key in PATH_KEYS.iter().chain(TARGET_MOVE_KEYS.iter()) {
        if let Some(val) = obj.get(*key)
            && !val.is_null()
        {
            let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return false;
            };
            out.push(s);
            found = true;
        }
    }
    for key in DIR_KEYS {
        if let Some(val) = obj.get(key)
            && !val.is_null()
        {
            let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return false;
            };
            dirs.push(s);
            found = true;
        }
    }
    found
}
