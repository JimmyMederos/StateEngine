//! Fail-closed target path extraction for ACP workspace-containment checks.
use serde_json::{Map, Value};
use std::collections::BTreeSet;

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

pub(crate) const DIR_KEYS: [&str; 10] = [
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
/// workspace-containment policy checks. Any unrecognized or unparseable
/// path-bearing shape returns `Unverifiable` so callers fail closed.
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

/// Extract target file paths from apply_patch / unified diff / git rename
/// headers. When `strict` is true, quoted or unparseable headers fail closed
/// (`None`) and `a/`/`b/` prefixes preserve both raw and stripped forms so real
/// `a/` or `b/` directories are never mischecked.
fn parse_patch_paths(patch: &str, strict: bool) -> Option<Vec<String>> {
    let mut out = UniquePaths::new();
    for line in patch.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("*** Move File: ") {
            let Some((lhs, rhs)) = rest.split_once("->") else {
                if strict {
                    return None;
                }
                continue;
            };
            push_patch_candidate(&mut out, lhs, strict)?;
            push_patch_candidate(&mut out, rhs, strict)?;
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
        if let Some(rest) = trimmed
            .strip_prefix("+++ ")
            .or_else(|| trimmed.strip_prefix("--- "))
        {
            let path = rest.split('\t').next().unwrap_or(rest).trim();
            if path.is_empty() || path == "/dev/null" {
                continue;
            }
            let prefix = if trimmed.starts_with("+++ ") {
                "b/"
            } else {
                "a/"
            };
            push_prefixed_diff(&mut out, path, prefix, strict)?;
            continue;
        }
        if let Some(rest) = trimmed
            .strip_prefix("*** Update File: ")
            .or_else(|| trimmed.strip_prefix("*** Add File: "))
            .or_else(|| trimmed.strip_prefix("*** Delete File: "))
            .or_else(|| trimmed.strip_prefix("*** Move to: "))
            .or_else(|| trimmed.strip_prefix("rename from "))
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

/// Extract target file/directory paths from recognized ACP tool call shapes for
/// workspace-containment policy checks. Fails closed (`Unverifiable`) when a
/// path-bearing field cannot be parsed or no target path is present.
pub(crate) fn extract_target_paths(tool: &Value) -> TargetExtraction {
    let mut out = UniquePaths::new();
    let mut saw_nested_patch = false;
    if let Some(raw) = tool.get("rawInput") {
        let Some(obj) = raw.as_object() else {
            if !raw.is_null() {
                return TargetExtraction::Unverifiable;
            }
            return finalize_targets(out.list);
        };
        if !collect_strict_object(obj, &mut out, &mut saw_nested_patch) {
            return TargetExtraction::Unverifiable;
        }
        if let Some(args) = obj.get("arguments")
            && !args.is_null()
        {
            let Some(args_obj) = args.as_object() else {
                return TargetExtraction::Unverifiable;
            };
            if !collect_strict_object(args_obj, &mut out, &mut saw_nested_patch) {
                return TargetExtraction::Unverifiable;
            }
        }
    }
    if let Some(locs) = tool.get("locations").and_then(Value::as_array) {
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
    if let Some(content) = tool.get("content").and_then(Value::as_array) {
        for item in content {
            if item.get("type").and_then(Value::as_str) == Some("diff") {
                let Some(val) = item.get("path").and_then(Value::as_str).map(str::trim) else {
                    return TargetExtraction::Unverifiable;
                };
                if val.is_empty() {
                    return TargetExtraction::Unverifiable;
                }
                if !(saw_nested_patch && val.contains(", ")) {
                    out.push(val);
                }
            }
        }
    }
    finalize_targets(out.list)
}

fn finalize_targets(list: Vec<String>) -> TargetExtraction {
    if list.is_empty() {
        TargetExtraction::Unverifiable
    } else {
        TargetExtraction::Verified(list)
    }
}

fn collect_strict_object(
    obj: &Map<String, Value>,
    out: &mut UniquePaths,
    saw_patch: &mut bool,
) -> bool {
    for key in PATH_KEYS
        .iter()
        .chain(DIR_KEYS.iter())
        .chain(TARGET_MOVE_KEYS.iter())
    {
        if let Some(val) = obj.get(*key)
            && !val.is_null()
        {
            let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return false;
            };
            out.push(s);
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
                if !collect_array_path_item(item, out) {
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

fn collect_array_path_item(item: &Value, out: &mut UniquePaths) -> bool {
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
    found
}
