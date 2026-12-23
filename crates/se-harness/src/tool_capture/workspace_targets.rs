//! Fail-closed target path extraction for ACP workspace-containment checks
//! and Owner approval summaries.
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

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

/// Whether `raw` names a field this module reads one target or folder from.
pub(crate) fn is_path_key(raw: &str) -> bool {
    matches_any_norm(raw, &PATH_KEYS_NORM)
        || matches_any_norm(raw, &TARGET_MOVE_KEYS_NORM)
        || matches_any_norm(raw, &TARGET_DIR_KEYS_NORM)
        || matches_any_norm(raw, &BASE_DIR_KEYS_NORM)
}

/// Whether `raw` names the folder a tool works in.
pub(crate) fn is_base_dir_key(raw: &str) -> bool {
    matches_any_norm(raw, &BASE_DIR_KEYS_NORM)
}

/// One real target discovered in a tool call: a single human-facing `display`
/// label paired with every raw, prefixed, and joined `check_paths` form that
/// containment must verify.
pub(crate) struct InspectedTarget {
    pub(crate) display: String,
    pub(crate) check_paths: Vec<String>,
}

/// Unified result of a single walk over an ACP tool call: carries whether
/// strict enforcement verified every recognized field, grouped real targets
/// (each with one display label and all containment forms), and base/directory
/// containment paths.
pub(crate) struct TargetInspection {
    pub(crate) verified: bool,
    pub(crate) truncated: bool,
    pub(crate) targets: Vec<InspectedTarget>,
    pub(crate) base_dirs: Vec<String>,
    pub(crate) has_patch: bool,
}

impl TargetInspection {
    pub(crate) fn display_paths(&self) -> Vec<String> {
        self.targets.iter().map(|t| t.display.clone()).collect()
    }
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

struct RawTarget {
    display: String,
    forms: UniquePaths,
}

struct GroupedTargets {
    list: Vec<RawTarget>,
    index: BTreeMap<String, usize>,
}

impl GroupedTargets {
    fn new() -> Self {
        Self {
            list: Vec::new(),
            index: BTreeMap::new(),
        }
    }

    fn push_with_form(&mut self, display: &str, form: &str) {
        let display = display.trim();
        let form = form.trim();
        if display.is_empty() {
            return;
        }
        let idx = if let Some(&existing) = self.index.get(display) {
            existing
        } else {
            let idx = self.list.len();
            self.index.insert(display.to_owned(), idx);
            self.list.push(RawTarget {
                display: display.to_owned(),
                forms: UniquePaths::new(),
            });
            idx
        };
        self.list[idx].forms.push(display);
        if !form.is_empty() {
            self.list[idx].forms.push(form);
        }
    }

    fn push(&mut self, path: &str) {
        self.push_with_form(path, path);
    }
}

struct Extracted {
    targets: GroupedTargets,
    target_dirs: UniquePaths,
    bases: UniquePaths,
    saw_patch: bool,
    strict_ok: bool,
}

impl Extracted {
    fn new() -> Self {
        Self {
            targets: GroupedTargets::new(),
            target_dirs: UniquePaths::new(),
            bases: UniquePaths::new(),
            saw_patch: false,
            strict_ok: true,
        }
    }
}

/// Parse a `*** ...` patch header line with flexible internal whitespace
/// (matching Hermes's `\*\*\*\s*(Add|Update|Delete)\s+File:\s*(.+)` and
/// `\*\*\*\s*Move\s+to:\s*(.+)` regexes). Returns `true` when the line was
/// a `***` line (handled), `false` otherwise; sets `strict_ok = false` on
/// unknown or malformed column-0 `***` headers.
fn parse_star_header(
    line: &str,
    trimmed: &str,
    out: &mut GroupedTargets,
    parsed_any: &mut bool,
    strict_ok: &mut bool,
) -> bool {
    let Some(rest) = trimmed.strip_prefix("***") else {
        return false;
    };
    let rest = rest.trim_start();
    if let Some((head, value)) = rest.split_once(':') {
        let words: Vec<&str> = head.split_whitespace().collect();
        if words.len() == 2 {
            let (a, b) = (words[0], words[1]);
            if (a.eq_ignore_ascii_case("add")
                || a.eq_ignore_ascii_case("update")
                || a.eq_ignore_ascii_case("delete"))
                && b.eq_ignore_ascii_case("file")
            {
                push_patch_candidate(out, value, parsed_any, strict_ok);
                return true;
            }
            if a.eq_ignore_ascii_case("move") && b.eq_ignore_ascii_case("to") {
                push_patch_candidate(out, value, parsed_any, strict_ok);
                return true;
            }
            if a.eq_ignore_ascii_case("move") && b.eq_ignore_ascii_case("file") {
                if let Some((lhs, rhs)) = value.split_once("->") {
                    push_patch_candidate(out, lhs, parsed_any, strict_ok);
                    push_patch_candidate(out, rhs, parsed_any, strict_ok);
                } else {
                    *strict_ok = false;
                }
                return true;
            }
        }
    }
    let words: Vec<&str> = rest.split_whitespace().collect();
    if (words.len() == 2
        && (words[0].eq_ignore_ascii_case("begin") || words[0].eq_ignore_ascii_case("end"))
        && words[1].eq_ignore_ascii_case("patch"))
        || (words.len() == 3
            && words[0].eq_ignore_ascii_case("end")
            && words[1].eq_ignore_ascii_case("of")
            && words[2].eq_ignore_ascii_case("file"))
    {
        return true;
    }
    if line.starts_with("***") {
        *strict_ok = false;
    }
    true
}

/// Extract target file paths from apply_patch / unified diff / git rename
/// headers in a single pass. `a/`/`b/` prefixes record the stripped path as
/// `display` while keeping both raw and stripped forms in `forms` so real
/// `a/` or `b/` directories are never mischecked.
fn parse_patch_into(patch: &str, out: &mut GroupedTargets, strict_ok: &mut bool) {
    let mut parsed_any = false;
    for line in patch.lines() {
        let trimmed = line.trim();
        if parse_star_header(line, trimmed, out, &mut parsed_any, strict_ok) {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("diff --git ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() != 2 {
                *strict_ok = false;
                continue;
            }
            push_prefixed_diff(out, parts[0], "a/", &mut parsed_any, strict_ok);
            push_prefixed_diff(out, parts[1], "b/", &mut parsed_any, strict_ok);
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
            push_prefixed_diff(out, path, prefix, &mut parsed_any, strict_ok);
            continue;
        }
        if let Some(rest) = trimmed
            .strip_prefix("rename from ")
            .or_else(|| trimmed.strip_prefix("rename to "))
            .or_else(|| trimmed.strip_prefix("copy from "))
            .or_else(|| trimmed.strip_prefix("copy to "))
        {
            push_patch_candidate(out, rest, &mut parsed_any, strict_ok);
        }
    }
    if !parsed_any {
        *strict_ok = false;
    }
}

fn push_patch_candidate(
    out: &mut GroupedTargets,
    raw: &str,
    parsed_any: &mut bool,
    strict_ok: &mut bool,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        *strict_ok = false;
        return;
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        *strict_ok = false;
        return;
    }
    out.push(trimmed);
    *parsed_any = true;
}

fn push_prefixed_diff(
    out: &mut GroupedTargets,
    raw: &str,
    prefix: &str,
    parsed_any: &mut bool,
    strict_ok: &mut bool,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return;
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        *strict_ok = false;
        return;
    }
    if let Some(stripped) = trimmed.strip_prefix(prefix) {
        if stripped.trim().is_empty() {
            *strict_ok = false;
            out.push(trimmed);
        } else {
            out.push_with_form(stripped, trimmed);
        }
    } else {
        out.push(trimmed);
    }
    *parsed_any = true;
}

/// Walk an ACP tool call once to produce both strict verification status and
/// grouped real targets for containment checks and Owner approval summaries.
pub(crate) fn inspect_target_paths(tool: &Value) -> TargetInspection {
    inspect_target_paths_chain(std::iter::once(tool))
}

/// Walk a correlated sequence of ACP tool call frames in one pass without
/// cloning JSON arrays so earlier `rawInput`, `locations`, or `content` targets
/// and base directories cannot disappear before workspace verification.
pub(crate) fn inspect_target_paths_chain<'a>(
    tools: impl IntoIterator<Item = &'a Value>,
) -> TargetInspection {
    let mut acc = Extracted::new();
    for tool in tools {
        inspect_into(tool, &mut acc);
    }
    finalize_inspection(acc)
}

fn inspect_into(tool: &Value, acc: &mut Extracted) {
    if let Some(raw) = tool.get("rawInput")
        && !raw.is_null()
    {
        if let Some(obj) = raw.as_object() {
            collect_object(obj, acc);
            for (key, args) in obj {
                if eq_key_norm(key, "arguments") && !args.is_null() {
                    if let Some(args_obj) = args.as_object() {
                        collect_object(args_obj, acc);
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
                    Some(val) if !val.is_empty() => acc.targets.push(val),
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
                                        acc.targets.push(p);
                                    }
                                }
                            } else {
                                acc.targets.push(val);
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

/// Resolve each grouped target once into one `display` label and all strict
/// `check_paths` (raw, prefixed, and joined against `bases` and `target_dirs`).
/// Base directories stay in `base_dirs` so containment always checks them
/// without polluting `display_paths` when no target exists.
/// Upper bound on total expanded paths produced during target inspection so
/// correlated histories cannot trigger quadratic base * target expansion under
/// the session lock. Exceeding this bound fails closed (`verified = false`).
const MAX_CHECK_PATHS: usize = 512;

struct PathBudget {
    total: usize,
    truncated: bool,
}

fn push_bounded(
    out: &mut UniquePaths,
    candidate: &str,
    budget: &mut PathBudget,
    strict_ok: &mut bool,
) -> bool {
    let before = out.list.len();
    if budget.total >= MAX_CHECK_PATHS {
        *strict_ok = false;
        budget.truncated = true;
        return false;
    }
    out.push(candidate);
    if out.list.len() > before {
        budget.total += 1;
    }
    true
}

fn resolve_target_dirs(
    acc: &mut Extracted,
    budget: &mut PathBudget,
) -> (UniquePaths, Vec<InspectedTarget>) {
    let mut resolved_dirs = UniquePaths::new();
    let mut dir_records = Vec::new();
    'dirs: for td in &acc.target_dirs.list {
        let mut forms = UniquePaths::new();
        if !push_bounded(&mut forms, td, budget, &mut acc.strict_ok) {
            break 'dirs;
        }
        resolved_dirs.push(td);
        let mut display = td.clone();
        let mut joined_first = false;
        if is_relative_target(td) {
            for base in &acc.bases.list {
                let Some(joined) = join_utf8_path(base, td) else {
                    acc.strict_ok = false;
                    continue;
                };
                if !push_bounded(&mut forms, &joined, budget, &mut acc.strict_ok) {
                    dir_records.push(InspectedTarget {
                        display,
                        check_paths: forms.list,
                    });
                    break 'dirs;
                }
                resolved_dirs.push(&joined);
                if !joined_first {
                    display = joined;
                    joined_first = true;
                }
            }
        }
        dir_records.push(InspectedTarget {
            display,
            check_paths: forms.list,
        });
    }
    (resolved_dirs, dir_records)
}

fn finalize_inspection(mut acc: Extracted) -> TargetInspection {
    if acc.targets.list.is_empty() && acc.target_dirs.list.is_empty() {
        acc.strict_ok = false;
    }
    let mut budget = PathBudget {
        total: 0,
        truncated: false,
    };
    let mut base_dirs = UniquePaths::new();
    for base in &acc.bases.list {
        if !push_bounded(&mut base_dirs, base, &mut budget, &mut acc.strict_ok) {
            break;
        }
    }
    let (resolved_dirs, dir_records) = resolve_target_dirs(&mut acc, &mut budget);

    let mut targets = Vec::new();
    if acc.targets.list.is_empty() {
        targets = dir_records;
    } else {
        for rec in &dir_records {
            for p in &rec.check_paths {
                base_dirs.push(p);
            }
        }
        let primary_dir = dir_records.first().map(|d| d.display.as_str());
        let primary_base = acc.bases.list.first().map(String::as_str);
        'targets: for raw in acc.targets.list {
            let mut check = UniquePaths::new();
            let mut capped = false;
            'forms: for form in &raw.forms.list {
                if !push_bounded(&mut check, form, &mut budget, &mut acc.strict_ok) {
                    capped = true;
                    break 'forms;
                }
                if is_relative_target(form) {
                    for prefix in acc.bases.list.iter().chain(resolved_dirs.list.iter()) {
                        let Some(joined) = join_utf8_path(prefix, form) else {
                            acc.strict_ok = false;
                            continue;
                        };
                        if !push_bounded(&mut check, &joined, &mut budget, &mut acc.strict_ok) {
                            capped = true;
                            break 'forms;
                        }
                    }
                }
            }
            let display = if is_relative_target(&raw.display) {
                primary_dir
                    .and_then(|d| join_utf8_path(d, &raw.display))
                    .or_else(|| primary_base.and_then(|b| join_utf8_path(b, &raw.display)))
                    .unwrap_or(raw.display)
            } else {
                raw.display
            };
            if !check.list.is_empty() {
                targets.push(InspectedTarget {
                    display,
                    check_paths: check.list,
                });
            }
            if capped {
                break 'targets;
            }
        }
    }
    TargetInspection {
        verified: acc.strict_ok,
        truncated: budget.truncated,
        targets,
        base_dirs: base_dirs.list,
        has_patch: acc.saw_patch,
    }
}

fn collect_keys(
    obj: &Map<String, Value>,
    keys: &[&str],
    strict_ok: &mut bool,
    mut push: impl FnMut(&str),
) -> bool {
    let mut found = false;
    for (key, val) in obj {
        if matches_any_norm(key, keys) && !val.is_null() {
            match val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => {
                    push(s);
                    found = true;
                }
                None => *strict_ok = false,
            }
        }
    }
    found
}

fn collect_object(obj: &Map<String, Value>, acc: &mut Extracted) {
    let _ = collect_keys(obj, &PATH_KEYS_NORM, &mut acc.strict_ok, |s| {
        acc.targets.push(s)
    });
    let _ = collect_keys(obj, &TARGET_MOVE_KEYS_NORM, &mut acc.strict_ok, |s| {
        acc.targets.push(s)
    });
    let _ = collect_keys(obj, &TARGET_DIR_KEYS_NORM, &mut acc.strict_ok, |s| {
        acc.target_dirs.push(s)
    });
    let _ = collect_keys(obj, &BASE_DIR_KEYS_NORM, &mut acc.strict_ok, |s| {
        acc.bases.push(s)
    });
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
                parse_patch_into(patch, &mut acc.targets, &mut acc.strict_ok);
            } else {
                acc.strict_ok = false;
            }
        }
    }
}

fn collect_array_path_item(item: &Value, acc: &mut Extracted) {
    if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        acc.targets.push(s);
        return;
    }
    let Some(obj) = item.as_object() else {
        acc.strict_ok = false;
        return;
    };
    let f_path = collect_keys(obj, &PATH_KEYS_NORM, &mut acc.strict_ok, |s| {
        acc.targets.push(s)
    });
    let f_move = collect_keys(obj, &TARGET_MOVE_KEYS_NORM, &mut acc.strict_ok, |s| {
        acc.targets.push(s)
    });
    let f_dir = collect_keys(obj, &TARGET_DIR_KEYS_NORM, &mut acc.strict_ok, |s| {
        acc.target_dirs.push(s)
    });
    let _ = collect_keys(obj, &BASE_DIR_KEYS_NORM, &mut acc.strict_ok, |s| {
        acc.bases.push(s)
    });
    if !(f_path || f_move || f_dir) {
        acc.strict_ok = false;
    }
}
