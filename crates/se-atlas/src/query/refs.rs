//! References to a symbol (or a file), grouped by file with the matching
//! line as context.
//!
//! Candidate files come from the index in two phases, and phase 1 is always
//! ordered first so a common name (`new`, `read`, `run`) never loses a real
//! importer to the per-page scan cap:
//!
//! 1. [`RefAccuracy::ImportedFile`]: the defining files, files whose
//!    resolved imports name a defining file (`imp_target`) and that hold the
//!    name token, and module-source files in a defining file's directory
//!    that hold it. A same-directory prose or data file is name-only.
//! 2. [`RefAccuracy::NameOnly`]: every other file holding the name token.
//!
//! Each page reads at most [`MAX_SCAN_FILES`] files or [`MAX_SCAN_BYTES`]
//! through [`IndexSourceRoot`] custody and keeps only lines where the name
//! stands as a whole identifier. Declaration lines are not references.
use super::{
    Answer, SymbolRef, Target, TargetOf, dir_of, importers, name_postings, page_limit,
    target::{file_symbols, resolve_in, symbol_scope, tightest_enclosing},
};
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::{SymbolKind, is_module_source, is_prose_or_data},
    store::{ReadSnapshot, Reader},
};
use crate::search::{
    Budget, DEFAULT_DEADLINE, FileRead,
    ref_lines::{RefScanSpec, TargetProfile, scan_ref_file},
};
use se_types::code::ReferenceKind;
use std::{collections::HashSet, time::Duration};

pub const DEFAULT_LIMIT: usize = 50;
pub const MAX_LIMIT: usize = 500;
/// Files read per page.
pub const MAX_SCAN_FILES: usize = 25;
/// Bytes read per page.
pub const MAX_SCAN_BYTES: u64 = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefAccuracy {
    /// The file defines the target, imports a defining file, or is module
    /// source in a defining file's directory; it holds the name.
    ImportedFile,
    /// The file only holds the name.
    NameOnly,
}

#[derive(Clone, Debug)]
pub struct RefsRequest {
    pub target: Target,
    /// Reference lines per page, at most [`MAX_LIMIT`]; zero means the default.
    pub limit: usize,
    /// `next_cursor` of the previous page.
    pub cursor: Option<usize>,
    /// `next_lines` of the previous page: reference lines of the cursor's
    /// file it already listed, skipped here.
    pub cursor_lines: usize,
    /// Optional reference kinds to keep; empty keeps all kinds.
    pub kinds: Vec<ReferenceKind>,
    pub deadline: Duration,
}

impl RefsRequest {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            limit: DEFAULT_LIMIT,
            cursor: None,
            cursor_lines: 0,
            kinds: Vec::new(),
            deadline: DEFAULT_DEADLINE,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnclosingSymbol {
    pub key: Vec<u8>,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefLine {
    pub line: u32,
    pub text: String,
    pub kind: ReferenceKind,
    pub enclosing: Option<EnclosingSymbol>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefGroup {
    /// The file's place among the candidates, as a cursor names it.
    pub at: usize,
    pub path: String,
    pub accuracy: RefAccuracy,
    /// Reference lines of this file an earlier page listed before `lines`.
    pub first: usize,
    pub lines: Vec<RefLine>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refs {
    /// The name matched in text.
    pub name: String,
    pub definitions: Vec<SymbolRef>,
    /// The name has more definitions than `definitions` lists; see
    /// [`super::target::MAX_DEFINITIONS`].
    pub definitions_capped: bool,
    pub groups: Vec<RefGroup>,
    /// Confirmed lines left off this page inside files it read.
    pub omitted_lines: usize,
    /// Candidate files across both phases.
    pub candidates: usize,
    /// Phase 1 candidates; they come first.
    pub imported_candidates: usize,
    pub files_read: usize,
    pub files_absent: usize,
    pub files_refused: usize,
    pub files_read_failed: usize,
    /// Files past the full-read limit or a line cap.
    pub files_partly_read: usize,
    /// Where the next page starts; `None` when every candidate was read.
    pub next_cursor: Option<usize>,
    /// Reference lines of the `next_cursor` file this page already listed.
    pub next_lines: usize,
    pub deadline_reached: bool,
}

impl Refs {
    /// The `(cursor, cursor_lines)` that resumes right after line `line` of
    /// group `group`, so a caller that lists only part of a page loses and
    /// repeats nothing. `None` when no such line was listed.
    pub fn resume_after(&self, group: usize, line: usize) -> Option<(usize, usize)> {
        let found = self.groups.get(group)?;
        found.lines.get(line)?;
        let cut = self.next_cursor == Some(found.at) && self.next_lines > 0;
        Some(if line + 1 < found.lines.len() || cut {
            (found.at, found.first + line + 1)
        } else {
            (found.at + 1, 0)
        })
    }
}

struct Candidate {
    file: i64,
    path: String,
    accuracy: RefAccuracy,
}

impl Candidate {
    fn new(file: i64, path: String, accuracy: RefAccuracy) -> Self {
        Self {
            file,
            path,
            accuracy,
        }
    }
}

/// Find references to the target, one page at a time.
pub fn refs(
    reader: &Reader,
    root: &IndexSourceRoot,
    request: &RefsRequest,
) -> Result<Answer<Refs>> {
    let budget = Budget::start(request.deadline);
    let snapshot = reader.snapshot()?;
    let target = match Answer::unresolved(resolve_in(&snapshot, &request.target)?) {
        Ok(target) => target,
        Err(answer) => return Ok(answer),
    };
    let (name, candidates) = candidates(&snapshot, &target)?;
    let (profile, expected_qualifiers) = scan_profile(&snapshot, &target)?;
    drop(snapshot);
    let mut out = Refs {
        imported_candidates: candidates
            .iter()
            .filter(|c| c.accuracy == RefAccuracy::ImportedFile)
            .count(),
        candidates: candidates.len(),
        definitions: target.symbols().to_vec(),
        definitions_capped: target.capped(),
        ..Refs::default()
    };
    let declarations: HashSet<(i64, u32)> = out
        .definitions
        .iter()
        .map(|symbol| (symbol.file.id, symbol.line))
        .collect();
    let case_exact = !target.symbols().is_empty() || name.bytes().any(|b| b.is_ascii_uppercase());
    let spec = RefScanSpec {
        name: &name,
        case_exact,
        profile,
        declarations: &declarations,
        expected_qualifiers: &expected_qualifiers,
        kinds: &request.kinds,
    };
    let limit = page_limit(request.limit, DEFAULT_LIMIT, MAX_LIMIT);
    let (mut kept, mut files, mut bytes) = (0usize, 0usize, 0u64);
    let mut group_files: Vec<i64> = Vec::new();
    let start = request.cursor.unwrap_or(0).min(candidates.len());
    for (at, candidate) in candidates.iter().enumerate().skip(start) {
        if kept >= limit || files >= MAX_SCAN_FILES || bytes >= MAX_SCAN_BYTES {
            out.next_cursor = Some(at);
            out.next_lines = if at == start { request.cursor_lines } else { 0 };
            break;
        }
        if budget.expired() {
            out.deadline_reached = true;
            out.next_cursor = Some(at);
            out.next_lines = if at == start { request.cursor_lines } else { 0 };
            break;
        }
        let first = if at == start { request.cursor_lines } else { 0 };
        let (mut matched, mut lines) = (0usize, Vec::new());
        let read = scan_ref_file(
            root,
            &candidate.path,
            candidate.file,
            candidate.accuracy == RefAccuracy::NameOnly,
            &spec,
            |line, text, kind| {
                matched += 1;
                if matched > first {
                    lines.push(RefLine {
                        line,
                        text,
                        kind,
                        enclosing: None,
                    });
                }
            },
        );
        files += 1;
        tally(&read, &mut out, &mut bytes);
        if lines.is_empty() {
            continue;
        }
        let room = limit - kept;
        let cut = lines.len() > room;
        if cut {
            // The rest of this file starts the next page.
            out.omitted_lines += lines.len() - room;
            lines.truncate(room);
            out.next_cursor = Some(at);
            out.next_lines = first + room;
        }
        kept += lines.len();
        group_files.push(candidate.file);
        out.groups.push(RefGroup {
            at,
            path: candidate.path.clone(),
            accuracy: candidate.accuracy,
            first,
            lines,
        });
        if cut {
            break;
        }
    }
    attach_enclosing(reader, &group_files, &mut out.groups)?;
    out.name = name;
    Ok(Answer::Found(out))
}

fn attach_enclosing(reader: &Reader, group_files: &[i64], groups: &mut [RefGroup]) -> Result<()> {
    if groups.is_empty() {
        return Ok(());
    }
    let snapshot = reader.snapshot()?;
    for (&file_id, group) in group_files.iter().zip(groups) {
        let symbols = file_symbols(&snapshot, file_id)?;
        if symbols.is_empty() {
            continue;
        }
        for line in &mut group.lines {
            if let Some(encl) = tightest_enclosing(&symbols, line.line) {
                line.enclosing = Some(EnclosingSymbol {
                    key: encl.key.clone(),
                    name: encl.name.clone(),
                });
            }
        }
    }
    Ok(())
}

fn scan_profile(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
) -> Result<(TargetProfile, HashSet<String>)> {
    use SymbolKind as S;
    let TargetOf::Symbols { symbols, .. } = target else {
        return Ok((TargetProfile::File, HashSet::new()));
    };
    let (mut quals, mut has_parent) = (HashSet::new(), false);
    for sym in symbols {
        let (parent, scopes) = symbol_scope(snapshot, sym)?;
        has_parent |= parent;
        quals.extend(scopes);
    }
    let ks: Vec<S> = symbols.iter().filter_map(|s| s.kind).collect();
    let all = |f: fn(&S) -> bool| !ks.is_empty() && ks.iter().all(f);
    let profile = if all(|k| matches!(k, S::Function | S::Method | S::Macro)) {
        TargetProfile::Callable(!has_parent && all(|k| *k == S::Function))
    } else if all(|k| matches!(k, S::Struct | S::Enum | S::Interface | S::Class | S::Type)) {
        TargetProfile::Type
    } else {
        TargetProfile::Value
    };
    Ok((profile, quals))
}

fn tally(read: &FileRead, out: &mut Refs, bytes: &mut u64) {
    match read {
        FileRead::Done {
            bytes: read,
            partial,
        } => {
            out.files_read += 1;
            out.files_partly_read += usize::from(*partial);
            *bytes += read;
        }
        FileRead::Absent => out.files_absent += 1,
        FileRead::Refused => out.files_refused += 1,
        FileRead::Failed => out.files_read_failed += 1,
    }
}

/// The name to match and every candidate file, phase 1 first.
fn candidates(snapshot: &ReadSnapshot<'_>, target: &TargetOf) -> Result<(String, Vec<Candidate>)> {
    let defining = target.files();
    let mut imported: Vec<i64> = Vec::new();
    let name = match target.symbols().first() {
        // A file target: its importers, matched on the name they import it by.
        None => {
            imported.extend(importers(snapshot, defining[0].id)?);
            import_name(&defining[0].path)
        }
        Some(symbol) => {
            let postings = name_postings(snapshot, target)?;
            imported.extend(defining.iter().map(|file| file.id));
            for file in &defining {
                imported.extend(
                    importers(snapshot, file.id)?
                        .into_iter()
                        .filter(|importer| postings.contains(importer)),
                );
            }
            let mut seen = HashSet::new();
            imported.retain(|file| seen.insert(*file));
            let mut rest = paths(snapshot, postings.into_iter().filter(|f| !seen.contains(f)))?;
            rest.sort_unstable();
            let dirs: HashSet<&str> = defining.iter().map(|file| dir_of(&file.path)).collect();
            let mut out = paths(snapshot, imported)?
                .into_iter()
                .map(|(path, file)| Candidate::new(file, path, RefAccuracy::ImportedFile))
                .collect::<Vec<_>>();
            let (siblings, others): (Vec<_>, Vec<_>) = rest
                .into_iter()
                .partition(|(path, _)| dirs.contains(dir_of(path)) && is_module_source(path));
            out.extend(
                siblings
                    .into_iter()
                    .map(|(path, file)| Candidate::new(file, path, RefAccuracy::ImportedFile)),
            );
            let code_target = defining.iter().all(|file| is_module_source(&file.path));
            out.extend(
                others
                    .into_iter()
                    .filter(|(path, _)| !code_target || !is_prose_or_data(path))
                    .map(|(path, file)| Candidate::new(file, path, RefAccuracy::NameOnly)),
            );
            return Ok((symbol.name.clone(), out));
        }
    };
    let out = paths(snapshot, imported)?
        .into_iter()
        .map(|(path, file)| Candidate::new(file, path, RefAccuracy::ImportedFile))
        .collect();
    Ok((name, out))
}

/// `(path, id)` of each file, in the order given.
fn paths(
    snapshot: &ReadSnapshot<'_>,
    files: impl IntoIterator<Item = i64>,
) -> Result<Vec<(String, i64)>> {
    let mut path_of = snapshot
        .connection()
        .prepare_cached("SELECT path FROM files WHERE id=?1")?;
    files
        .into_iter()
        .map(|file| Ok((path_of.query_row([file], |row| row.get(0))?, file)))
        .collect()
}

/// The name a file is imported by: its stem, or its directory's name for a
/// module index file. A Rust crate root (`<crate>/src/lib.rs`) is named by
/// its crate, written with `_` for `-`.
fn import_name(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = name.split('.').next().unwrap_or(name);
    if matches!(stem, "mod" | "lib" | "index" | "__init__" | "main") {
        let mut dir = dir_of(path);
        let rust = name.ends_with(".rs");
        if rust && dir.rsplit('/').next() == Some("src") {
            dir = dir_of(dir);
        }
        let parent = dir.rsplit('/').next().unwrap_or(dir);
        if !parent.is_empty() && parent != "src" {
            return if rust {
                parent.replace('-', "_")
            } else {
                parent.to_owned()
            };
        }
    }
    stem.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::fixture::{Repo, TestResult};

    #[test]
    fn importers_are_read_before_name_only_files_under_the_scan_cap() -> TestResult {
        let noise: Vec<(String, String)> = (0..MAX_SCAN_FILES + 5)
            .map(|n| {
                let text = format!("run();\nexport const n{n} = 1;\n");
                (format!("a/noise{n:02}.js"), text)
            })
            .collect();
        let mut files: Vec<(&str, &str)> = noise
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        files.push(("lib/def.js", "export function run() {}\n"));
        files.push((
            "z/user.js",
            "import { run } from '../lib/def.js';\nrun();\n",
        ));
        let repo = Repo::build(&files)?;
        let request = RefsRequest::new(Target::Symbol("run".into()));
        let Answer::Found(found) = refs(&repo.reader()?, &repo.root, &request)? else {
            return Err("run must resolve".into());
        };
        assert_eq!(found.candidates, MAX_SCAN_FILES + 7);
        assert_eq!(
            found.imported_candidates, 2,
            "the defining file and its importer"
        );
        let user = found.groups.iter().find(|group| group.path == "z/user.js");
        let user = user.ok_or("the importer must be read on the first page")?;
        assert_eq!(user.accuracy, RefAccuracy::ImportedFile);
        let lines: Vec<u32> = user.lines.iter().map(|line| line.line).collect();
        assert_eq!(lines, [1, 2]);
        assert_eq!(
            found.groups[0].path, "z/user.js",
            "the declaration is not a reference"
        );
        assert!(
            found.groups[1..]
                .iter()
                .all(|group| group.accuracy == RefAccuracy::NameOnly)
        );
        assert_eq!(found.files_read, MAX_SCAN_FILES);
        assert_eq!(found.next_cursor, Some(MAX_SCAN_FILES));
        Ok(())
    }
}
