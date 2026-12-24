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
//! A file whose imports or own declaration bind the name to a definition
//! outside the target is no candidate, and when the target names several
//! defining files each group says which one it reaches.
//!
//! Uses of functions and methods are not looked for this way: the call trace
//! says what each line means ([`super::trace`]), so a method is not credited
//! with calls of another type's. What it cannot settle is name-only.
//!
//! Each page reads at most [`MAX_SCAN_FILES`] files or [`MAX_SCAN_BYTES`]
//! through [`IndexSourceRoot`] custody and keeps only lines where the name
//! stands as a whole identifier. Declaration lines are not references.
use super::{
    Answer, SymbolRef, Target, TargetOf, WalkStop, dir_of,
    homonyms::bound_elsewhere,
    importers, match_qualifiers, matched_symbol_entries, name_postings, page_limit,
    profile::{declaring_lines, owner_holders, scan_profile},
    symbol_importers_with_chains,
    target::{file_symbols, resolve_in, tightest_enclosing},
    trace::{self, Used},
};
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::{Grammar, SymbolKind, is_module_source, is_prose_or_data, same_family},
    store::{ReadSnapshot, Reader},
};
use crate::search::{
    Budget, DEFAULT_DEADLINE, FileRead,
    ref_lines::{MemberFilter, RefScanSpec, TargetProfile, scan_ref_file},
};
use se_types::code::ReferenceKind;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    time::Duration,
};

pub const DEFAULT_LIMIT: usize = 50;
pub const MAX_LIMIT: usize = 500;
/// Files read per page.
pub const MAX_SCAN_FILES: usize = 25;
/// Bytes read per page.
pub const MAX_SCAN_BYTES: u64 = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefAccuracy {
    /// The file defines the target, imports a defining file, or is module
    /// source in a defining file's directory; it holds the name. For a
    /// function, scope, import or the receiver's type settles each line.
    ImportedFile,
    /// The file only holds the name, or nothing settles whose it is.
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
    /// The one defining file it reaches, when the target names several.
    pub definition: Option<String>,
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
    /// A re-export traversal hit the hop or barrel cap before exhausting every importer.
    pub traversal_truncated: bool,
    /// The defining file whose users cannot be followed, when nothing proven
    /// was found: unknown, not none.
    pub unfollowed: Option<String>,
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

    /// Keep the lines of `groups` the request's page holds, and where the
    /// next one starts.
    fn keep_page(&mut self, groups: Vec<RefGroup>, request: &RefsRequest) {
        let mut room = page_limit(request.limit, DEFAULT_LIMIT, MAX_LIMIT);
        let start = request.cursor.unwrap_or(0);
        for mut group in groups.into_iter().skip(start) {
            if room == 0 {
                self.next_cursor = Some(group.at);
                return;
            }
            if group.at == start {
                group.first = request.cursor_lines.min(group.lines.len());
                group.lines.drain(..group.first);
            }
            let over = group.lines.len().saturating_sub(room);
            group.lines.truncate(room);
            room -= group.lines.len();
            if over > 0 {
                self.omitted_lines = over;
                self.next_cursor = Some(group.at);
                self.next_lines = group.first + group.lines.len();
            }
            if !group.lines.is_empty() {
                self.groups.push(group);
            }
            if over > 0 {
                return;
            }
        }
    }
}

struct Candidate {
    file: i64,
    path: String,
    accuracy: RefAccuracy,
    match_names: Vec<String>,
    extra_qualifiers: HashSet<String>,
    definition: Option<String>,
}

impl Candidate {
    fn new(
        file: i64,
        path: String,
        accuracy: RefAccuracy,
        match_names: Vec<String>,
        extra_qualifiers: HashSet<String>,
    ) -> Self {
        Self {
            file,
            path,
            accuracy,
            match_names,
            extra_qualifiers,
            definition: None,
        }
    }
}

/// Find references to the target, one page at a time.
pub fn refs(
    reader: &Reader,
    root: &IndexSourceRoot,
    request: &RefsRequest,
) -> Result<Answer<Refs>> {
    refs_with_hook(reader, root, request, || {})
}

fn refs_with_hook(
    reader: &Reader,
    root: &IndexSourceRoot,
    request: &RefsRequest,
    after_candidates: impl FnOnce(),
) -> Result<Answer<Refs>> {
    let budget = Budget::start(request.deadline);
    let snapshot = reader.snapshot()?;
    let target = match Answer::unresolved(resolve_in(&snapshot, &request.target)?) {
        Ok(target) => target,
        Err(answer) => return Ok(answer),
    };
    if trace::followed(target.symbols()) {
        return Ok(Answer::Found(traced(&snapshot, root, &target, request)?));
    }
    let cand = candidates(&snapshot, &target, &budget)?;
    let (name, candidates, walk_stop) = (cand.name, cand.candidates, cand.walk_stop);
    let (profile, expected_qualifiers) = scan_profile(&snapshot, &target)?;
    after_candidates();
    let mut out = Refs {
        imported_candidates: candidates
            .iter()
            .filter(|c| c.accuracy == RefAccuracy::ImportedFile)
            .count(),
        candidates: candidates.len(),
        definitions: target.symbols().to_vec(),
        definitions_capped: target.capped(),
        deadline_reached: walk_stop.deadline_reached,
        traversal_truncated: walk_stop.truncated,
        ..Refs::default()
    };
    let declarations = declaring_lines(&snapshot, &target)?;
    let ctx = ScanContext {
        root,
        default_name: &name,
        is_symbol: !target.symbols().is_empty(),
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
        let (read, mut lines) = scan_candidate(&ctx, candidate, first);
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
            definition: candidate.definition.clone(),
            first,
            lines,
        });
        if cut {
            break;
        }
    }
    attach_enclosing(&snapshot, &group_files, &mut out.groups)?;
    if request.cursor.is_none() && !out.groups.iter().any(proven) {
        out.unfollowed = super::unfollowed(target.files());
    }
    out.name = name;
    Ok(Answer::Found(out))
}

/// Every line that uses the functions of `target`, a page of them.
fn traced(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    target: &TargetOf,
    request: &RefsRequest,
) -> Result<Refs> {
    // What is not settled by then still gets listed in the time left.
    let clock = Budget::start(request.deadline * 4 / 5);
    let last = Budget::start(request.deadline);
    let (uses, reads) = trace::uses(snapshot, root, target.symbols(), (&clock, &last))?;
    let several = target.files().len() > 1;
    let mut groups: Vec<RefGroup> = Vec::new();
    let kept = |used: &Used| request.kinds.is_empty() || request.kinds.contains(&used.kind);
    for used in uses.into_iter().filter(kept) {
        let accuracy = match used.certain {
            true => RefAccuracy::ImportedFile,
            false => RefAccuracy::NameOnly,
        };
        let only = used.reaches.first().filter(|_| used.reaches.len() == 1);
        let definition = only.filter(|_| several).map(|path| path.to_string());
        let line = RefLine {
            line: used.line,
            text: used.text,
            kind: used.kind,
            enclosing: used.within.map(|(key, name)| EnclosingSymbol { key, name }),
        };
        match groups.last_mut().filter(|group| {
            group.path == *used.path && group.accuracy == accuracy && group.definition == definition
        }) {
            Some(group) => group.lines.push(line),
            None => groups.push(RefGroup {
                at: groups.len(),
                path: used.path.to_string(),
                accuracy,
                definition,
                first: 0,
                lines: vec![line],
            }),
        }
    }
    let settled = groups.iter().filter(|group| proven(group)).count();
    let mut out = Refs {
        name: target
            .symbols()
            .first()
            .map_or(String::new(), |s| s.name.clone()),
        definitions: target.symbols().to_vec(),
        definitions_capped: target.capped(),
        candidates: reads.read + reads.unread + reads.unreadable + reads.refused,
        imported_candidates: settled,
        files_read: reads.read,
        files_refused: reads.refused,
        files_read_failed: reads.unreadable,
        files_partly_read: reads.partly,
        traversal_truncated: reads.unread > 0,
        deadline_reached: clock.expired(),
        unfollowed: super::unfollowed(target.files()).filter(|_| settled == 0),
        ..Refs::default()
    };
    out.keep_page(groups, request);
    if out.deadline_reached && out.groups.is_empty() {
        // The page asked for was not reached; it is still the next one.
        (out.next_cursor, out.next_lines) = (request.cursor, request.cursor_lines);
    }
    Ok(out)
}

fn proven(group: &RefGroup) -> bool {
    group.accuracy == RefAccuracy::ImportedFile
}

struct ScanContext<'a> {
    root: &'a IndexSourceRoot,
    default_name: &'a str,
    is_symbol: bool,
    profile: TargetProfile,
    declarations: &'a HashSet<(i64, u32)>,
    expected_qualifiers: &'a HashSet<String>,
    kinds: &'a [ReferenceKind],
}

pub(crate) fn decode_scan_names<'a>(
    match_names: &'a [String],
    default_name: &'a str,
    is_symbol: bool,
) -> Vec<(&'a str, bool, MemberFilter<'a>)> {
    if match_names.is_empty() {
        let exact = is_symbol || default_name.bytes().any(|b| b.is_ascii_uppercase());
        return vec![(default_name, exact, MemberFilter::Any)];
    }
    match_names
        .iter()
        .map(|name| {
            let (scan, member_filter) = if let Some(spelling) = name.strip_prefix(".=") {
                ("default", MemberFilter::DynamicSpelling(spelling))
            } else if let Some(rest) = name.strip_prefix(':') {
                match rest.split_once(':') {
                    Some((ns, member)) => (member, MemberFilter::Namespace(ns)),
                    None => (rest, MemberFilter::Any),
                }
            } else if let Some(rest) = name.strip_prefix('.') {
                match rest.split_once('.') {
                    Some((recv, member)) => (member, MemberFilter::Receiver(recv)),
                    None => (rest, MemberFilter::Any),
                }
            } else {
                (name.as_str(), MemberFilter::Any)
            };
            let exact = is_symbol || scan.bytes().any(|b| b.is_ascii_uppercase());
            (scan, exact, member_filter)
        })
        .collect()
}

fn scan_candidate(
    ctx: &ScanContext<'_>,
    candidate: &Candidate,
    first: usize,
) -> (FileRead, Vec<RefLine>) {
    let names = decode_scan_names(&candidate.match_names, ctx.default_name, ctx.is_symbol);
    let merged_quals;
    let expected_qualifiers = if candidate.extra_qualifiers.is_empty() {
        ctx.expected_qualifiers
    } else {
        merged_quals = ctx
            .expected_qualifiers
            .union(&candidate.extra_qualifiers)
            .cloned()
            .collect();
        &merged_quals
    };
    let spec = RefScanSpec {
        names: &names,
        profile: ctx.profile,
        declarations: ctx.declarations,
        expected_qualifiers,
        kinds: ctx.kinds,
    };
    let (mut matched, mut lines) = (0usize, Vec::new());
    let read = scan_ref_file(
        ctx.root,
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
    (read, lines)
}

fn attach_enclosing(
    snapshot: &ReadSnapshot<'_>,
    group_files: &[i64],
    groups: &mut [RefGroup],
) -> Result<()> {
    if groups.is_empty() {
        return Ok(());
    }
    for (&file_id, group) in group_files.iter().zip(groups) {
        let symbols = file_symbols(snapshot, file_id)?;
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

struct CandidateSet {
    name: String,
    candidates: Vec<Candidate>,
    walk_stop: WalkStop,
}

/// The name to match, every candidate file (phase 1 first), and traversal bounds status.
fn candidates(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    budget: &Budget,
) -> Result<CandidateSet> {
    let defining = target.files();
    if let Some(symbol) = target.symbols().first() {
        return symbol_candidates(snapshot, target, symbol, &defining, budget);
    }
    let (imps, walk_stop) = importers(
        snapshot,
        defining[0].id,
        super::WalkBounds::new(Some(budget)),
    )?;
    let out = paths(snapshot, imps)?
        .into_iter()
        .map(|(path, file)| {
            Candidate::new(
                file,
                path,
                RefAccuracy::ImportedFile,
                Vec::new(),
                HashSet::new(),
            )
        })
        .collect();
    Ok(CandidateSet {
        name: import_name(&defining[0].path),
        candidates: out,
        walk_stop,
    })
}

/// The files verified to import a symbol, and what each calls it.
#[derive(Default)]
struct SymbolImporters<'a> {
    files: Vec<i64>,
    /// Importers of a defining file that do not import the symbol.
    rejected: HashSet<i64>,
    names: HashMap<i64, BTreeSet<String>>,
    quals: HashMap<i64, HashSet<String>>,
    /// The defining files each importer reaches.
    origins: HashMap<i64, BTreeSet<&'a str>>,
    walk_stop: WalkStop,
}

fn symbol_import_sites<'a>(
    snapshot: &ReadSnapshot<'_>,
    symbol: &SymbolRef,
    defining: &[&'a super::FileRef],
    postings: &HashSet<i64>,
    budget: &Budget,
) -> Result<SymbolImporters<'a>> {
    let mut postings_cache: HashMap<String, HashSet<i64>> =
        HashMap::from([(symbol.name.to_lowercase(), postings.clone())]);
    let mut out = SymbolImporters::default();
    for file in defining {
        out.files.push(file.id);
        out.origins.entry(file.id).or_default().insert(&file.path);
        let names = out.names.entry(file.id).or_default();
        names.insert(symbol.name.clone());
    }
    for file in defining {
        if budget.expired() {
            out.walk_stop.deadline_reached = true;
            break;
        }
        let (sym_imps, stop) = symbol_importers_with_chains(
            snapshot,
            file.id,
            &symbol.name,
            super::WalkBounds::new(Some(budget)),
        )?;
        out.walk_stop.merge(stop);
        for (importer, match_chains) in sym_imps {
            if budget.expired() {
                out.walk_stop.deadline_reached = true;
                break;
            }
            let entries =
                matched_symbol_entries(snapshot, &mut postings_cache, importer, &match_chains)?;
            if entries.is_empty() {
                out.rejected.insert(importer);
                continue;
            }
            out.files.push(importer);
            out.origins.entry(importer).or_default().insert(&file.path);
            let names = out.names.entry(importer).or_default();
            let quals = out.quals.entry(importer).or_default();
            for (sym_match, chain) in entries {
                names.insert(sym_match.encoded_scan());
                quals.extend(match_qualifiers(snapshot, [sym_match], chain)?);
            }
        }
        if out.walk_stop.deadline_reached {
            break;
        }
    }
    let mut seen = HashSet::new();
    out.files.retain(|file| seen.insert(*file));
    Ok(out)
}

fn symbol_candidates(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    symbol: &SymbolRef,
    defining: &[&super::FileRef],
    budget: &Budget,
) -> Result<CandidateSet> {
    let postings = name_postings(snapshot, target)?;
    let SymbolImporters {
        files: imported,
        rejected,
        names: mut imported_names,
        quals: mut imported_quals,
        origins,
        walk_stop,
    } = symbol_import_sites(snapshot, symbol, defining, &postings, budget)?;
    let mut seen: HashSet<i64> = imported.iter().copied().chain(rejected).collect();
    seen.extend(bound_elsewhere(snapshot, target, &postings, budget)?);
    let mut rest = paths(snapshot, postings.into_iter().filter(|f| !seen.contains(f)))?;
    rest.sort_unstable();
    let dirs: HashSet<&str> = defining.iter().map(|file| dir_of(&file.path)).collect();
    let mut out: Vec<Candidate> = paths(snapshot, imported)?
        .into_iter()
        .map(|(path, file)| {
            let names = imported_names
                .remove(&file)
                .map(|s| s.into_iter().collect())
                .unwrap_or_else(|| vec![symbol.name.clone()]);
            let quals = imported_quals.remove(&file).unwrap_or_default();
            let mut candidate = Candidate::new(file, path, RefAccuracy::ImportedFile, names, quals);
            candidate.definition = origins
                .get(&file)
                .filter(|reached| defining.len() > 1 && reached.len() == 1)
                .and_then(|reached| reached.first())
                .map(|path| (*path).to_owned());
            candidate
        })
        .collect();
    let (siblings, others): (Vec<_>, Vec<_>) = rest.into_iter().partition(|(path, _)| {
        dirs.contains(dir_of(path))
            && is_module_source(path)
            && defining.iter().any(|file| same_family(&file.path, path))
    });
    out.extend(siblings.into_iter().map(|(path, file)| {
        Candidate::new(
            file,
            path,
            RefAccuracy::ImportedFile,
            vec![symbol.name.clone()],
            HashSet::new(),
        )
    }));
    let code_target = defining.iter().all(|file| is_module_source(&file.path));
    let (holders, others) = split_by_owner(snapshot, target, others)?;
    out.extend(
        holders
            .into_iter()
            .chain(others)
            .filter(|(path, _)| !code_target || !is_prose_or_data(path))
            .map(|(path, file)| {
                Candidate::new(
                    file,
                    path,
                    RefAccuracy::NameOnly,
                    vec![symbol.name.clone()],
                    HashSet::new(),
                )
            }),
    );
    Ok(CandidateSet {
        name: symbol.name.clone(),
        candidates: out,
        walk_stop,
    })
}

type Paths = Vec<(String, i64)>;

/// Files that also name the type a member belongs to, then the rest. In a
/// language where no enum value is used without its enum there is no rest for
/// one; any other target is left as it is.
fn split_by_owner(
    snapshot: &ReadSnapshot<'_>,
    target: &TargetOf,
    files: Paths,
) -> Result<(Paths, Paths)> {
    let Some(holding) = owner_holders(snapshot, target)? else {
        return Ok((files, Vec::new()));
    };
    let (holders, mut rest): (Paths, Paths) = files
        .into_iter()
        .partition(|(_, file)| holding.contains(file));
    let alone = |symbol: &SymbolRef| {
        symbol.kind == Some(SymbolKind::Field) || !names_enum(&symbol.file.path)
    };
    if !target.symbols().iter().any(alone) {
        rest.clear();
    }
    Ok((holders, rest))
}

/// Whether code of the language of `path` spells an enum with its values.
fn names_enum(path: &str) -> bool {
    matches!(
        Grammar::detect(path).base(),
        Grammar::Rust
            | Grammar::TypeScript
            | Grammar::JavaScript
            | Grammar::Python
            | Grammar::CSharp
    )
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
                let text = format!("new Run();\nexport const n{n} = 1;\n");
                (format!("a/noise{n:02}.js"), text)
            })
            .collect();
        let mut files: Vec<(&str, &str)> = noise
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        files.push(("lib/def.js", "export class Run {}\n"));
        files.push((
            "z/user.js",
            "import { Run } from '../lib/def.js';\nnew Run();\n",
        ));
        let repo = Repo::build(&files)?;
        let request = RefsRequest::new(Target::Symbol("Run".into()));
        let Answer::Found(found) = refs(&repo.reader()?, &repo.root, &request)? else {
            return Err("Run must resolve".into());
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

    #[test]
    fn enclosing_symbols_read_from_the_same_snapshot_as_candidates() -> TestResult {
        let mut repo = Repo::build(&[
            ("src/def.rs", "pub fn target() {}\n"),
            (
                "src/caller.rs",
                "use crate::def::target;\nfn original_enclosing() {\n    target();\n}\n",
            ),
        ])?;
        let reader = repo.reader()?;
        let scan_root = IndexSourceRoot::open(repo.root.physical_root())?;
        let request = RefsRequest::new(Target::Symbol("target".into()));
        let mut edit_error: Option<String> = None;
        let Answer::Found(found) = refs_with_hook(&reader, &scan_root, &request, || {
            if let Err(err) = repo.edit(
                "src/caller.rs",
                "use crate::def::target;\nfn mutated_generation_enclosing() {\n    target();\n}\n",
            ) {
                edit_error = Some(err.to_string());
            }
        })?
        else {
            return Err("target must resolve".into());
        };
        if let Some(err) = edit_error {
            return Err(err.into());
        }
        let caller = found
            .groups
            .iter()
            .find(|g| g.path == "src/caller.rs")
            .ok_or("src/caller.rs missing")?;
        let call = caller
            .lines
            .iter()
            .find(|l| l.line == 3)
            .ok_or("call line 3 missing")?;
        assert_eq!(
            call.enclosing.as_ref().map(|e| e.name.as_str()),
            Some("original_enclosing"),
            "enclosing symbol must come from the same snapshot as candidate lookup"
        );
        Ok(())
    }
}
