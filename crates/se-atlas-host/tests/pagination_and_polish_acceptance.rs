#![forbid(unsafe_code)]
//! Reviewer acceptance tests for exact byte-budget paging, mid-file line-offset
//! resume in `refs`, resumed-page deadline edge cases, `changes` byte-budget
//! paging, `outline` byte-budget trimming, and `impact` accuracy and deadline.

mod support;

use se_atlas::index::{
    custody::IndexSourceRoot,
    store::{BuildOptions, Reader, Store, StoreIdentity},
};
use se_atlas::query::{Answer as Found, Target, refs::RefsRequest};
use se_atlas::{
    render::{self, HITS_PER_FILE},
    search::Signal,
};
use se_types::{
    Cursor, Detail, Page, Read, SeError, StopReason,
    code::{
        Accuracy, AtlasCursor, AtlasTarget, AtlasText as _, ChangeBaseline, CodeChange,
        CoverageReason, FindQuery, HitTarget, ImpactQuery, IndexState, OutlineQuery, QueryBudget,
        ReferenceHit, RefsQuery, RelativePath, SearchKind, SearchResults, SearchScope,
    },
};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;
use support::*;

fn build_query_repo(
    label: &str,
    files: &[(&str, &str)],
) -> Result<(TempDir, TempDir, IndexSourceRoot, PathBuf), Box<dyn std::error::Error>> {
    let repo = TempDir::new(&format!("{label}-repo"))?;
    let state = TempDir::new(&format!("{label}-state"))?;
    for (path, text) in files {
        repo.write(path, text)?;
    }
    let root = IndexSourceRoot::open(repo.path())?;
    let db = state.join("atlas.db");
    let (mut store, _) = Store::open(&db, &StoreIdentity::default())?;
    store.cold_build(&root, &BuildOptions::default())?;
    Ok((repo, state, root, db))
}

fn query_reader(db: &std::path::Path) -> se_atlas::index::Result<Reader> {
    Reader::open(db)
}

fn refs_query(
    target: AtlasTarget,
    max_results: u16,
    max_bytes: u32,
    next: Option<AtlasCursor>,
) -> se_types::Result<RefsQuery> {
    Ok(RefsQuery {
        target,
        kinds: Vec::new(),
        include_name_only: false,
        next,
        budget: QueryBudget {
            max_results,
            max_bytes,
            work: Duration::from_millis(250),
        }
        .checked()?,
    })
}

fn refs_lines(page: &Page<ReferenceHit>) -> Vec<(String, u32)> {
    page.items()
        .iter()
        .filter_map(|hit| match hit {
            ReferenceHit::Code(r) => {
                let line = r.site.span.as_ref().map_or(0, |s| s.start.line);
                Some((r.site.path.as_str().to_owned(), line))
            }
            _ => None,
        })
        .collect()
}

fn changes_query_with_bytes(
    since: ChangeBaseline,
    max_results: u16,
    max_bytes: u32,
    next: Option<AtlasCursor>,
) -> se_types::Result<se_types::code::ChangesQuery> {
    Ok(se_types::code::ChangesQuery {
        since,
        scope: SearchScope {
            paths: Vec::new(),
            languages: Vec::new(),
        },
        next,
        budget: QueryBudget {
            max_results,
            max_bytes,
            work: Duration::from_millis(250),
        }
        .checked()?,
    })
}

fn scoped_changes_query(
    since: ChangeBaseline,
    max_results: u16,
    max_bytes: u32,
    scope_path: &str,
    next: Option<AtlasCursor>,
) -> se_types::Result<se_types::code::ChangesQuery> {
    Ok(se_types::code::ChangesQuery {
        since,
        scope: SearchScope {
            paths: vec![RelativePath::new(scope_path)?],
            languages: Vec::new(),
        },
        next,
        budget: QueryBudget {
            max_results,
            max_bytes,
            work: Duration::from_millis(250),
        }
        .checked()?,
    })
}

fn cursor_to_atlas(c: &Cursor) -> se_types::Result<AtlasCursor> {
    AtlasCursor::new(c.as_str())
}

fn assert_over_budget(result: se_types::Result<impl std::fmt::Debug>, label: &str) -> TestResult {
    if let Err(SeError { body, .. }) = &result
        && matches!(body.detail(), Detail::AtlasResourceBudget(_))
    {
        return Ok(());
    }
    Err(format!("expected AtlasResourceBudget on {label}, got {result:?}").into())
}

type RefsWalk = (Vec<(String, u32)>, usize);

fn walk_refs_pages(
    root: &se_atlas_host::service::Root,
    symbol: &str,
    tight: u32,
) -> Result<RefsWalk, Box<dyn std::error::Error>> {
    let mut collected = Vec::new();
    let mut cursor: Option<AtlasCursor> = None;
    let mut pages = 0usize;
    loop {
        let q = refs_query(
            AtlasTarget::Auto(se_types::code::QueryText::new(symbol)?),
            200,
            tight,
            cursor.clone(),
        )?;
        let ans = root.refs(&q)?;
        pages += 1;
        let page_json = serde_json::to_vec(&ans)?;
        let page = present(ans.data)?;
        assert!(
            page_json.len() <= tight as usize,
            "page {pages} JSON {} > budget {tight}",
            page_json.len()
        );
        collected.extend(refs_lines(&page));
        let next = page.next().map(cursor_to_atlas).transpose()?;
        if next.is_some() {
            assert!(!page.items().is_empty(), "non-final page {pages} empty");
            assert_ne!(next, cursor, "cursor must progress on page {pages}");
        }
        if next.is_none() {
            break;
        }
        cursor = next;
    }
    Ok((collected, pages))
}

// ── Test 1: refs exact byte-budget paging & mid-file line-offset resume ──

#[test]
fn refs_byte_budget_paging_and_mid_file_resume() -> TestResult {
    let symbol = "dispatch";
    let mut owned: Vec<(String, String)> = Vec::new();
    owned.push((
        "src/hub.js".into(),
        format!("export function {symbol}() {{}}\n"),
    ));
    for i in 0..6 {
        let mut body = format!("import {{ {symbol} }} from './hub.js';\n");
        for j in 1..=8 {
            body.push_str(&format!("function caller{i}_{j}() {{ {symbol}(); }}\n"));
        }
        owned.push((format!("src/use{i:02}.js"), body));
    }
    let file_refs: Vec<(&str, &str)> = owned
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    let mut live = LiveRoot::start("refs-budget-page", &file_refs)?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;

    let full_q = refs_query(
        AtlasTarget::Auto(se_types::code::QueryText::new(symbol)?),
        200,
        65_536,
        None,
    )?;
    let full_ans = live.root()?.refs(&full_q)?;
    let full_page = present(full_ans.data)?;
    let total_lines = refs_lines(&full_page);
    assert!(total_lines.len() >= 40, "expected >= 40 refs lines");
    let full_json = serde_json::to_vec(&full_page)?;
    let tight = (full_json.len() / 4).max(512) as u32;

    let (collected, pages) = walk_refs_pages(live.root()?, symbol, tight)?;
    assert!(pages >= 2, "tight budget must split into >= 2 pages");
    let full_set: BTreeSet<_> = total_lines.iter().collect();
    let paged_set: BTreeSet<_> = collected.iter().collect();
    assert_eq!(full_set.len(), total_lines.len(), "full has duplicates");
    assert_eq!(paged_set.len(), collected.len(), "paged has duplicates");
    assert_eq!(full_set, paged_set, "paged walk must recover every line");

    // Legacy file-only cursor (r<file> without .lines) resumes at line 0.
    let legacy_q = refs_query(
        AtlasTarget::Auto(se_types::code::QueryText::new(symbol)?),
        200,
        65_536,
        Some(AtlasCursor::new("r1")?),
    )?;
    let legacy_page = present(live.root()?.refs(&legacy_q)?.data)?;
    assert!(!legacy_page.items().is_empty(), "legacy cursor must resume");

    // Single hit larger than max_bytes returns AtlasResourceBudget.
    if let Ok(q) = refs_query(
        AtlasTarget::Auto(se_types::code::QueryText::new(symbol)?),
        200,
        64,
        None,
    ) {
        assert_over_budget(live.root()?.refs(&q), "tiny refs budget")?;
    }

    live.stop(STOP_TIMEOUT)
}

// ── Test 2: refs resumed-page deadline edge case ──

#[test]
fn refs_resumed_page_deadline_preserves_offset() -> TestResult {
    let files: &[(&str, &str)] = &[
        ("src/hub.js", "export function target_fn() {}\n"),
        (
            "src/a.js",
            "import { target_fn } from './hub.js';\ntarget_fn();\ntarget_fn();\ntarget_fn();\ntarget_fn();\n",
        ),
        (
            "src/b.js",
            "import { target_fn } from './hub.js';\ntarget_fn();\n",
        ),
    ];

    // Query layer: verify the fix preserves (cursor, cursor_lines) on zero deadline.
    let (_repo, _state, root, db) = build_query_repo("refs-deadline-offset", files)?;
    let reader = query_reader(&db)?;
    let mut req = RefsRequest::new(Target::Symbol("target_fn".into()));
    req.cursor = Some(1);
    req.cursor_lines = 3;
    req.deadline = Duration::ZERO;
    let Found::Found(result) = se_atlas::query::refs::refs(&reader, &root, &req)? else {
        return Err("refs with resumed cursor must return Found".into());
    };
    assert!(
        result.deadline_reached,
        "zero deadline must set deadline_reached"
    );
    assert_eq!(
        result.next_cursor,
        Some(1),
        "next_cursor must stay at the same file"
    );
    assert_eq!(
        result.next_lines, 3,
        "next_lines must preserve the original cursor_lines"
    );
    assert!(
        result.groups.is_empty(),
        "zero-deadline must produce no groups"
    );

    // Service layer: a refs query with a resumed cursor and zero deadline must not
    // produce a Page::new error (the pre-existing finding).
    let mut live = LiveRoot::start("refs-deadline-svc", files)?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;

    // Build a cursor pointing at file 0, lines 0 (simulates a resumed query).
    let resume_cursor = AtlasCursor::new("r0_0")?;
    let deadline_q = RefsQuery {
        target: AtlasTarget::Auto(se_types::code::QueryText::new("target_fn")?),
        kinds: Vec::new(),
        include_name_only: false,
        next: Some(resume_cursor.clone()),
        budget: QueryBudget {
            max_results: 200,
            max_bytes: 65_536,
            work: Duration::from_nanos(1),
        }
        .checked()?,
    };
    let deadline_ans = live.root()?.refs(&deadline_q)?;
    match deadline_ans.data {
        Read::Present { value } => {
            if let Some(next) = value.next() {
                let next_atlas = cursor_to_atlas(next)?;
                assert_ne!(
                    next_atlas, resume_cursor,
                    "returned cursor must not equal the input cursor (non-progressing)"
                );
            }
        }
        other => {
            return Err(format!("expected Present on deadline refs, got {other:?}").into());
        }
    }

    live.stop(STOP_TIMEOUT)
}

// ── Test 3: changes exact byte-budget paging ──

fn walk_changes_pages(
    root: &se_atlas_host::service::Root,
    viewer: &se_types::code::AtlasPrincipal,
    tight: u32,
    since: &ChangeBaseline,
) -> Result<(Vec<CodeChange>, usize), Box<dyn std::error::Error>> {
    let mut collected = Vec::new();
    let mut cursor: Option<AtlasCursor> = None;
    let mut pages = 0usize;
    loop {
        let q = changes_query_with_bytes(since.clone(), 200, tight, cursor.clone())?;
        let ans = root.changes(&q, viewer)?;
        pages += 1;
        let page_json = serde_json::to_vec(&ans)?;
        let page = present(ans.data)?;
        assert!(page_json.len() <= tight as usize, "changes page > budget");
        let next = page.next().map(cursor_to_atlas).transpose()?;
        if next.is_some() {
            assert!(!page.items().is_empty(), "non-final changes page empty");
            assert_ne!(next, cursor, "changes cursor must progress");
        }
        collected.extend(page.items().iter().cloned());
        if next.is_none() {
            break;
        }
        cursor = next;
    }
    Ok((collected, pages))
}

#[test]
fn changes_byte_budget_paging_no_duplicates_or_drops() -> TestResult {
    let mut live = LiveRoot::start(
        "changes-budget",
        &[
            ("src/a.rs", "pub fn alpha() -> u32 { 1 }\n"),
            ("src/b.rs", "pub fn beta() -> u32 { 2 }\n"),
            ("src/c.rs", "pub fn gamma() -> u32 { 3 }\n"),
        ],
    )?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;
    for (path, text) in [
        (
            "src/a.rs",
            "pub fn alpha() -> u32 { 10 }\npub fn alpha2() -> u32 { 11 }\n",
        ),
        (
            "src/b.rs",
            "pub fn beta() -> u32 { 20 }\npub fn beta2() -> u32 { 21 }\n",
        ),
        (
            "src/c.rs",
            "pub fn gamma() -> u32 { 30 }\npub fn gamma2() -> u32 { 31 }\n",
        ),
    ] {
        live.repo.write(path, text)?;
    }
    let viewer = se_types::code::AtlasPrincipal::Agent(agent_id(1)?);
    let full_q =
        changes_query_with_bytes(ChangeBaseline::ObservedUnixMillis(0), 200, 65_536, None)?;
    let full_ans = wait_until(SETTLE_TIMEOUT, "edited files observed in changes", || {
        if live.root()?.summary()?.state != IndexState::Current {
            return Ok(None);
        }
        let ans = live.root()?.changes(&full_q, &viewer)?;
        let Read::Present { value } = &ans.data else {
            return Ok(None);
        };
        let seen: BTreeSet<&str> = value
            .items()
            .iter()
            .filter_map(|item| match item {
                CodeChange::Edit(edit) => Some(edit.pointer.path.as_str()),
                _ => None,
            })
            .collect();
        let all_seen = ["src/a.rs", "src/b.rs", "src/c.rs"]
            .iter()
            .all(|path| seen.contains(path));
        Ok(all_seen.then_some(ans))
    })?;
    let full_json = serde_json::to_vec(&full_ans)?;
    let full_page = present(full_ans.data)?;
    let total = full_page.items().len();
    assert!(total >= 3, "expected >= 3 changes, got {total}");
    let tight = (full_json.len() / 2).max(512) as u32;

    let since = ChangeBaseline::ObservedUnixMillis(0);
    let (collected, _pages) = walk_changes_pages(live.root()?, &viewer, tight, &since)?;
    assert_eq!(collected.len(), total, "paged walk must recover every item");

    // Scoped changes: filter to src/a.rs only.
    let scoped_q = scoped_changes_query(
        ChangeBaseline::ObservedUnixMillis(0),
        200,
        65_536,
        "src/a.rs",
        None,
    )?;
    let scoped_page = present(live.root()?.changes(&scoped_q, &viewer)?.data)?;
    for item in scoped_page.items() {
        if let CodeChange::Edit(e) = item {
            assert!(
                e.pointer.path.as_str().starts_with("src/a.rs"),
                "scoped edit path {}",
                e.pointer.path.as_str()
            );
        }
    }

    assert_later_scoped_change(live.root()?, &viewer, full_page.items(), since)?;

    // Single row over-budget returns AtlasResourceBudget.
    if let Ok(q) = changes_query_with_bytes(ChangeBaseline::ObservedUnixMillis(0), 200, 64, None) {
        assert_over_budget(live.root()?.changes(&q, &viewer), "tiny changes budget")?;
    }

    live.stop(STOP_TIMEOUT)
}

fn assert_later_scoped_change(
    root: &se_atlas_host::service::Root,
    viewer: &se_types::code::AtlasPrincipal,
    changes: &[CodeChange],
    since: ChangeBaseline,
) -> TestResult {
    // Pick a real edit whose path is absent from the first two raw rows.
    // The scoped page should fill from newer eligible rows.
    let early_paths: BTreeSet<_> = changes
        .iter()
        .take(2)
        .filter_map(|item| match item {
            CodeChange::Edit(edit) => Some(edit.pointer.path.as_str()),
            CodeChange::Bulk(_) => None,
        })
        .collect();
    let later_path = changes
        .iter()
        .skip(2)
        .find_map(|item| match item {
            CodeChange::Edit(edit) if !early_paths.contains(edit.pointer.path.as_str()) => {
                Some(edit.pointer.path.as_str())
            }
            CodeChange::Edit(_) | CodeChange::Bulk(_) => None,
        })
        .ok_or("fixture requires a later edit outside the first two raw rows")?;
    let scoped = scoped_changes_query(since, 2, 65_536, later_path, None)?;
    let page = present(root.changes(&scoped, viewer)?.data)?;
    assert!(page.items().iter().any(|item| matches!(item,
        CodeChange::Edit(edit) if edit.pointer.path.as_str() == later_path
    )));
    Ok(())
}

// ── Test 4: outline byte-budget trimming ──

#[test]
fn outline_byte_budget_trims_symbols() -> TestResult {
    let mut body = String::new();
    for i in 0..60 {
        body.push_str(&format!(
            "export function symbol_{i:03}() {{ return {i}; }}\n"
        ));
    }
    let mut live = LiveRoot::start("outline-budget", &[("src/big.js", &body)])?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;

    let full_q = OutlineQuery {
        path: RelativePath::new("src/big.js")?,
        next: None,
        budget: budget(200, 65_536)?,
    };
    let full_ans = live.root()?.outline(&full_q, &DenyAllRecords)?;
    let full_json = serde_json::to_vec(&full_ans)?;
    let full_outline = present(full_ans.data)?;
    let full_count = full_outline.symbols.len();
    assert!(full_count >= 50, "expected >= 50 symbols, got {full_count}");
    assert!(full_outline.complete, "full outline must be complete");
    let tight = (full_json.len() / 3).max(256) as u32;
    let tight_q = OutlineQuery {
        path: RelativePath::new("src/big.js")?,
        next: None,
        budget: QueryBudget {
            max_results: 200,
            max_bytes: tight,
            work: Duration::from_millis(250),
        }
        .checked()?,
    };
    let tight_ans = live.root()?.outline(&tight_q, &DenyAllRecords)?;
    let tight_json = serde_json::to_vec(&tight_ans)?;
    assert!(
        tight_json.len() <= tight as usize,
        "trimmed outline JSON {} > budget {tight}",
        tight_json.len()
    );
    let tight_outline = present(tight_ans.data)?;
    assert!(
        !tight_outline.complete,
        "trimmed outline must have complete == false"
    );
    assert!(
        tight_outline.symbols.len() < full_count,
        "trimmed outline must have fewer symbols ({} vs {full_count})",
        tight_outline.symbols.len()
    );
    assert!(
        !tight_outline.symbols.is_empty(),
        "trimmed outline must have >= 1 symbol"
    );

    // AtlasResourceBudget when even the envelope is too large.
    let tiny_q = OutlineQuery {
        path: RelativePath::new("src/big.js")?,
        next: None,
        budget: QueryBudget {
            max_results: 200,
            max_bytes: 64,
            work: Duration::from_millis(250),
        }
        .checked()?,
    };
    match live.root()?.outline(&tiny_q, &DenyAllRecords) {
        Err(SeError { body, .. }) if matches!(body.detail(), Detail::AtlasResourceBudget(_)) => {}
        other => {
            return Err(format!(
                "expected AtlasResourceBudget on tiny outline budget, got {other:?}"
            )
            .into());
        }
    }

    live.stop(STOP_TIMEOUT)
}

// ── Test 5: impact Accuracy::ImportedFile & StopReason::Deadline ──

fn assert_has_imported_accuracy(deps: &[&se_types::code::Dependent], label: &str) -> TestResult {
    assert!(!deps.is_empty(), "{label} must appear");
    for dep in deps {
        let has = dep
            .hops
            .iter()
            .any(|h| h.accuracy == Accuracy::ImportedFile)
            || dep
                .file_hops
                .iter()
                .any(|h| h.accuracy == Accuracy::ImportedFile);
        assert!(has, "{label} hops must carry Accuracy::ImportedFile");
    }
    Ok(())
}

#[test]
fn impact_imported_file_accuracy_and_deadline_stop_reason() -> TestResult {
    let mut live = LiveRoot::start(
        "impact-acc-dl",
        &[
            ("src/core.js", "export function compute() {}\n"),
            (
                "src/importer.js",
                "import { compute } from './core.js';\ncompute();\n",
            ),
            (
                "test/core.test.js",
                "import { compute } from '../src/core.js';\ncompute();\n",
            ),
            ("src/name_only.js", "function loose() { compute(); }\n"),
        ],
    )?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;

    let full_q = ImpactQuery {
        target: AtlasTarget::Auto(se_types::code::QueryText::new("compute")?),
        depth: 2,
        include_name_only: true,
        next: None,
        budget: budget(50, 65_536)?,
    };
    let impact = present(live.root()?.impact(&full_q, &DenyAllRecords)?.data)?;
    let importers: Vec<_> = impact
        .dependents
        .iter()
        .filter(|d| d.pointer.path.as_str() == "src/importer.js")
        .collect();
    assert_has_imported_accuracy(&importers, "src/importer.js")?;
    let tests: Vec<_> = impact
        .tests
        .iter()
        .filter(|d| d.pointer.path.as_str() == "test/core.test.js")
        .collect();
    assert_has_imported_accuracy(&tests, "test/core.test.js")?;

    // Deadline-stopped page must carry StopReason::Deadline + CoverageReason::TimeLimit.
    let deadline_refs_q = RefsQuery {
        target: AtlasTarget::Auto(se_types::code::QueryText::new("compute")?),
        kinds: Vec::new(),
        include_name_only: false,
        next: None,
        budget: QueryBudget {
            max_results: 200,
            max_bytes: 65_536,
            work: Duration::from_nanos(1),
        }
        .checked()?,
    };
    let deadline_ans = live.root()?.refs(&deadline_refs_q)?;
    let deadline_page = present(deadline_ans.data)?;
    let stop = deadline_page.window().fields().map(|f| f.stop_reason);
    assert_eq!(stop, Some(StopReason::Deadline));
    assert!(
        deadline_ans
            .index
            .coverage
            .reasons
            .contains(&CoverageReason::TimeLimit)
    );

    live.stop(STOP_TIMEOUT)
}

/// A code hit's path, first line and signal.
type Place = (String, u32, Signal);

/// Each code hit's place, in page order.
fn signal_places(results: &SearchResults) -> Vec<Place> {
    results
        .page
        .items()
        .iter()
        .filter_map(|hit| match &hit.target {
            HitTarget::Code(code) => Some((
                code.pointer.path.as_str().to_owned(),
                code.pointer.span.map_or(0, |span| span.start.line),
                Signal::of(code.pointer.path.as_str(), code.kind.is_some()),
            )),
            _ => None,
        })
        .collect()
}

/// A definition, production callers, a file of six hits, a line of hostile
/// text, a test, a docs example and a Markdown guide, all naming one word.
fn start_signal_root() -> Result<LiveRoot, Box<dyn std::error::Error>> {
    let noisy: String = std::iter::once("pub fn noisy() {\n".to_owned())
        .chain((1..=6).map(|n| format!("    let v{n} = frobnicate();\n")))
        .chain(std::iter::once("}\n".to_owned()))
        .collect();
    let live = LiveRoot::start(
        "find-signal",
        &[
            ("guide.md", "Call frobnicate to get seven.\n"),
            ("docs/example.rs", "fn main() {\n    frobnicate();\n}\n"),
            (
                "tests/widget_test.rs",
                "#[test]\nfn calls_frobnicate() {\n    assert_eq!(frobnicate(), 7);\n}\n",
            ),
            ("src/noisy.rs", &noisy),
            (
                "src/hostile.rs",
                "pub fn hostile() {\n    frobnicate(); \"\u{1b}[31m\u{202e}\u{200b}\u{e9}\"\n}\n",
            ),
            (
                "src/user.rs",
                "pub fn caller() -> u32 {\n    frobnicate()\n}\n",
            ),
            ("src/widget.rs", "pub fn frobnicate() -> u32 {\n    7\n}\n"),
        ],
    )?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;
    Ok(live)
}

fn signal_query(max_results: u16, next: Option<AtlasCursor>) -> se_types::Result<FindQuery> {
    let budget = QueryBudget {
        max_results,
        max_bytes: 65_536,
        work: Duration::from_millis(250),
    }
    .checked()?;
    find_query(SearchKind::All, "frobnicate", budget, next)
}

/// Follow each printed `more: --cursor` two hits at a time to the last page.
fn walk_signal_pages(
    live: &LiveRoot,
    most: usize,
) -> Result<Vec<Place>, Box<dyn std::error::Error>> {
    let (mut paged, mut cursor) = (Vec::new(), None);
    for _ in 0..most {
        let answer = live
            .root()?
            .find(&signal_query(2, cursor.take())?, &DenyAllRecords)?;
        let text = render::search(&answer, 65_536, false, render::Surface::Cli)?;
        let page = present(answer.data)?;
        paged.extend(signal_places(&page));
        let Some(next) = page.page.next().map(cursor_to_atlas).transpose()? else {
            assert!(!text.contains("more:"), "{text}");
            return Ok(paged);
        };
        let footer = format!("\nmore: --cursor {}\n", next.as_str());
        assert!(text.contains(&footer), "{text}");
        cursor = Some(next);
    }
    Err(format!("paging did not end within {most} pages: {paged:?}").into())
}

/// Each path once as a header, at most [`HITS_PER_FILE`] entries, the rest
/// counted, and untrusted text escaped.
fn assert_grouped(rendered: &str) -> TestResult {
    let lines: Vec<&str> = rendered.lines().collect();
    assert_eq!(lines.first(), Some(&"src/widget.rs"), "{rendered}");
    let entry = lines.get(1).copied().unwrap_or_default();
    assert!(entry.starts_with("  L1 definition: "), "{rendered}");
    assert!(
        rendered.contains("\n  L2 in caller: frobnicate()\n"),
        "{rendered}"
    );
    let noisy = |line: &str| line == "src/noisy.rs";
    assert_eq!(
        lines.iter().filter(|line| noisy(line)).count(),
        1,
        "{rendered}"
    );
    assert!(!rendered.contains("src/noisy.rs:"), "{rendered}");
    let header = lines.iter().position(|line| noisy(line));
    let header = header.ok_or_else(|| format!("no noisy header: {rendered}"))?;
    let group: Vec<&str> = lines
        .iter()
        .skip(header + 1)
        .take_while(|line| line.starts_with("  "))
        .copied()
        .collect();
    assert_eq!(group.len(), HITS_PER_FILE + 1, "{rendered}");
    assert_eq!(
        group.last(),
        Some(&"  +3 more here: --in src/noisy.rs"),
        "{rendered}"
    );
    for raw in ['\u{1b}', '\u{202e}', '\u{200b}'] {
        assert!(
            !rendered.contains(raw),
            "{raw:?} reached the terminal: {rendered}"
        );
    }
    let escaped = "\\u{1b}[31m\\u{202e}\\u{200b}\u{e9}";
    assert!(rendered.contains(escaped), "{rendered}");
    Ok(())
}

#[test]
fn find_ranks_by_signal_pages_in_that_order_and_renders_grouped() -> TestResult {
    let mut live = start_signal_root()?;
    // One page holds every hit: the definition first, then each signal in turn.
    let answer = live
        .root()?
        .find(&signal_query(50, None)?, &DenyAllRecords)?;
    let rendered = render::search(&answer, 65_536, false, render::Surface::Cli)?;
    let explained = render::search(&answer, 65_536, true, render::Surface::Cli)?;
    let whole = signal_places(&present(answer.data)?);
    let definition = ("src/widget.rs".to_owned(), 1, Signal::Definition);
    assert_eq!(whole.first(), Some(&definition), "{whole:?}");
    let ordered = whole.windows(2).all(|pair| pair[0].2 <= pair[1].2);
    assert!(ordered, "{whole:?}");
    for signal in [Signal::Source, Signal::Test, Signal::Docs] {
        let present = whole.iter().any(|place| place.2 == signal);
        assert!(present, "{signal:?}: {whole:?}");
    }
    let unique: BTreeSet<_> = whole.iter().map(|place| (&place.0, place.1)).collect();
    assert_eq!(unique.len(), whole.len(), "{whole:?}");
    let noisy_hits = whole.iter().filter(|place| place.0 == "src/noisy.rs");
    assert_eq!(noisy_hits.count(), 6, "{whole:?}");
    assert!(!rendered.contains("more:"), "{rendered}");

    // Two hits a page, following each printed cursor, replays the same order.
    let paged = walk_signal_pages(&live, whole.len())?;
    assert_eq!(paged, whole, "pages must replay the one-page order exactly");

    assert_grouped(&rendered)?;
    let signal = explained.contains(" · signal definition · evidence 100");
    assert!(signal, "{explained}");
    let order = explained
        .contains("order: terms matched, typo-free, own files before data, generated and vendored ones, capitals as asked, signal: definition > source > test > docs");
    assert!(order, "{explained}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn narrowing_to_one_file_reveals_all_hits_and_rejects_unversioned_cursors() -> TestResult {
    let mut live = start_signal_root()?;
    // Legacy v5 unversioned cursor and mismatched version cursor must be refused.
    for stale in ["f1", "fv5_1-"] {
        let bad = signal_query(2, Some(AtlasCursor::new(stale)?))?;
        let Err(err) = live.root()?.find(&bad, &DenyAllRecords) else {
            return Err(format!("stale or unversioned cursor {stale} must fail").into());
        };
        assert!(
            err.to_string().contains("without it"),
            "stale cursor {stale} should instruct restart: {err}"
        );
    }

    // Following `--in src/noisy.rs` reveals all 6 hits in both compact and --full modes.
    for full in [false, true] {
        let mut narrowed = signal_query(50, None)?;
        narrowed.full = full;
        narrowed.scope.paths = vec![se_types::code::RelativePath::new("src/noisy.rs")?];
        let answer = live.root()?.find(&narrowed, &DenyAllRecords)?;
        let rendered = render::search(&answer, 65_536, false, render::Surface::Cli)?;
        let entries = rendered
            .lines()
            .filter(|line| line.starts_with("  L"))
            .count();
        assert_eq!(entries, 6, "full={full}: {rendered}");
        assert!(!rendered.contains("more here"), "full={full}: {rendered}");
    }

    // Empty explain must not print rank_version: 0.
    let empty_q = find_query(
        SearchKind::All,
        "zzzz_no_such_symbol_anywhere",
        budget(10, 16_384)?,
        None,
    )?;
    let empty_ans = live.root()?.find(&empty_q, &DenyAllRecords)?;
    let empty_explain = render::search(&empty_ans, 16_384, true, render::Surface::Cli)?;
    assert!(
        empty_explain.contains("rank_version: none (0 hits)"),
        "{empty_explain}"
    );
    assert!(
        !empty_explain.contains("rank_version: 0"),
        "{empty_explain}"
    );

    live.stop(STOP_TIMEOUT)
}

#[test]
fn escaped_full_body_and_previews_respect_12kib_ceiling() -> TestResult {
    let hostile = format!(
        "pub fn zwsp_target() {{ /* {} */ }}\n",
        "\u{200b}".repeat(1600)
    );
    let del_lines: String = (0..10)
        .map(|i| {
            format!(
                "pub fn del_target_{i}() {{ /* {} */ }}\n",
                "\u{007f}".repeat(300)
            )
        })
        .collect();
    let mut live = LiveRoot::start(
        "full-escape-ceiling",
        &[
            ("src/hostile.rs", &hostile),
            ("src/del.rs", &del_lines),
            ("src/a.rs", "pub fn quartz_aa1() {}\n"),
        ],
    )?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;

    for term in ["zwsp_target", "del_target"] {
        let mut q = find_query(SearchKind::All, term, budget(10, 16_384)?, None)?;
        q.full = true;
        let ans = live.root()?.find(&q, &DenyAllRecords)?;
        let rendered = render::search(&ans, 16_384, false, render::Surface::Cli)?;
        assert!(rendered.len() <= 12 * 1024, "{term} len={}", rendered.len());
        let res = present(ans.data)?;
        assert!(
            usize::from(res.bodies_omitted) <= res.page.items().len(),
            "{term}: omitted {} exceeds accepted hits {}",
            res.bodies_omitted,
            res.page.items().len()
        );
    }

    // Synthetic checks: render::search refuses --full > 12 KiB both with an escaped body
    // and when every body is omitted (value.full == true) with escaped previews > 12 KiB.
    let mut small_full = find_query(SearchKind::All, "quartz_aa1", budget(10, 16_384)?, None)?;
    small_full.full = true;
    let small_ans = live.root()?.find(&small_full, &DenyAllRecords)?;
    if let se_types::Read::Present { value } = &small_ans.data {
        let mut items = value.page.items().to_vec();
        let body = items
            .first_mut()
            .and_then(|hit| hit.body.as_mut())
            .ok_or("expected full body on small hit")?;
        body.text = "\u{200b}".repeat(1600);
        let mut synthetic_value = value.clone();
        synthetic_value.page = se_types::Page::new(items, value.page.window().clone(), None)?;
        let mut synthetic = small_ans.clone();
        synthetic.data = se_types::Read::Present {
            value: synthetic_value,
        };
        assert!(render::search(&synthetic, 16_384, false, render::Surface::Cli).is_err());

        let mut preview_items = value.page.items().to_vec();
        if let Some(hit) = preview_items.first_mut() {
            hit.body = None;
            if let se_types::code::HitTarget::Code(ref mut code) = hit.target {
                code.name = "\u{007f}".repeat(2500);
            }
        }
        let mut full_no_body = value.clone();
        full_no_body.full = true;
        full_no_body.bodies_omitted = 1;
        full_no_body.page = se_types::Page::new(preview_items, value.page.window().clone(), None)?;
        let mut synthetic_preview = small_ans.clone();
        synthetic_preview.data = se_types::Read::Present {
            value: full_no_body,
        };
        assert!(render::search(&synthetic_preview, 16_384, false, render::Surface::Cli).is_err());
    }

    live.stop(STOP_TIMEOUT)
}

#[test]
fn near_miss_spelling_suggestions_paginate_and_explain_honestly() -> TestResult {
    let mut live = LiveRoot::start(
        "near-miss-guesses",
        &[
            ("src/a.rs", "pub fn quartz_aa1() {}\n"),
            ("src/b.rs", "pub fn quartz_bb1() {}\n"),
            ("src/c.rs", "pub fn quartz_cc1() {}\n"),
        ],
    )?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;

    // Distance 3 > band 2 (len 9) triggers near-miss spelling suggestions (not fuzzy matches).
    let mut cursor = None;
    let mut seen = Vec::new();
    for _ in 0..5 {
        let q = find_query(
            SearchKind::All,
            "quartz_zz9",
            budget(1, 16_384)?,
            cursor.take(),
        )?;
        let ans = live.root()?.find(&q, &DenyAllRecords)?;
        let explained = render::search(&ans, 16_384, true, render::Surface::Cli)?;
        assert!(
            explained.contains("order: near-match spelling suggestions (did you mean)"),
            "{explained}"
        );
        let res = present(ans.data)?;
        assert_eq!(
            res.fallback_from,
            Some(se_types::code::SearchMode::Exact),
            "expected near-miss suggestion fallback"
        );
        for hit in res.page.items() {
            if let se_types::code::HitTarget::Code(code) = &hit.target {
                seen.push(code.name.clone());
            }
        }
        let Some(next) = res.page.next().map(cursor_to_atlas).transpose()? else {
            break;
        };
        cursor = Some(next);
    }
    let unique: BTreeSet<_> = seen.iter().collect();
    assert!(seen.len() >= 2, "expected multiple guesses: {seen:?}");
    assert_eq!(unique.len(), seen.len(), "guesses repeated: {seen:?}");
    assert!(cursor.is_none(), "guess pagination did not terminate");

    live.stop(STOP_TIMEOUT)
}
