//! An answer calls itself complete only when every file was looked at: while
//! the first index build is still running, and on the last page of a search
//! that leaves files out.
mod support;

use se_atlas::render;
use se_atlas_host::service::Root;
use se_types::{
    Read,
    code::{
        Answer, AtlasCursor, AtlasTarget, FindQuery, HitTarget, IndexState, QueryText, RefsQuery,
        SearchKind, SearchResults,
    },
};
use std::time::{Duration, Instant};
use support::{
    DenyAllRecords, LiveRoot, SETTLE_TIMEOUT, STOP_TIMEOUT, TestResult, budget, find_query,
    impact_query, present, wait_current,
};

const FILES: usize = 1_500;
/// Every tenth file calls the function the last file defines.
const CALLERS: usize = FILES / 10;

fn sources() -> Vec<(String, String)> {
    let mut files: Vec<_> = (0..FILES)
        .map(|n| {
            let call = if n % 10 == 0 {
                "crate::zz::first_build_target();"
            } else {
                "let _ = 0;"
            };
            let filler = format!("pub fn work_{n}() -> usize {{\n    {n}\n}}\n").repeat(8);
            let text = format!("pub fn run_{n}() {{\n    {call}\n}}\n{filler}");
            (format!("src/m{n:04}.rs"), text)
        })
        .collect();
    files.push((
        "src/zz.rs".into(),
        "pub fn first_build_target() {}\n".into(),
    ));
    files
}

/// The answer to `query`, asked again while the time limit left files unread:
/// these tests are about what an answer says, not about a busy machine.
fn in_time(
    root: &Root,
    query: &FindQuery,
) -> Result<Answer<Read<SearchResults>>, Box<dyn std::error::Error>> {
    let until = Instant::now() + SETTLE_TIMEOUT;
    loop {
        let answer = root.find(query, &DenyAllRecords)?;
        let limited = matches!(&answer.data, Read::Present { value }
            if value.text.as_ref().is_some_and(|text| text.time_limited_files > 0));
        if !limited || Instant::now() > until {
            return Ok(answer);
        }
    }
}

#[test]
fn no_answer_is_complete_before_every_file_was_looked_at() -> TestResult {
    let files = sources();
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let mut live = LiveRoot::start("first-build", &files)?;
    let root = live.root()?;
    let mut text = find_query(
        SearchKind::Text,
        "first_build_target",
        budget(200, 262_144)?,
        None,
    )?;
    text.budget.work = Duration::from_secs(4);
    let refs = RefsQuery {
        target: AtlasTarget::Auto(QueryText::new("first_build_target")?),
        kinds: Vec::new(),
        include_name_only: true,
        next: None,
        budget: text.budget,
    };
    let (mut during, started) = (0, Instant::now());
    loop {
        assert!(
            started.elapsed() < SETTLE_TIMEOUT,
            "the build never settled"
        );
        let answer = root.find(&text, &DenyAllRecords)?;
        let state = answer.index.state.clone();
        if let IndexState::ColdIndexing {
            discovered_files, ..
        } = state
        {
            let indexed = answer.index.coverage.indexed_files;
            assert!(
                discovered_files == 0 || indexed <= discovered_files,
                "{indexed}"
            );
        }
        if let Read::Present { value } = answer.data {
            during += usize::from(state != IndexState::Current);
            let found = value.page.items().len();
            assert!(
                found == CALLERS + 1 || !value.page.window().complete(),
                "{found} {state:?}"
            );
        }
        let answer = root.refs(&refs)?;
        if let Read::Present { value } = answer.data
            && value.window().complete()
        {
            assert_eq!(value.items().len(), CALLERS, "{:?}", answer.index.state);
        }
        if let Ok(answer) = root.impact(&impact_query("src/zz.rs")?, &DenyAllRecords)
            && matches!(answer.index.state, IndexState::ColdIndexing { .. })
            && let Read::Present { value } = answer.data
        {
            assert!(!value.complete, "{value:?}");
        }
        if state == IndexState::Current {
            break;
        }
    }
    assert!(
        during > 0,
        "no answer was given while the index was being built"
    );
    let value = present(in_time(root, &text)?.data)?;
    assert_eq!(value.page.items().len(), CALLERS + 1);
    live.stop(STOP_TIMEOUT)
}

#[test]
fn the_last_page_admits_files_that_no_page_reads() -> TestResult {
    let texts: Vec<(String, String)> = (0..120)
        .map(|n| (format!("src/one_{n:03}.rs"), "// alpha\n".to_owned()))
        .chain([("src/both.rs".to_owned(), "// alpha beta\n".to_owned())])
        .collect();
    let files: Vec<(&str, &str)> = texts
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let mut live = LiveRoot::start("last-page", &files)?;
    let root = live.root()?;
    wait_current(root, SETTLE_TIMEOUT)?;
    let mut query = find_query(SearchKind::Text, "alpha beta", budget(20, 65_536)?, None)?;
    let (mut found, mut pages) = (0, 0);
    loop {
        let value = present(in_time(root, &query)?.data)?;
        found += value.page.items().len();
        pages += 1;
        assert!(pages < 20, "paging never ends");
        assert!(!value.page.window().complete(), "{value:?}");
        let next = value.page.next();
        query.next = next.map(|at| AtlasCursor::new(at.as_str())).transpose()?;
        if query.next.is_none() {
            break;
        }
    }
    // The file with both words, and the best 50 of those with one.
    assert_eq!(found, 51);
    // One word leaves nothing out, and says so.
    query.query = QueryText::new("beta")?;
    let value = present(in_time(root, &query)?.data)?;
    assert!(value.page.window().complete(), "{value:?}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_whole_body_shows_the_matching_part_of_a_long_line() -> TestResult {
    let line = format!(
        "const T={{{}deep_needle:1,{}}};",
        "aa:1,".repeat(8_000),
        "bb:2,".repeat(8_000)
    );
    let at = line
        .find("deep_needle")
        .ok_or("the line lacks its needle")?;
    let mut live = LiveRoot::start(
        "long-body",
        &[("src/packed.js", &format!("a();\n{line}\n"))],
    )?;
    let root = live.root()?;
    wait_current(root, SETTLE_TIMEOUT)?;
    let mut query = find_query(SearchKind::Text, "deep_needle", budget(5, 65_536)?, None)?;
    query.full = true;
    let found = present(in_time(root, &query)?.data)?;
    let hit = found.page.items().first().ok_or("no hit")?;
    let body = hit.body.as_ref().ok_or("the body was left out")?;
    assert!(body.text.starts_with("a();\n"), "{}", body.text);
    assert!(body.text.contains("deep_needle:1"), "{}", body.text);
    // A part of the line is not the whole of it.
    assert!(!body.complete && body.text.len() < 2_000, "{}", body.text);
    let HitTarget::Code(code) = &hit.target else {
        return Err("not a code hit".into());
    };
    let span = code.pointer.span.as_ref().ok_or("no place")?;
    assert_eq!(span.start.byte_column as usize, at);
    live.stop(STOP_TIMEOUT)
}

#[test]
fn guesses_alone_are_counted_apart_and_never_called_complete() -> TestResult {
    let source = "/// Whether a deletion may go ahead without asking.\n\
                  pub fn silently_permitted(change: &Change) -> bool {\n    true\n}\n";
    let mut live = LiveRoot::start("guesses-alone", &[("src/permission.rs", source)])?;
    let root = live.root()?;
    wait_current(root, SETTLE_TIMEOUT)?;
    let query = find_query(
        SearchKind::All,
        "auto approve removal",
        budget(10, 65_536)?,
        None,
    )?;
    let answer = in_time(root, &query)?;
    let text = render::search(&answer, 65_536, false, render::Surface::Cli)?;
    let found = present(answer.data)?;
    let stats = found.text.as_ref().ok_or("no counts")?;
    assert!(found.page.items().iter().all(|hit| hit.reason.related));
    assert_eq!((stats.matches, stats.guesses), (0, 1), "{found:?}");
    assert!(!found.page.window().complete());
    assert!(text.contains("[no matches; 1 guess]"), "{text}");
    assert!(!text.contains("partial"), "{text}");
    live.stop(STOP_TIMEOUT)
}
