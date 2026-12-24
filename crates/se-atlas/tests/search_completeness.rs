//! A search reads every file that may match and counts every match, or says
//! exactly what it left out and why.
mod support;

use se_atlas::index::{
    extract::LanguageTag,
    store::{Reader, Store, StoreIdentity},
};
use se_atlas::search::{
    Hit, HitField, KindFilter, MatchKind, QueryMode, ScanReason, SearchOutcome, SearchRequest,
    search,
};
use std::{collections::BTreeSet, time::Duration};
use support::{TempDir, TestRepo, TestResult};

type Files = Vec<(String, String)>;

fn build(label: &str, files: &Files) -> se_atlas::index::Result<TestRepo> {
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    TestRepo::build(label, &files)
}

fn request(query: &str) -> SearchRequest {
    let mut request = SearchRequest::new(query);
    request.deadline = Duration::from_secs(60);
    request
}

fn regex(pattern: &str) -> SearchRequest {
    let mut request = request(pattern);
    request.mode = QueryMode::Regex;
    request
}

fn run(repo: &TestRepo, request: &SearchRequest) -> se_atlas::index::Result<SearchOutcome> {
    search(&repo.reader()?, &repo.root, request)
}

fn places(outcome: &SearchOutcome) -> Vec<(String, u32)> {
    let hits = outcome.hits.iter();
    hits.map(|hit| (hit.path.clone(), hit.line)).collect()
}

/// 120 callers, one definition, and 150 files holding only the name's parts.
fn many_callers() -> Files {
    let mut files = vec![(
        "src/zz_net.rs".to_owned(),
        "pub fn exact_host(port: u16) -> bool {\n    port > 0\n}\n".to_owned(),
    )];
    for n in 0..120 {
        let text = format!("pub fn call_{n}() {{\n    net::exact_host({n});\n}}\n");
        files.push((format!("src/call_{n:03}.rs"), text));
    }
    for n in 0..150 {
        let text = format!("pub fn exact_{n}() {{}}\npub fn host_{n}() {{}}\n");
        files.push((format!("src/part_{n:03}.rs"), text));
    }
    files
}

#[test]
fn a_word_is_counted_in_every_file_and_its_parts_in_none() -> TestResult {
    let repo = build("every-file", &many_callers())?;
    let outcome = run(&repo, &request("exact_host"))?;
    assert!(!outcome.matches_at_least(), "{outcome:?}");
    assert_eq!((outcome.matches, outcome.matching_files), (121, 121));
    // Files holding only `exact` and `host` apart are not even read.
    assert_eq!((outcome.candidate_files, outcome.files_read), (121, 121));
    assert_eq!(outcome.hits.len() + outcome.omitted, 121);
    let first = &outcome.hits[0];
    assert_eq!(
        (first.path.as_str(), first.field),
        ("src/zz_net.rs", HitField::Symbol)
    );
    Ok(())
}

#[test]
fn pages_reach_every_match_once_in_one_order() -> TestResult {
    let repo = build("pages", &many_callers())?;
    let mut whole = request("exact_host");
    whole.limit = 200;
    whole.max_bytes = 262_144;
    let whole = places(&run(&repo, &whole)?);
    assert_eq!(whole.len(), 121);
    let mut paged = Vec::new();
    let mut page = request("exact_host");
    page.limit = 7;
    loop {
        page.offset = paged.len();
        let outcome = run(&repo, &page)?;
        paged.extend(places(&outcome));
        assert_eq!(outcome.omitted, 121 - paged.len());
        if outcome.omitted == 0 {
            break;
        }
    }
    assert_eq!(paged, whole);
    Ok(())
}

#[test]
fn a_regex_reads_what_its_branches_need_or_every_file_in_scope() -> TestResult {
    let mut files = many_callers();
    files.push(("lib/a.rs".into(), "// TODO: one\n".into()));
    files.push((
        "lib/b.rs".into(),
        "// FIXME: two\nlet x = 0xDEADBEEF;\n".into(),
    ));
    let repo = build("branches", &files)?;

    let outcome = run(&repo, &regex("TODO|FIXME"))?;
    assert_eq!(outcome.files_read, 2, "{outcome:?}");
    assert_eq!(outcome.matches, 2);
    assert!(!outcome.matches_at_least());

    // No literal narrows this one: every file is read, but only in scope.
    let mut hex = regex("0x[0-9A-F]{8}");
    hex.in_paths = vec!["lib".into()];
    let outcome = run(&repo, &hex)?;
    assert_eq!(outcome.scan_reason, Some(ScanReason::NoLiteralAnchor));
    assert_eq!((outcome.files_read, outcome.candidate_files), (2, 2));
    assert_eq!(places(&outcome), [("lib/b.rs".to_owned(), 2)]);
    assert!(!outcome.matches_at_least());
    Ok(())
}

#[test]
fn line_ends_and_line_breaks_in_a_regex() -> TestResult {
    let files = [
        ("src/lf.rs", "fn one() {\n    done();\n}\n"),
        ("src/crlf.rs", "\u{feff}fn two() {\r\n    done();\r\n}\r\n"),
    ];
    let repo = TestRepo::build("line-ends", &files)?;
    let lines = |pattern: &str| -> se_atlas::index::Result<BTreeSet<(String, u32)>> {
        Ok(places(&run(&repo, &regex(pattern))?).into_iter().collect())
    };
    let both = |line: u32| BTreeSet::from(["src/crlf.rs", "src/lf.rs"].map(|p| (p.into(), line)));
    assert_eq!(lines(r"done\(\);$")?, both(2));
    assert_eq!(lines(r"^fn \w+")?, both(1));
    assert_eq!(lines(r"(?i)^FN \w+\(\) \{$")?, both(1));
    // Named line breaks match across lines, reported where the match starts.
    assert_eq!(lines(r"\{\n\s+done")?, both(1));
    assert_eq!(lines(r"\{\s+done")?, BTreeSet::new());
    Ok(())
}

#[test]
fn the_deadline_says_exactly_how_many_files_it_left() -> TestResult {
    let repo = build("deadline", &many_callers())?;
    for mut late in [request("exact_host"), regex("[0-9]{3}")] {
        late.deadline = Duration::ZERO;
        let outcome = run(&repo, &late)?;
        assert!(outcome.deadline_reached && outcome.stopped_early());
        assert_eq!(outcome.files_unread, 271, "{outcome:?}");
        assert_eq!(outcome.files_passed_over, 0);
    }
    Ok(())
}

#[test]
fn files_that_cannot_change_a_full_page_are_passed_over_not_timed_out() -> TestResult {
    let mut files = many_callers();
    for n in 0..30 {
        let text = "pub fn quick() {\n    // alpha beta\n}\n".to_owned();
        files.push((format!("src/both_{n:02}.rs"), text));
        files.push((format!("src/one_{n:02}.rs"), "// alpha\n".to_owned()));
    }
    let repo = build("passed-over", &files)?;
    let mut words = request("alpha beta");
    words.kind = KindFilter::Text;
    words.limit = 10;
    let outcome = run(&repo, &words)?;
    assert_eq!(outcome.files_passed_over, 30, "{outcome:?}");
    assert_eq!(outcome.files_unread, 0);
    assert!(!outcome.stopped_early() && outcome.matches_at_least());
    // A page that reaches them reads them, and then the count is exact.
    words.offset = 25;
    let outcome = run(&repo, &words)?;
    assert_eq!((outcome.matches, outcome.files_passed_over), (60, 0));
    assert!(!outcome.matches_at_least());
    Ok(())
}

/// The store as it stands in the middle of a first build: some files
/// committed, their postings not merged yet, the rest known to nobody.
fn half_built(label: &str) -> Result<TestRepo, Box<dyn std::error::Error>> {
    let mut files = many_callers();
    let late = files.split_off(60);
    let repo = build(label, &files)?;
    repo.store.connection().execute_batch(
        "UPDATE meta SET discovery_complete=0, state_json='{\"cold_posted_through\":0}';",
    )?;
    for (path, text) in late {
        repo.repo.write(&path, &text)?;
    }
    Ok(repo)
}

#[test]
fn a_search_during_the_first_build_reads_files_not_indexed_yet() -> TestResult {
    let repo = half_built("half-built")?;
    for mut query in [request("exact_host"), regex(r"exact_host\(")] {
        query.kind = KindFilter::Text;
        let outcome = run(&repo, &query)?;
        assert_eq!(outcome.scan_reason, Some(ScanReason::BuildUnfinished));
        assert_eq!(outcome.matches, 121, "{outcome:?}");
        assert!(!outcome.matches_at_least());

        query.deadline = Duration::ZERO;
        let outcome = run(&repo, &query)?;
        assert!(outcome.stopped_early(), "{outcome:?}");
    }
    // `call_119` is only on disk so far.
    let mut symbol = request("call_119");
    symbol.kind = KindFilter::Symbol;
    let outcome = run(&repo, &symbol)?;
    assert_eq!(places(&outcome), [("src/call_119.rs".to_owned(), 1)]);
    assert!(!outcome.matches_at_least());
    Ok(())
}

#[test]
fn a_changed_file_answers_as_it_is_now() -> TestResult {
    let repo = build("changed", &many_callers())?;
    repo.repo
        .write("src/zz_net.rs", "\n\npub fn fresh_host() {}\n")?;
    repo.repo
        .write("src/new.rs", "pub fn exact_host_v2() {}\n")?;
    let mut fresh = request("fresh_host");
    fresh.changed = vec!["src/zz_net.rs".into(), "src/new.rs".into()];
    let outcome = run(&repo, &fresh)?;
    assert_eq!(places(&outcome), [("src/zz_net.rs".to_owned(), 3)]);
    assert_eq!(outcome.hits[0].field, HitField::Symbol);

    // The definition is gone from the file, and a new file is searched too.
    fresh.query = "exact_host".into();
    let outcome = run(&repo, &fresh)?;
    assert_eq!(outcome.matches, 121, "{outcome:?}");
    assert!(outcome.hits.iter().all(|hit| hit.path != "src/zz_net.rs"));
    fresh.in_paths = vec!["src/new.rs".into()];
    assert_eq!(places(&run(&repo, &fresh)?), [("src/new.rs".to_owned(), 1)]);
    Ok(())
}

#[test]
fn words_past_the_indexed_part_of_a_file_are_found() -> TestResult {
    let mut long = "// filler line of plain words\n".repeat(60_000);
    long.push_str("fn needle_at_the_end() {}\n");
    assert!(long.len() > 1 << 20);
    let repo = TestRepo::build(
        "long",
        &[("src/long.rs", &long), ("src/a.rs", "fn a() {}\n")],
    )?;
    for query in [request("needle_at_the_end"), regex(r"needle_\w+_end")] {
        let outcome = run(&repo, &query)?;
        assert_eq!(places(&outcome), [("src/long.rs".to_owned(), 60_001)]);
        assert!(!outcome.matches_at_least(), "{outcome:?}");
    }
    Ok(())
}

#[test]
fn a_word_inside_a_long_token_is_found() -> TestResult {
    // Every tenth byte tells where it is, so no part of the blob repeats.
    let blob: String = (0..9_000).map(|n| format!("q{n:05}_wxy")).collect();
    let (near, far) = (&blob[300..310], &blob[89_900..89_910]);
    // Longer than any one piece the vocabulary keeps of a long word.
    let wide = &blob[1_003..1_403];
    let files = [
        ("src/blob.rs", format!("const DATA: &str = \"{blob}\";\n")),
        ("src/plain.rs", format!("fn a() {{\n    b({near});\n}}\n")),
        ("src/other.rs", "fn c() {}\n".to_owned()),
    ];
    let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (*p, t.as_str())).collect();
    let repo = TestRepo::build("long-token", &files)?;
    let blob_only = [("src/blob.rs".to_owned(), 1)];
    for query in [
        regex(far),
        regex(wide),
        regex(&format!("(?i){}", &wide[3..])),
        request(wide),
        request(&blob),
        request(&format!("\"{blob}\"")),
    ] {
        let outcome = run(&repo, &query)?;
        let asked: String = query.query.chars().take(40).collect();
        assert_eq!(places(&outcome), blob_only, "{asked}");
        assert!(!outcome.matches_at_least(), "{outcome:?}");
    }
    // The piece is a token of one file and lies inside one of another.
    let both = [
        ("src/blob.rs".to_owned(), 1),
        ("src/plain.rs".to_owned(), 2),
    ];
    let outcome = run(&repo, &regex(near))?;
    assert_eq!(BTreeSet::from_iter(places(&outcome)), both.into());
    // Absent text is answered as absent, not as unread.
    let outcome = run(&repo, &regex("q99999_wxy"))?;
    assert_eq!((outcome.matches, outcome.matches_at_least()), (0, false));
    Ok(())
}

#[test]
fn a_word_only_inside_longer_words_is_found_there() -> TestResult {
    let glued = format!("{}zz_long_token", "q".repeat(200));
    let text = format!("fn a() {{\n    {glued}();\n    notjoinme(1);\n}}\n");
    let files = [
        ("src/a.rs", text.as_str()),
        ("src/b.rs", "fn joiner() {}\n"),
    ];
    let repo = TestRepo::build("inside", &files)?;
    for (query, line) in [("zz_long_token", 2), ("\"joinme(1\"", 3)] {
        let outcome = run(&repo, &request(query))?;
        assert_eq!(places(&outcome), [("src/a.rs".to_owned(), line)], "{query}");
        assert_eq!(outcome.hits[0].match_kind, MatchKind::Partial);
        assert!(!outcome.matches_at_least(), "{outcome:?}");
    }
    // A word that stands on its own somewhere is found only as a word.
    let outcome = run(&repo, &request("joiner"))?;
    assert_eq!(places(&outcome), [("src/b.rs".to_owned(), 1)]);
    // Nothing holds this one.
    let outcome = run(&repo, &request("zz_long_tokenish_x"))?;
    assert_eq!((outcome.matches, outcome.matches_at_least()), (0, false));
    Ok(())
}

#[test]
fn a_file_flagged_as_partly_listed_is_always_read() -> TestResult {
    let text = "fn a() {\n    hidden_word();\n}\n";
    let repo = TestRepo::build(
        "flagged",
        &[("src/a.rs", text), ("src/b.rs", "fn b() {}\n")],
    )?;
    let conn = repo.store.connection();
    // As if the word had been left out of the vocabulary.
    conn.execute_batch(
        "UPDATE vocab SET tok = 'gone_' || id, compact = 'gone' || id WHERE tok LIKE '%hidden%';
         UPDATE files SET flags = flags | 128 WHERE path = 'src/a.rs';",
    )?;
    for mut query in [request("hidden_word"), regex(r"hidden_\w+\(")] {
        query.kind = KindFilter::Text;
        assert_eq!(places(&run(&repo, &query)?), [("src/a.rs".to_owned(), 2)]);
    }
    Ok(())
}

#[test]
fn links_and_data_are_found_by_name_and_never_read() -> TestResult {
    let repo = TestRepo::build_bytes(
        "names-only",
        &[
            ("src/a.rs", b"fn widget() {}\n".as_slice()),
            ("assets/widget.bin", b"\x7fELF\0\0\0widget\0\0"),
            ("notes.txt", b"\xff\xfew\0i\0d\0g\0e\0t\0"),
        ],
    )?;
    let mut query = request("widget");
    let found: BTreeSet<_> = places(&run(&repo, &query)?).into_iter().collect();
    let all = [("src/a.rs", 1), ("assets/widget.bin", 0), ("notes.txt", 1)];
    assert_eq!(
        found,
        all.map(|(path, line)| (path.to_owned(), line)).into()
    );
    query = regex(".");
    let outcome = run(&repo, &query)?;
    assert_eq!(
        (outcome.files_read, outcome.files_binary),
        (2, 1),
        "{outcome:?}"
    );
    assert!(!outcome.matches_at_least());
    Ok(())
}

#[test]
fn the_spelling_asked_for_comes_before_other_spellings() -> TestResult {
    let mut files: Files = (0..30)
        .map(|n| {
            let text = format!("fn f{n}() {{\n    let compatibility = {n};\n}}\n");
            (format!("src/a{n:02}.rs"), text)
        })
        .collect();
    files.push(("src/z.rs".into(), "// COMPATIBILITY, not equality\n".into()));
    files.push(("src/y.rs".into(), "pub fn Compatibility() {}\n".into()));
    let repo = build("spelling", &files)?;
    let first_two = |query: &str| -> se_atlas::index::Result<Vec<String>> {
        let found = places(&run(&repo, &request(query))?);
        Ok(found.into_iter().take(2).map(|(path, _)| path).collect())
    };
    // Capitals in the query are meant. Without any, a declaration leads
    // whatever its own; then the word as typed.
    assert_eq!(first_two("COMPATIBILITY")?, ["src/z.rs", "src/y.rs"]);
    assert_eq!(first_two("compatibility")?, ["src/y.rs", "src/a00.rs"]);
    Ok(())
}

#[test]
fn a_line_with_every_word_is_found_in_any_file() -> TestResult {
    let mut files: Files = (0..400)
        .map(|n| {
            let text = "// alpha here\n// beta there\n// alpha again, beta\n".replace(
                "again, beta",
                if n == 399 { "again, beta" } else { "again" },
            );
            (format!("src/p{n:03}.rs"), text)
        })
        .collect();
    for n in 0..200 {
        files.push((format!("src/one_{n:03}.rs"), "// gamma beta\n".into()));
    }
    let repo = build("every-word", &files)?;
    let mut query = request("alpha beta");
    query.kind = KindFilter::Text;
    let outcome = run(&repo, &query)?;
    assert_eq!(places(&outcome)[0], ("src/p399.rs".to_owned(), 3));
    // Files with one of the words are looked at only so far, and say so.
    assert_eq!(outcome.files_beyond_best, 150, "{outcome:?}");
    assert!(!outcome.stopped_early());
    assert!(outcome.matches_at_least(), "{outcome:?}");
    Ok(())
}

#[test]
fn a_hit_deep_in_a_long_line_shows_its_match() -> TestResult {
    let text = |fill: &str| format!("{}\n", fill.repeat(9_000));
    let words = text("word ") + &"word ".repeat(9_000) + "deep_needle(42)" + &text(" tail");
    let repo = TestRepo::build("long-hit", &[("notes.txt", &words)])?;
    let quoted = request("\"deep_needle(42)\"");
    let across = regex(r"deep_\w+\(\d+\)( tail)+\n");
    for query in [request("deep_needle"), quoted, regex(r"deep_\w+\("), across] {
        let outcome = run(&repo, &query)?;
        let [hit] = outcome.hits.as_slice() else {
            return Err(format!("{}: {outcome:?}", query.query).into());
        };
        assert_eq!((hit.line, hit.column), (2, 45_000), "{}", query.query);
        assert!(hit.text.contains("word deep_needle(42) tail"), "{hit:?}");
        assert!(hit.text.starts_with('…') && hit.text.ends_with('…'));
    }
    Ok(())
}

#[test]
fn a_line_of_data_never_leads_but_is_still_found() -> TestResult {
    let data = format!(
        "{{\"a\":\"{}\",\"b\":\"receipt ready remove\"}}\n",
        "x ".repeat(900)
    );
    let repo = TestRepo::build(
        "long-line",
        &[
            ("data/a.json", &data),
            ("src/a.rs", "// remove the receipt\nfn a() {}\n"),
            // The Kelvin sign lowercases to a plain `k`.
            ("src/b.rs", "// \u{212a}2 receipt é receipt\n"),
        ],
    )?;
    let mut query = request("remove receipt ready");
    query.kind = KindFilter::Text;
    let found = places(&run(&repo, &query)?);
    assert_eq!(found[0], ("src/a.rs".to_owned(), 1), "{found:?}");
    assert_eq!(found.last(), Some(&("data/a.json".to_owned(), 1)));
    query.query = "k2".into();
    assert_eq!(places(&run(&repo, &query)?), [("src/b.rs".to_owned(), 1)]);
    Ok(())
}

#[test]
fn a_language_filter_reads_the_text_of_files_the_index_does_not_hold() -> TestResult {
    let ruby = "#!/usr/bin/env ruby\ndef shared_name\nend\n";
    let repo = TestRepo::build("live-language", &[("src/a.rs", "fn shared_name() {}\n")])?;
    // Its name says nothing of the language; only the first line does.
    repo.repo.write("bin/shared_name", ruby)?;
    let state = TempDir::new("live-language-cold")?;
    let cold = state.join("atlas.db");
    let _cold = Store::open(&cold, &StoreIdentity::default())?;
    let mut query = request("shared_name");
    query.changed = vec!["bin/shared_name".into()];
    for db in [&repo.db, &cold] {
        for (language, path) in [("ruby", "bin/shared_name"), ("rust", "src/a.rs")] {
            query.languages = LanguageTag::named(language).into_iter().collect();
            let outcome = search(&Reader::open(db)?, &repo.root, &query)?;
            let found: BTreeSet<_> = outcome.hits.iter().map(|hit| hit.path.as_str()).collect();
            assert_eq!(found, [path].into(), "{language}: {outcome:?}");
        }
    }
    Ok(())
}

#[test]
fn pages_of_a_description_reach_every_match_and_count_guesses_apart() -> TestResult {
    let mut files: Files = (0..260)
        .map(|n| {
            let text = format!("fn f{n}() {{\n    let x = \"shorten reply\";\n}}\n");
            (format!("src/m{n:03}.rs"), text)
        })
        .collect();
    let helper = "/// Shorten the reply of a child to one screen.\nfn clip(text: &str) {}\n";
    files.push(("src/clip.rs".into(), helper.into()));
    let repo = build("description-pages", &files)?;
    let mut request = request("shorten reply");
    request.limit = 90;
    let (mut seen, mut guessed) = (BTreeSet::new(), 0);
    let first = run(&repo, &request)?;
    assert!(first.ideas.count > 0 && !first.ideas.cut, "{first:?}");
    loop {
        let outcome = run(&repo, &request)?;
        assert_eq!(
            (outcome.matches, outcome.ideas),
            (first.matches, first.ideas)
        );
        assert!(!outcome.matches_at_least(), "{outcome:?}");
        for hit in &outcome.hits {
            assert!(seen.insert((hit.path.clone(), hit.line)), "twice: {hit:?}");
            guessed += usize::from(hit.match_kind == MatchKind::Idea);
        }
        if !outcome.more_pages() {
            break;
        }
        request.offset += outcome.hits.len();
    }
    assert_eq!(guessed, first.ideas.count);
    let lines = seen
        .iter()
        .filter(|(path, line)| path.starts_with("src/m") && *line == 2);
    assert_eq!(lines.count(), 260);
    Ok(())
}

#[test]
fn own_code_leads_and_capitals_asked_for_come_first() -> TestResult {
    let files = [
        ("a/Cargo.toml", "[lints.clippy]\ntodo = \"deny\"\n"),
        (
            "src/tools.rs",
            "fn todo_write() {}\nfn run() {\n    // a todo list\n    todo_write();\n}\n",
        ),
        ("src/work.rs", "fn work() {\n    // TODO: finish\n}\n"),
        (
            "third-party/x/Cargo.toml",
            "[lints.clippy]\ntodo = \"deny\"\n",
        ),
        ("third-party/x/src/lib.rs", "// TODO: upstream\n"),
    ];
    let repo = TestRepo::build("capitals", &files)?;
    let found = places(&run(&repo, &request("TODO"))?);
    let at = |path: &str, line| (path.to_owned(), line);
    let ranks = |path: &str, line| found.iter().position(|hit| *hit == at(path, line));
    assert_eq!(found[0], at("src/work.rs", 2), "{found:?}");
    let own = ranks("src/tools.rs", 3).max(ranks("src/tools.rs", 4));
    let aside = found.iter().position(|(path, _)| !path.starts_with("src/"));
    assert!(own.is_some() && own < aside, "{found:?}");
    // The same holds among the files that are not the project's own code.
    assert_eq!(
        found.get(aside.unwrap_or(0)),
        Some(&at("third-party/x/src/lib.rs", 1))
    );
    Ok(())
}

#[test]
fn data_generated_and_vendored_files_come_after_the_code() -> TestResult {
    let manifest = "{\n  \"tombstone\": \"kept\",\n  \"other\": 1\n}\n";
    let generated = "// @generated by a tool, do not edit\npub struct Tombstone;\n";
    let files = [
        ("a/manifest.json", manifest),
        ("b/manifest.json", manifest),
        ("gen/bindings.rs", generated),
        (
            "src/cleanup.rs",
            "/// Leaves a tombstone behind.\npub fn sweep() {}\n",
        ),
        ("tests/cleanup.rs", "// a tombstone stays\n"),
        ("vendor/y/lib.rs", "pub struct Tombstone;\n"),
    ];
    let repo = TestRepo::build("data-last", &files)?;
    let outcome = run(&repo, &request("tombstone"))?;
    let order: Vec<&str> = outcome.hits.iter().map(|hit| hit.path.as_str()).collect();
    assert_eq!(
        order[..2],
        ["src/cleanup.rs", "tests/cleanup.rs"],
        "{order:?}"
    );
    assert_eq!(order.len(), files.len(), "{order:?}");
    // Without capitals in the query, a definition leads however it is spelled.
    let types = [
        ("src/a.rs", "// a session\n"),
        ("src/b.rs", "pub struct Session;\n"),
    ];
    let repo = TestRepo::build("definition-first", &types)?;
    let outcome = run(&repo, &request("session"))?;
    assert_eq!(places(&outcome)[0], ("src/b.rs".to_owned(), 1));
    Ok(())
}

#[test]
fn a_name_that_is_nowhere_is_answered_as_a_complete_no() -> TestResult {
    // More files hold the name's words one by one than any one search read
    // when their number had a cap.
    let files: Files = (0..400)
        .map(|n| {
            let text = format!("// nothing like this, at all: {n}\nfn like_this_{n}() {{}}\n");
            (format!("src/f{n:03}.rs"), text)
        })
        .collect();
    let repo = build("nowhere", &files)?;
    for query in ["nothing_like_this_at_all", "NothingLikeThisAtAll", "qqzzxx"] {
        let outcome = run(&repo, &request(query))?;
        assert_eq!(outcome.matches, 0, "{query}: {outcome:?}");
        assert_eq!(outcome.files_unread, 0, "{query}: {outcome:?}");
        assert!(!outcome.matches_at_least(), "{query}: {outcome:?}");
        assert!(!outcome.stopped_early(), "{query}: {outcome:?}");
    }
    Ok(())
}

#[test]
fn a_page_of_guesses_is_a_floor_and_later_pages_reach_every_match() -> TestResult {
    let mut files: Files = (0..30)
        .map(|n| {
            let text = format!(
                "/// Shorten a long reply of child {n} to one screen.\n\
                 pub fn clip_{n}(reply: &str) -> &str {{\n    reply\n}}\n"
            );
            (format!("src/clip_{n:02}.rs"), text)
        })
        .collect();
    files.extend((0..70).map(|n| {
        let text = format!("fn f{n}() {{\n    let x = \"shorten what is a reply too long\";\n}}\n");
        (format!("src/m{n:03}.rs"), text)
    }));
    files.push(("src/whole.rs".into(), "// shorten long reply\n".into()));
    files.push(("src/edited.rs".into(), "// nothing yet\n".into()));
    let repo = build("guess-pages", &files)?;
    // The index does not know this one yet, and it leads all the same.
    repo.repo
        .write("src/edited.rs", "// Shorten long reply!\n")?;
    let mut request = request("shorten long reply");
    request.changed = vec!["src/edited.rs".into()];
    request.limit = 200;
    let whole = run(&repo, &request)?;
    assert!(
        !whole.matches_at_least() && !whole.more_pages(),
        "{whole:?}"
    );
    let guessed = |outcome: &SearchOutcome| {
        let ideas = outcome
            .hits
            .iter()
            .filter(|hit| hit.match_kind == MatchKind::Idea);
        ideas.count()
    };
    assert!(guessed(&whole) >= 20, "{whole:?}");
    let (mut paged, mut floors) = (Vec::new(), 0);
    request.limit = 7;
    loop {
        let page = run(&repo, &request)?;
        assert!(!page.stopped_early(), "{page:?}");
        // Until the guesses run out, the matches are a floor and more come.
        assert_eq!(page.matches_at_least(), page.ideas.matches_later);
        if page.ideas.matches_later {
            assert!(page.omitted_at_least && page.more_pages(), "{page:?}");
            assert!(page.matches < whole.matches, "{page:?}");
            floors += 1;
        } else {
            assert_eq!(page.matches, whole.matches);
            assert_eq!(
                page.omitted,
                whole.hits.len() - paged.len() - page.hits.len()
            );
        }
        paged.extend(page.hits.iter().cloned());
        if !page.more_pages() {
            break;
        }
        request.offset += page.hits.len();
    }
    assert!(floors >= 2, "no page ended among the guesses");
    assert_eq!(paged, whole.hits, "pages are cut from one list");
    let first: BTreeSet<&str> = paged[..2].iter().map(|hit| hit.path.as_str()).collect();
    assert_eq!(first, BTreeSet::from(["src/edited.rs", "src/whole.rs"]));
    let lines = paged
        .iter()
        .filter(|hit| hit.path.starts_with("src/m") && hit.line == 2);
    assert_eq!(lines.count(), 70);
    Ok(())
}

#[test]
fn a_reader_kept_open_finds_words_added_since_and_after_a_rebuild() -> TestResult {
    let names = |word: &str, count: usize| -> Files {
        (0..count)
            .map(|n| (format!("src/f{n:02}.rs"), format!("fn {word}_{n}() {{}}\n")))
            .collect()
    };
    let mut repo = build("kept-reader", &names("harbour", 40))?;
    let kept = repo.reader()?;
    // What the kept reader finds, once a reader opened just now agrees.
    let found = |repo: &TestRepo, query: &str| -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let places = |reader: &Reader| -> se_atlas::index::Result<Vec<String>> {
            let mut all = request(query);
            all.limit = 100;
            let outcome = search(reader, &repo.root, &all)?;
            assert!(!outcome.matches_at_least(), "{query}: {outcome:?}");
            let place = |hit: &Hit| format!("{}:{}", hit.path, hit.line);
            Ok(outcome.hits.iter().map(place).collect())
        };
        let here = places(&kept)?;
        assert_eq!(here, places(&repo.reader()?)?, "{query}");
        Ok(here)
    };
    // `arbour_` stands inside words: only the list of words leads to it.
    assert_eq!(found(&repo, "arbour_")?.len(), 40);
    assert_eq!(found(&repo, "dded_later")?.len(), 0);
    repo.edit("src/f00.rs", "fn was_added_later() {}\n")?;
    assert_eq!(found(&repo, "arbour_")?.len(), 39);
    assert_eq!(found(&repo, "dded_later")?.len(), 1);
    // A rebuild gives the ids out again, to other words.
    for (path, text) in names("lantern", 30) {
        repo.repo.write(&path, &text)?;
    }
    repo.store.cold_build(&repo.root, &Default::default())?;
    assert_eq!(found(&repo, "antern_")?.len(), 30);
    assert_eq!(found(&repo, "arbour_")?.len(), 10);
    assert_eq!(found(&repo, "dded_later")?.len(), 0);
    Ok(())
}
