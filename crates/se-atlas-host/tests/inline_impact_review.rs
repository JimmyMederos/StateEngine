//! A defining file's own inline tests reach its impact as zero-hop tests,
//! never as a hop from the file back to itself.

mod support;

use se_atlas::index::custody::FULL_READ_LIMIT;
use se_types::code::{
    Accuracy, AtlasTarget, AtlasText as _, CoverageReason, ImpactQuery, QueryBudget, QueryText,
    RefsQuery,
};
use std::time::Duration;
use support::*;

#[test]
fn inline_tests_are_zero_hops_from_their_defining_file() -> TestResult {
    let mut live = LiveRoot::start(
        "inline-impact",
        &[
            (
                "src/lib.rs",
                "pub fn inline_covered_helper() -> u32 { 7 }\n\
                 #[cfg(all(test, feature = \"extra\"))]\n\
                 mod tests {\n    #[test]\n    fn helper_is_seven() {\n        \
                 assert_eq!(super::inline_covered_helper(), 7);\n    }\n}\n",
            ),
            ("src/other.rs", "pub fn unrelated_plain_fn() {}\n"),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let impact = present(
        live.root()?
            .impact(&impact_query("src/lib.rs")?, &DenyAllRecords)?
            .data,
    )?;
    let inline: Vec<_> = impact
        .tests
        .iter()
        .filter(|test| test.pointer.path.as_str() == "src/lib.rs")
        .collect();
    assert_eq!(inline.len(), 1, "{:?}", impact.tests);
    assert!(inline[0].hops.is_empty(), "{:?}", inline[0]);
    assert!(inline[0].file_hops.is_empty(), "{:?}", inline[0]);
    assert!(
        impact
            .tests
            .iter()
            .chain(&impact.dependents)
            .all(|d| d.pointer.path.as_str() != "src/other.rs"),
        "{impact:?}"
    );
    live.stop(STOP_TIMEOUT)
}

fn symbol_impact_query(
    name: &str,
    include_name_only: bool,
    work: Duration,
) -> se_types::Result<ImpactQuery> {
    Ok(ImpactQuery {
        target: AtlasTarget::Auto(QueryText::new(name)?),
        depth: 2,
        include_name_only,
        next: None,
        budget: QueryBudget {
            max_results: 50,
            max_bytes: 65_536,
            work,
        }
        .checked()?,
    })
}

#[test]
fn manifest_only_edit_while_stopped_relinks_unchanged_importers_on_restart() -> TestResult {
    let mut live = LiveRoot::start(
        "manifest-restart",
        &[
            (
                "crates/a/Cargo.toml",
                "[package]\nname = \"pkg-a\"\n[lib]\nname = \"target_crate\"\n",
            ),
            ("crates/a/src/lib.rs", "pub fn shared_entry() {}\n"),
            (
                "crates/b/Cargo.toml",
                "[package]\nname = \"pkg-b\"\n[lib]\nname = \"other_crate\"\n",
            ),
            ("crates/b/src/lib.rs", "pub fn shared_entry() {}\n"),
            (
                "crates/app/src/main.rs",
                "use target_crate::shared_entry;\nfn run() { shared_entry(); }\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let before = present(
        live.root()?
            .impact(&impact_query("crates/a/src/lib.rs")?, &DenyAllRecords)?
            .data,
    )?;
    assert!(
        before
            .dependents
            .iter()
            .any(|d| d.pointer.path.as_str() == "crates/app/src/main.rs")
    );

    // Stop the root, edit ONLY [lib].name in Cargo.toml, and restart without touching main.rs.
    live.stop(STOP_TIMEOUT)?;
    live.repo.write(
        "crates/a/Cargo.toml",
        "[package]\nname = \"pkg-a\"\n[lib]\nname = \"old_crate\"\n",
    )?;
    live.repo.write(
        "crates/b/Cargo.toml",
        "[package]\nname = \"pkg-b\"\n[lib]\nname = \"target_crate\"\n",
    )?;
    live.restart()?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;

    let after_a = present(
        live.root()?
            .impact(&impact_query("crates/a/src/lib.rs")?, &DenyAllRecords)?
            .data,
    )?;
    assert!(
        !after_a
            .dependents
            .iter()
            .any(|d| d.pointer.path.as_str() == "crates/app/src/main.rs"),
        "stale edge to crates/a/src/lib.rs must be cleared after restart: {after_a:?}"
    );
    let after_b = present(
        live.root()?
            .impact(&impact_query("crates/b/src/lib.rs")?, &DenyAllRecords)?
            .data,
    )?;
    assert!(
        after_b
            .dependents
            .iter()
            .any(|d| d.pointer.path.as_str() == "crates/app/src/main.rs"),
        "unchanged importer must re-resolve to crates/b/src/lib.rs after restart: {after_b:?}"
    );
    let refs_b = present(
        live.root()?
            .refs(&RefsQuery {
                target: AtlasTarget::Auto(QueryText::new("crates/b/src/lib.rs:1")?),
                include_name_only: false,
                kinds: Vec::new(),
                next: None,
                budget: budget(50, 65_536)?,
            })?
            .data,
    )?;
    assert!(
        refs_b
            .items()
            .iter()
            .any(|r| matches!(r, se_types::code::ReferenceHit::Code(c) if c.site.path.as_str() == "crates/app/src/main.rs"))
    );
    live.stop(STOP_TIMEOUT)
}

#[test]
fn impact_wire_marks_incomplete_on_unreadable_source_cap_and_deadline() -> TestResult {
    let mut live = LiveRoot::start(
        "impact-certainty",
        &[(
            "src/chain.rs",
            "fn f0() {}\nfn f1() { f0(); }\nfn f2() { f1(); }\nfn f3() { f2(); }\nfn f4() { f3(); }\npub fn f5() { f4(); }\n",
        )],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;

    // 1. Intra-file depth cap hit -> complete == false, frontier_count_complete == false, ResultLimit
    let capped_ans = live.root()?.impact(
        &symbol_impact_query("f0", false, Duration::from_millis(250))?,
        &DenyAllRecords,
    )?;
    let capped = present(capped_ans.data)?;
    assert!(
        !capped.complete,
        "capped intra-file walk must not claim complete"
    );
    assert!(!capped.frontier_count_complete);
    assert!(
        capped_ans
            .index
            .coverage
            .reasons
            .contains(&CoverageReason::ResultLimit)
    );

    // 2. Zero deadline -> complete == false, TimeLimit
    let expired_ans = live.root()?.impact(
        &symbol_impact_query("f0", false, Duration::from_nanos(1))?,
        &DenyAllRecords,
    )?;
    let expired = present(expired_ans.data)?;
    assert!(!expired.complete);
    assert!(!expired.frontier_count_complete);
    assert!(
        expired_ans
            .index
            .coverage
            .reasons
            .contains(&CoverageReason::TimeLimit)
    );

    // 3. Unreadable defining file (remove source file on disk without waiting for settle)
    let mut live_unreadable = LiveRoot::start(
        "impact-unreadable-wire",
        &[("src/lib.rs", "fn leaf() {}\npub fn caller() { leaf(); }\n")],
    )?;
    wait_current(live_unreadable.root()?, SETTLE_TIMEOUT)?;
    std::fs::remove_file(live_unreadable.repo.join("src/lib.rs"))?;
    let ans = live_unreadable.root()?.impact(
        &symbol_impact_query("leaf", false, Duration::from_millis(250))?,
        &DenyAllRecords,
    )?;
    if let se_types::Read::Present { value } = ans.data {
        assert!(
            !value.complete,
            "deleted defining file must never claim complete"
        );
        assert!(!value.frontier_count_complete);
    }
    live.stop(STOP_TIMEOUT)?;
    live_unreadable.stop(STOP_TIMEOUT)
}

#[test]
fn same_directory_js_comment_test_is_excluded_unless_include_name_only() -> TestResult {
    let mut live = LiveRoot::start(
        "impact-name-only-gating",
        &[
            (
                "src/target.js",
                "export function targetWidget() { return 1; }\n",
            ),
            (
                "src/unrelated.test.js",
                "// mentions targetWidget only in a comment\ndescribe('unrelated', () => {});\n",
            ),
            (
                "src/direct.test.js",
                "import { targetWidget } from './target.js';\ndescribe('direct', () => { targetWidget(); });\n",
            ),
            (
                "pkg/calc.go",
                "package pkg\nfunc GoTarget() int { return 1 }\n",
            ),
            (
                "pkg/suite_test.go",
                "package pkg\nimport \"testing\"\nfunc TestSuite(t *testing.T) { _ = GoTarget() }\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;

    let strict = present(
        live.root()?
            .impact(
                &symbol_impact_query("targetWidget", false, Duration::from_millis(250))?,
                &DenyAllRecords,
            )?
            .data,
    )?;
    assert!(
        strict
            .tests
            .iter()
            .any(|t| t.pointer.path.as_str() == "src/direct.test.js")
    );
    assert!(
        !strict
            .tests
            .iter()
            .chain(&strict.dependents)
            .any(|t| t.pointer.path.as_str() == "src/unrelated.test.js"),
        "same-dir JS test mentioning symbol only in a comment must be excluded when include_name_only=false: {strict:?}"
    );

    let with_name_only = present(
        live.root()?
            .impact(
                &symbol_impact_query("targetWidget", true, Duration::from_millis(250))?,
                &DenyAllRecords,
            )?
            .data,
    )?;
    let unrelated = with_name_only
        .tests
        .iter()
        .find(|t| t.pointer.path.as_str() == "src/unrelated.test.js")
        .ok_or("unrelated.test.js should appear when include_name_only=true")?;
    assert_eq!(unrelated.file_hops[0].accuracy, Accuracy::NameOnly);

    let go_strict = present(
        live.root()?
            .impact(
                &symbol_impact_query("GoTarget", false, Duration::from_millis(250))?,
                &DenyAllRecords,
            )?
            .data,
    )?;
    assert!(
        go_strict
            .tests
            .iter()
            .any(|t| t.pointer.path.as_str() == "pkg/suite_test.go"),
        "same-package Go test must still be included when include_name_only=false: {go_strict:?}"
    );
    live.stop(STOP_TIMEOUT)
}

#[test]
fn strict_impact_excludes_go_external_test_package_comment_only_and_filename_match() -> TestResult {
    let mut live = LiveRoot::start(
        "impact-strict-go-and-name",
        &[
            (
                "src/target.js",
                "export function targetAlpha() { return 1; }\n",
            ),
            (
                "src/target.test.js",
                "// unrelated file sharing target.js stem without importing it\ndescribe('other', () => {});\n",
            ),
            (
                "pkg/calc.go",
                "package calc\nfunc GoStrictTarget() int { return 1 }\n",
            ),
            (
                "pkg/real_test.go",
                "package calc\nimport \"testing\"\nfunc TestReal(t *testing.T) { _ = GoStrictTarget() }\n",
            ),
            (
                "pkg/comment_test.go",
                "package calc\nimport \"testing\"\n// GoStrictTarget only in comment\nfunc TestComment(t *testing.T) {}\n",
            ),
            (
                "pkg/external_test.go",
                "package calc_test\nimport \"testing\"\n// GoStrictTarget in external test package without importing calc\nfunc TestExternal(t *testing.T) {}\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;

    // Filename-only `src/target.test.js` must NOT appear when include_name_only=false.
    let js_strict = present(
        live.root()?
            .impact(
                &symbol_impact_query("targetAlpha", false, Duration::from_millis(250))?,
                &DenyAllRecords,
            )?
            .data,
    )?;
    assert!(
        !js_strict
            .tests
            .iter()
            .any(|t| t.pointer.path.as_str() == "src/target.test.js"),
        "unrelated target.test.js must be excluded when include_name_only=false: {js_strict:?}"
    );
    let js_loose = present(
        live.root()?
            .impact(
                &symbol_impact_query("targetAlpha", true, Duration::from_millis(250))?,
                &DenyAllRecords,
            )?
            .data,
    )?;
    let named_js = js_loose
        .tests
        .iter()
        .find(|t| t.pointer.path.as_str() == "src/target.test.js")
        .ok_or("target.test.js should appear when include_name_only=true")?;
    assert_eq!(named_js.file_hops[0].accuracy, Accuracy::NameOnly);

    // Go strict impact includes only same-package code reference (`pkg/real_test.go`).
    let go_strict = present(
        live.root()?
            .impact(
                &symbol_impact_query("GoStrictTarget", false, Duration::from_millis(250))?,
                &DenyAllRecords,
            )?
            .data,
    )?;
    let real_go = go_strict
        .tests
        .iter()
        .find(|t| t.pointer.path.as_str() == "pkg/real_test.go")
        .ok_or("same-package Go test calling symbol in code must be included")?;
    assert_eq!(real_go.file_hops[0].accuracy, Accuracy::ImportedFile);
    assert!(
        !go_strict
            .tests
            .iter()
            .any(|t| t.pointer.path.as_str() == "pkg/comment_test.go"),
        "same-package Go test mentioning symbol only in a comment must be excluded: {go_strict:?}"
    );
    assert!(
        !go_strict
            .tests
            .iter()
            .any(|t| t.pointer.path.as_str() == "pkg/external_test.go"),
        "external package calc_test without import must be excluded: {go_strict:?}"
    );
    live.stop(STOP_TIMEOUT)
}

#[test]
fn wire_refs_surfaces_nine_hop_reexport_truncation() -> TestResult {
    let mut files: Vec<(String, String)> = vec![(
        "src/leaf.ts".to_owned(),
        "export function wireDeepTarget() { return 1; }\n".to_owned(),
    )];
    let mut prev = "./leaf".to_owned();
    for hop in 1..=9 {
        let path = format!("src/b{hop}.ts");
        files.push((path, format!("export * from '{prev}';\n")));
        prev = format!("./b{hop}");
    }
    files.push((
        "src/consumer.ts".to_owned(),
        "import { wireDeepTarget } from './b9';\nexport const v = wireDeepTarget();\n".to_owned(),
    ));
    let refs_slice: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    let mut live = LiveRoot::start("wire-nine-hop-refs", &refs_slice)?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;

    let query = RefsQuery {
        target: AtlasTarget::Auto(QueryText::new("wireDeepTarget")?),
        kinds: Vec::new(),
        include_name_only: false,
        next: None,
        budget: QueryBudget {
            max_results: 50,
            max_bytes: 65_536,
            work: Duration::from_millis(250),
        }
        .checked()?,
    };
    let ans = live.root()?.refs(&query)?;
    assert!(
        ans.index
            .coverage
            .reasons
            .contains(&CoverageReason::ResultLimit),
        "9-hop re-export truncation must report CoverageReason::ResultLimit: {:?}",
        ans.index.coverage.reasons
    );
    let page = present(ans.data)?;
    assert!(
        !page.window().complete()
            && page.window().omitted().reason == Some(se_types::OmissionReason::SourceIncomplete),
        "truncated refs traversal must not claim complete: {:?}",
        page.window()
    );
    live.stop(STOP_TIMEOUT)
}

#[test]
fn oversized_multiline_source_file_reports_partial_with_source_bytes_limit() -> TestResult {
    // A megabyte of source is read whole and leaves nothing partial.
    let mut large = String::with_capacity(1_150_000);
    for i in 0..38_000 {
        large.push_str(&format!("export const item_{i:05} = {i};\n"));
    }
    assert!(large.len() > 1 << 20);
    let mut whole = LiveRoot::start("large-multiline-whole", &[("src/large.ts", &large)])?;
    let summary = wait_current(whole.root()?, SETTLE_TIMEOUT)?;
    assert_eq!(summary.coverage.partial_files, 0);
    whole.stop(STOP_TIMEOUT)?;

    // Words would double the time it takes to read and prove nothing more.
    let line = format!("// {}\n", "-".repeat(76));
    let lines = usize::try_from(FULL_READ_LIMIT)? / line.len() + 1;
    let huge = format!("export const first = 1;\n{}", line.repeat(lines));
    // Reading 32 MiB takes a while in a build without optimization.
    let patience = Duration::from_secs(60);
    let mut live = LiveRoot::start(
        "oversized-multiline-partial",
        &[
            ("src/small.ts", "export const ok = 1;\n"),
            ("src/large.ts", huge.as_str()),
        ],
    )?;
    let root = live.root()?;
    let deadline = std::time::Instant::now() + patience;
    let summary = loop {
        let s = root.summary()?;
        if matches!(s.state, se_types::code::IndexState::Partial { .. })
            && s.coverage
                .reasons
                .contains(&CoverageReason::SourceBytesLimit)
        {
            break s;
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("expected Partial + SourceBytesLimit, got {s:?}").into());
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let se_types::code::IndexState::Partial { error } = &summary.state else {
        return Err(format!("expected Partial, got {summary:?}").into());
    };
    let named = "src/large.ts (only its first 32 MiB are read)";
    assert!(error.message().contains(named), "{}", error.message());
    assert!(summary.coverage.partial_files >= 1);
    live.stop(STOP_TIMEOUT)
}
