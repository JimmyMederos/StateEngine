#![cfg(feature = "listener")]
//! The inspect packet, the repository map and impact of a diff, answered by
//! a live engine through the host's own executor and rendered by the shared
//! compact renderer for the CLI and for an agent's tool call.

mod support;

use se_atlas_host::atlas_queries::{Surface, compact, execute};
use se_core::ops::{
    AnyOutput, AtlasImpact, AtlasInspect, AtlasInspectOutput, AtlasMap, AtlasOptions, AtlasRead,
};
use se_types::{
    Read,
    code::{
        AtlasCursor, AtlasFormat, AtlasPrincipal, AtlasTarget, AtlasText as _, BlockApart,
        BulkReason, CodeChange, DiffScope, Impact, InspectFocus, InspectSection, QueryText,
    },
};
use std::{fmt::Write as _, process::Command};
use support::*;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

fn options(format: AtlasFormat) -> AtlasOptions {
    AtlasOptions {
        root: None,
        cursor: None,
        limit: None,
        byte_budget: 16384,
        format,
        explain: false,
        require_complete: false,
    }
}

fn inspect_input(target: &str, format: AtlasFormat) -> Outcome<AtlasInspect> {
    Ok(AtlasInspect {
        target: AtlasTarget::Auto(QueryText::new(target)?),
        section: None,
        include_body: true,
        options: options(format),
    })
}

fn run(live: &LiveRoot, read: AtlasRead) -> Outcome<AnyOutput> {
    Ok(execute(
        live.root()?,
        &read,
        &DenyAllRecords,
        &AtlasPrincipal::Guest,
    )?)
}

fn inspect(live: &LiveRoot, input: AtlasInspect) -> Outcome<AtlasInspectOutput> {
    match run(live, AtlasRead::Inspect(input))? {
        AnyOutput::AtlasInspect(output) => Ok(output.value),
        other => Err(format!("not an inspect answer: {other:?}").into()),
    }
}

fn text(output: AnyOutput, surface: Surface) -> Outcome<String> {
    compact(&output, 16384 - 256, false, surface)?.ok_or_else(|| "no compact text".into())
}

fn library() -> String {
    let mut lib = String::from(
        "pub mod caller;\npub mod twin_a;\npub mod twin_b;\n\n\
         pub fn alpha(x: u32) -> u32 {\n    let y = x + 1;\n    y * 2\n}\n\n\
         pub fn long_body() -> u32 {\n    let mut total = 0;\n",
    );
    for n in 0..60 {
        let _ = writeln!(lib, "    total += {n};");
    }
    lib.push_str("    total\n}\n");
    lib
}

fn callers() -> String {
    let mut text = String::from("use crate::alpha;\n");
    for n in 0..30 {
        let _ = writeln!(text, "pub fn call_{n}() -> u32 {{ alpha({n}) }}");
    }
    text
}

fn start(label: &str) -> Outcome<LiveRoot> {
    let (lib, callers) = (library(), callers());
    let live = LiveRoot::start(
        label,
        &[
            ("src/lib.rs", lib.as_str()),
            ("src/caller.rs", callers.as_str()),
            ("src/twin_a.rs", "pub fn twin() -> u8 { 1 }\n"),
            ("src/twin_b.rs", "pub fn twin() -> u8 { 2 }\n"),
            (
                "py/bidi.py",
                "def delta(a=\"\u{202e}gnp.exe\"):\n    return a\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    Ok(live)
}

#[test]
fn one_definition_arrives_with_its_signature_and_bounded_body() -> TestResult {
    let mut live = start("inspect-definition")?;
    let output = inspect(&live, inspect_input("alpha", AtlasFormat::Json)?)?;
    let Some(InspectFocus::Definition(definition)) = &output.focus else {
        return Err(format!("no single definition: {:?}", output.focus).into());
    };
    let sig = definition.candidate.sig.as_deref().unwrap_or_default();
    assert!(sig.contains("pub fn alpha(x: u32) -> u32"), "{sig}");
    assert_eq!(definition.candidate.path.as_str(), "src/lib.rs");
    let body = definition.body.as_ref().ok_or("no body")?;
    assert!(body.text.contains("let y = x + 1;") && body.text.contains("y * 2"));
    assert!(body.complete, "{body:?}");
    assert!(output.outline.is_some() && output.refs.is_some());
    assert!(output.impact.is_some() && output.changes.is_some());

    let rendered = text(
        run(
            &live,
            AtlasRead::Inspect(inspect_input("alpha", AtlasFormat::Compact)?),
        )?,
        Surface::Tool,
    )?;
    assert!(
        rendered.starts_with("Function src/lib.rs:5-8\n```\npub fn alpha(x: u32) -> u32 {\n"),
        "{rendered}"
    );
    assert!(rendered.contains("let y = x + 1;"), "{rendered}");
    assert!(!rendered.contains("se atlas"), "{rendered}");
    // A coverage footer the sections share closes the packet once.
    let footers: Vec<_> = rendered
        .lines()
        .filter(|l| l.starts_with("index: "))
        .collect();
    let distinct: std::collections::BTreeSet<_> = footers.iter().collect();
    assert_eq!(footers.len(), distinct.len(), "{rendered}");
    assert!(
        rendered.ends_with("index: current · 5 files\n"),
        "{rendered}"
    );

    // A long definition is cut at the hit-body ceiling and says where it goes on.
    let long = inspect(&live, inspect_input("long_body", AtlasFormat::Json)?)?;
    let Some(InspectFocus::Definition(definition)) = &long.focus else {
        return Err("long_body has no single definition".into());
    };
    let body = definition.body.as_ref().ok_or("no body")?;
    assert!(
        !body.complete && body.text.lines().count() <= 40,
        "{body:?}"
    );
    let rendered = text(
        run(
            &live,
            AtlasRead::Inspect(inspect_input("long_body", AtlasFormat::Compact)?),
        )?,
        Surface::Cli,
    )?;
    assert!(rendered.contains("[body continues at line"), "{rendered}");

    let mut bare = inspect_input("alpha", AtlasFormat::Json)?;
    bare.include_body = false;
    let Some(InspectFocus::Definition(definition)) = inspect(&live, bare)?.focus else {
        return Err("include_body false lost the definition".into());
    };
    assert!(definition.body.is_none() && definition.candidate.sig.is_some());
    live.stop(STOP_TIMEOUT)
}

#[test]
fn several_definitions_list_once_and_text_stays_sanitized() -> TestResult {
    let mut live = start("inspect-candidates")?;
    let output = inspect(&live, inspect_input("twin", AtlasFormat::Json)?)?;
    let Some(InspectFocus::Candidates { items, capped }) = &output.focus else {
        return Err(format!("no candidate list: {:?}", output.focus).into());
    };
    let paths: Vec<_> = items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(paths, ["src/twin_a.rs", "src/twin_b.rs"]);
    assert!(!capped && items.iter().all(|item| item.sig.is_some()));
    let unknown = [
        output
            .outline
            .as_ref()
            .map(|answer| &answer.data)
            .and_then(|data| match data {
                Read::Unknown { what } => Some(what.clone()),
                _ => None,
            }),
        output
            .changes
            .as_ref()
            .map(|answer| &answer.data)
            .and_then(|data| match data {
                Read::Unknown { what } => Some(what.clone()),
                _ => None,
            }),
    ];
    for what in unknown {
        let what = what.ok_or("expected an Unknown outline and changes")?;
        // The candidates already name each file; the reason does not repeat them.
        assert!(!what.contains("twin_a.rs"), "{what}");
    }
    let rendered = text(
        run(
            &live,
            AtlasRead::Inspect(inspect_input("twin", AtlasFormat::Compact)?),
        )?,
        Surface::Tool,
    )?;
    assert!(
        rendered.starts_with(
            "2 definitions of twin; inspect one by its path:line\n\
             src/twin_a.rs:1: pub fn twin() -> u8"
        ),
        "{rendered}"
    );
    assert_eq!(rendered.matches("src/twin_a.rs:1").count(), 1, "{rendered}");

    // A BiDi override in a signature and body reaches JSON intact but never
    // reaches a terminal raw.
    let rendered = text(
        run(
            &live,
            AtlasRead::Inspect(inspect_input("delta", AtlasFormat::Compact)?),
        )?,
        Surface::Tool,
    )?;
    assert!(rendered.contains("def delta"), "{rendered}");
    assert!(!rendered.contains('\u{202e}'), "{rendered:?}");
    assert!(rendered.contains("\\u{202e}"), "{rendered:?}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn one_section_pages_on_with_its_cursor_and_hints_name_the_surface() -> TestResult {
    let mut live = start("inspect-section")?;
    let mut input = inspect_input("alpha", AtlasFormat::Json)?;
    input.section = Some(InspectSection::Refs);
    input.options.limit = Some(5);
    let first = inspect(&live, input.clone())?;
    assert!(first.focus.is_none() && first.outline.is_none());
    assert!(first.impact.is_none() && first.changes.is_none());
    let page = match first.refs.map(|answer| answer.data) {
        Some(Read::Present { value }) => value,
        other => return Err(format!("no refs page: {other:?}").into()),
    };
    let next = page.next().ok_or("five of thirty callers left no cursor")?;
    input.options.cursor = Some(AtlasCursor::new(next.as_str())?);
    let second = match inspect(&live, input.clone())?
        .refs
        .map(|answer| answer.data)
    {
        Some(Read::Present { value }) => value,
        other => return Err(format!("no second refs page: {other:?}").into()),
    };
    assert!(!second.items().is_empty());
    assert_ne!(
        format!("{:?}", page.items()),
        format!("{:?}", second.items())
    );

    input.options.cursor = None;
    input.options.format = AtlasFormat::Compact;
    let output = run(&live, AtlasRead::Inspect(input.clone()))?;
    let tool = text(output.clone(), Surface::Tool)?;
    // The path once, then a line for each caller in it.
    assert!(tool.starts_with("src/caller.rs\n  "), "{tool}");
    assert_eq!(tool.matches("src/caller.rs").count(), 1, "{tool}");
    assert!(
        tool.contains("\n  L2 pub fn call_0() -> u32 { alpha(0) }\n"),
        "{tool}"
    );
    assert!(tool.contains("more: section \"refs\" cursor "), "{tool}");
    assert!(!tool.contains("--"), "{tool}");
    let cli = text(output, Surface::Cli)?;
    assert!(cli.contains("more: --section refs --cursor "), "{cli}");

    // A cursor names one section's page, so it needs that section.
    input.section = None;
    input.options.cursor = Some(AtlasCursor::new(next.as_str())?);
    assert!(input.query().is_err());
    live.stop(STOP_TIMEOUT)
}

#[test]
fn recent_edits_keep_real_edits_and_drop_index_rebuilds() -> TestResult {
    let mut live = start("inspect-changes")?;
    let rebuilds = |output: &AtlasInspectOutput| {
        match output.changes.as_ref().map(|a| &a.data) {
        Some(Read::Present { value }) => Ok(value
            .items()
            .iter()
            .filter(|change| {
                matches!(change, CodeChange::Bulk(bulk) if bulk.reason == BulkReason::WatchReconcile)
            })
            .count()),
        other => Err(format!("changes unreadable: {other:?}")),
    }
    };
    let output = inspect(&live, inspect_input("src/twin_a.rs", AtlasFormat::Json)?)?;
    assert_eq!(rebuilds(&output)?, 0, "{:?}", output.changes);
    live.repo.write(
        "src/twin_a.rs",
        "pub fn twin() -> u8 { 1 }\npub fn added_later() -> u8 { 3 }\n",
    )?;
    let output = wait_until(SETTLE_TIMEOUT, "the edit in recent changes", || {
        let output = inspect(&live, inspect_input("src/twin_a.rs", AtlasFormat::Json)?)?;
        let edited = matches!(
            output.changes.as_ref().map(|a| &a.data),
            Some(Read::Present { value })
                if value.items().iter().any(|c| matches!(c, CodeChange::Edit(_)))
        );
        Ok(edited.then_some(output))
    })?;
    assert_eq!(rebuilds(&output)?, 0, "{:?}", output.changes);
    live.stop(STOP_TIMEOUT)
}

#[test]
fn map_digests_the_repository_within_budget_and_sanitized() -> TestResult {
    let mut live = start("atlas-map")?;
    live.repo
        .write("e\u{202e}vil/one.rs", "pub fn one() {}\n")?;
    live.repo
        .write("e\u{202e}vil/two.rs", "pub fn two() {}\n")?;
    let output = wait_until(SETTLE_TIMEOUT, "map to index the new directory", || {
        let mut budgeted = options(AtlasFormat::Compact);
        budgeted.byte_budget = 2048;
        let output = run(&live, AtlasRead::Map(AtlasMap { options: budgeted }))?;
        let settled = matches!(
            &output,
            AnyOutput::AtlasMap(map)
                if matches!(&map.value.answer.data, Read::Present { value } if value.current && value.files >= 7)
        );
        Ok(settled.then_some(output))
    })?;
    let AnyOutput::AtlasMap(map) = &output else {
        return Err("not a map answer".into());
    };
    let Read::Present { value } = &map.value.answer.data else {
        return Err(format!("no map: {:?}", map.value.answer.data).into());
    };
    assert!(value.files >= 7, "{value:?}");
    assert!(
        value.areas.iter().any(|(area, _)| area == "src"),
        "{value:?}"
    );
    let rendered = compact(&output, 2048 - 256, false, Surface::Tool)?.ok_or("no text")?;
    assert!(rendered.len() <= 2048 - 256);
    assert!(rendered.contains("# areas") && rendered.contains("src · "));
    assert!(!rendered.contains('\u{202e}'), "{rendered:?}");
    assert_eq!(output.atlas_exit(false), Some(0));
    let refused = AtlasMap {
        options: AtlasOptions {
            limit: Some(3),
            ..options(AtlasFormat::Json)
        },
    };
    assert!(se_core::ops::Validate::validate(&refused).is_err());
    live.stop(STOP_TIMEOUT)
}

fn git(repo: &std::path::Path, args: &[&str]) -> TestResult {
    let status = Command::new("git")
        .current_dir(repo)
        .args([
            "-c",
            "user.name=Example",
            "-c",
            "user.email=example@example.invalid",
        ])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .status()?;
    if !status.success() {
        return Err(format!("git {args:?} failed: {status}").into());
    }
    Ok(())
}

fn impact_of(target: Option<&str>, diff: Option<&str>) -> Outcome<AtlasImpact> {
    Ok(AtlasImpact {
        target: target
            .map(|name| QueryText::new(name).map(AtlasTarget::Auto))
            .transpose()?,
        diff: diff.map(str::to_owned),
        depth: 2,
        include_name_only: false,
        options: options(AtlasFormat::Json),
    })
}

/// `files` committed as the diff base, then indexed.
fn committed(label: &str, files: &[(&str, &str)]) -> Outcome<LiveRoot> {
    let repo = TempDir::new(&format!("{label}-repo"))?;
    let state = TempDir::new(&format!("{label}-state"))?;
    for (path, text) in files {
        repo.write(path, text)?;
    }
    git(repo.path(), &["init", "-q"])?;
    git(repo.path(), &["add", "."])?;
    git(repo.path(), &["commit", "-q", "-m", "base"])?;
    let live = LiveRoot::start_in(repo, state)?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    Ok(live)
}

/// A library and `count` modules that each import it, committed and indexed;
/// returns the library's text and the module names.
fn importers(label: &str, count: usize) -> Outcome<(LiveRoot, String, Vec<String>)> {
    let modules: Vec<String> = (0..count)
        .map(|n| format!("a_rather_long_module_name_number_{n:02}"))
        .collect();
    let mut lib = String::new();
    for module in &modules {
        let _ = writeln!(lib, "pub mod {module};");
    }
    lib.push_str("pub fn shared() -> u32 { 1 }\n");
    let paths: Vec<String> = modules.iter().map(|m| format!("src/{m}.rs")).collect();
    let mut files = vec![("src/lib.rs", lib.as_str())];
    for path in &paths {
        files.push((
            path.as_str(),
            "use crate::shared;\npub fn user() -> u32 { shared() }\n",
        ));
    }
    Ok((committed(label, &files)?, lib, modules))
}

fn impact_answer(output: &AnyOutput) -> Outcome<(&Impact, &DiffScope)> {
    let AnyOutput::AtlasImpact(impact) = output else {
        return Err("not an impact answer".into());
    };
    let scope = impact.value.diff.as_ref().ok_or("no diff scope")?;
    match &impact.value.answer.data {
        Read::Present { value } => Ok((value, scope)),
        other => Err(format!("no impact: {other:?}").into()),
    }
}

#[test]
fn impact_of_a_diff_combines_changed_files_and_refuses_a_second_target() -> TestResult {
    let mut live = committed(
        "impact-diff",
        &[
            (
                "src/lib.rs",
                "pub mod user;\npub mod other;\npub fn shared() -> u32 { 1 }\n",
            ),
            (
                "src/user.rs",
                "use crate::shared;\npub fn user() -> u32 { shared() }\n",
            ),
            ("src/other.rs", "pub fn untouched() -> u32 { 2 }\n"),
            (
                "tests/covers.rs",
                "use example::shared;\n#[test]\nfn shared_is_one() { assert_eq!(shared(), 1); }\n",
            ),
        ],
    )?;
    live.repo.write(
        "src/lib.rs",
        "pub mod user;\npub mod other;\npub fn shared() -> u32 { 41 + 1 }\n",
    )?;
    live.repo.write("notes.txt", "untracked\n")?;

    let output = run(&live, AtlasRead::Impact(impact_of(None, Some("HEAD"))?))?;
    let AnyOutput::AtlasImpact(impact) = &output else {
        return Err("not an impact answer".into());
    };
    let scope = impact.value.diff.as_ref().ok_or("no diff scope")?;
    let changed: Vec<_> = scope.paths.iter().map(|path| path.as_str()).collect();
    assert_eq!(changed, ["notes.txt", "src/lib.rs"], "{scope:?}");
    let Read::Present { value } = &impact.value.answer.data else {
        return Err(format!("no impact: {:?}", impact.value.answer.data).into());
    };
    let reached: Vec<_> = value
        .dependents
        .iter()
        .chain(&value.tests)
        .map(|dependent| dependent.pointer.path.as_str())
        .collect();
    assert!(reached.contains(&"src/user.rs"), "{reached:?}");
    assert!(!reached.contains(&"src/other.rs"), "{reached:?}");
    assert!(
        !reached.contains(&"src/lib.rs"),
        "changed files are not their own dependents"
    );
    let rendered = compact(&output, 16384 - 256, false, Surface::Cli)?.ok_or("no text")?;
    assert!(
        rendered.starts_with("diff against HEAD: 2 changed files"),
        "{rendered}"
    );

    assert!(rendered.contains("tests/covers.rs"), "{rendered}");

    // Editing the test as well must not make the change read as untested.
    live.repo.write(
        "tests/covers.rs",
        "use example::shared;\n#[test]\nfn shared_is_42() { assert_eq!(shared(), 42); }\n",
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let output = run(&live, AtlasRead::Impact(impact_of(None, Some("HEAD"))?))?;
    let rendered = compact(&output, 16384 - 256, false, Surface::Cli)?.ok_or("no text")?;
    assert!(
        rendered.contains("\nchanged tests to run: tests/covers.rs\n"),
        "{rendered}"
    );
    assert!(rendered.contains("\ntests/covers.rs\n"), "{rendered}");
    assert!(!rendered.contains("tests: none"), "{rendered}");

    let both = impact_of(Some("shared"), Some("HEAD"))?;
    let refusal = se_core::ops::Validate::validate(&both)
        .err()
        .ok_or("a target with --diff was accepted")?;
    assert!(refusal.to_string().contains("not both"), "{refusal}");
    let bad = impact_of(None, Some("HEAD..main"))?;
    assert!(se_core::ops::Validate::validate(&bad).is_err());
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_diff_of_source_and_test_reaches_no_test_through_helper_names() -> TestResult {
    let mut live = committed(
        "impact-diff-helpers",
        &[
            ("crates/one/src/lib.rs", "pub fn quiet() -> u32 { 1 }\n"),
            (
                "crates/one/tests/edited.rs",
                "fn files() -> u32 { 1 }\n#[test]\nfn counts() { assert_eq!(files(), 1); }\n",
            ),
            (
                "crates/two/src/capture/command_tests.rs",
                "use helpers::*;\n#[test]\nfn captures() { assert_eq!(files(), 2); }\n",
            ),
        ],
    )?;
    live.repo
        .write("crates/one/src/lib.rs", "pub fn quiet() -> u32 { 2 }\n")?;
    live.repo.write(
        "crates/one/tests/edited.rs",
        "fn files() -> u32 { 3 }\n#[test]\nfn counts() { assert_eq!(files(), 3); }\n",
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let output = run(&live, AtlasRead::Impact(impact_of(None, Some("HEAD"))?))?;
    let (value, scope) = impact_answer(&output)?;
    assert_eq!(scope.paths.len(), 2, "{scope:?}");
    assert!(value.tests.is_empty(), "{:?}", value.tests);
    assert!(value.dependents.is_empty(), "{:?}", value.dependents);
    live.stop(STOP_TIMEOUT)
}

/// The JSON a caller receives, envelope included.
fn json_bytes(output: &AnyOutput) -> Outcome<usize> {
    Ok(serde_json::to_vec(output)?.len())
}

#[test]
fn impact_of_a_diff_past_its_read_cap_is_incomplete_and_lists_no_changed_file() -> TestResult {
    let (mut live, lib, modules) = importers("impact-diff-cap", 34)?;
    // Every module and the library change: 35 paths, past the 32 read. The
    // modules read last still import the library, so they would show up as
    // its dependents if only the read paths were kept out.
    live.repo
        .write("src/lib.rs", &format!("{lib}// edited\n"))?;
    for module in &modules {
        live.repo.write(
            &format!("src/{module}.rs"),
            "use crate::shared;\npub fn user() -> u32 { shared() + 0 }\n",
        )?;
    }
    // src/lib.rs sorts after the modules, so it is past the read cap; the
    // modules read import it, so it would come back as their dependent.
    let output = run(&live, AtlasRead::Impact(impact_of(None, Some("HEAD"))?))?;
    let AnyOutput::AtlasImpact(impact) = &output else {
        return Err("not an impact answer".into());
    };
    let scope = impact.value.diff.as_ref().ok_or("no diff scope")?;
    assert!(scope.more && scope.paths.len() == 32, "{scope:?}");
    let Read::Present { value } = &impact.value.answer.data else {
        return Err(format!("no impact: {:?}", impact.value.answer.data).into());
    };
    assert!(
        !value.complete && !value.frontier_count_complete,
        "{value:?}"
    );
    let reached: Vec<_> = value
        .dependents
        .iter()
        .chain(&value.tests)
        .map(|dependent| dependent.pointer.path.as_str())
        .collect();
    assert!(
        reached.is_empty(),
        "a changed file was listed as a dependent: {reached:?}"
    );
    assert_eq!(output.atlas_exit(true), Some(2));

    // A small budget holds the whole JSON answer, its path list included.
    let mut input = impact_of(None, Some("HEAD"))?;
    input.options.byte_budget = 2048;
    let output = run(&live, AtlasRead::Impact(input))?;
    assert!(json_bytes(&output)? <= 2048, "{output:?}");
    let AnyOutput::AtlasImpact(impact) = &output else {
        return Err("not an impact answer".into());
    };
    let scope = impact.value.diff.as_ref().ok_or("no diff scope")?;
    assert!(scope.more && scope.paths.len() < 32, "{scope:?}");
    let rendered = compact(&output, 2048 - 256, false, Surface::Cli)?.ok_or("no text")?;
    assert!(rendered.len() <= 2048 - 256, "{rendered}");
    assert!(rendered.contains("and more not listed"), "{rendered}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn inspect_json_fits_its_whole_budget_and_refuses_one_past_the_ceiling() -> TestResult {
    let quoted = format!("    // {}\n", "\\\"".repeat(30));
    let body = format!(
        "pub fn quoted() -> u32 {{\n{}    1\n}}\n",
        quoted.repeat(30)
    );
    let mut live = LiveRoot::start("inspect-escaped", &[("src/lib.rs", body.as_str())])?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let mut input = inspect_input("quoted", AtlasFormat::Json)?;
    input.options.byte_budget = 8192;
    let output = run(&live, AtlasRead::Inspect(input.clone()))?;
    assert!(json_bytes(&output)? <= 8192, "{output:?}");
    let AnyOutput::AtlasInspect(packet) = &output else {
        return Err("not an inspect answer".into());
    };
    let focus = packet.value.focus.as_ref().ok_or("no definition")?;
    assert!(serde_json::to_vec(focus)?.len() <= AtlasInspect::definition_room(8192));
    let InspectFocus::Definition(definition) = focus else {
        return Err(format!("not one definition: {focus:?}").into());
    };
    // Escaping doubles each line, so fewer lines than the raw room holds.
    let shown = definition
        .body
        .as_ref()
        .ok_or("the body was dropped whole")?;
    assert!(
        !shown.complete && shown.text.lines().count() < 30,
        "{shown:?}"
    );

    input.options.byte_budget = 262_145;
    assert!(input.query().is_err(), "a budget past 262144 was accepted");
    input.options.byte_budget = 262_144;
    assert!(input.query().is_ok());
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_definition_edited_since_indexing_never_shows_other_lines() -> TestResult {
    let mut live = start("inspect-stale-body")?;
    let original = library();
    // Insert lines above the definition and ask at once, before the index
    // catches up: the indexed line numbers then point at other live lines.
    for inserted in 1..=5 {
        let above = "// inserted above alpha\n".repeat(inserted * 3);
        let edited = original.replacen("pub fn alpha", &format!("{above}pub fn alpha"), 1);
        live.repo.write("src/lib.rs", &edited)?;
        let output = inspect(&live, inspect_input("alpha", AtlasFormat::Json)?)?;
        let Some(InspectFocus::Definition(definition)) = &output.focus else {
            continue;
        };
        if let Some(body) = &definition.body {
            assert!(
                body.text.starts_with("pub fn alpha"),
                "lines other than the definition were shown: {body:?}"
            );
            assert!(matches!(
                body.origin,
                se_types::code::BodyOrigin::LiveSource {
                    matches_index: Some(true),
                    ..
                }
            ));
        }
    }
    live.stop(STOP_TIMEOUT)
}

#[test]
fn one_impl_at_its_path_line_is_the_definition() -> TestResult {
    let shape =
        "pub struct Shape;\n\nimpl Shape {\n    pub fn area(&self) -> u32 {\n        1\n    }\n}\n";
    let mut live = LiveRoot::start("inspect-impl", &[("src/shape.rs", shape)])?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let output = inspect(&live, inspect_input("src/shape.rs:3", AtlasFormat::Json)?)?;
    let Some(InspectFocus::Definition(definition)) = &output.focus else {
        return Err(format!("one impl became a list: {:?}", output.focus).into());
    };
    assert_eq!(definition.candidate.lines.0, 3, "{definition:?}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn choices_put_the_used_definition_first_and_say_what_holds_each() -> TestResult {
    let mut live = LiveRoot::start(
        "inspect-choices",
        &[
            ("src/a_plan.rs", "pub fn decide() -> u8 { 1 }\n"),
            (
                "src/gate.rs",
                "pub struct Gate;\nimpl Gate {\n    pub fn decide(&self) -> u8 { 2 }\n}\n",
            ),
            ("src/z_rule.rs", "pub fn decide() -> u8 { 3 }\n"),
            (
                "src/user.rs",
                "use crate::z_rule::decide;\npub fn go() -> u8 { decide() }\n",
            ),
            (
                "src/lib.rs",
                "mod a_plan;\nmod gate;\nmod user;\nmod z_rule;\n",
            ),
            ("tests/fake.rs", "fn decide() -> u8 { 4 }\n"),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let input = inspect_input("decide", AtlasFormat::Compact)?;
    let output = run(&live, AtlasRead::Inspect(input))?;
    // The list is a whole answer: nothing about any one of them was asked.
    assert_eq!(output.atlas_exit(true), Some(0), "{output:?}");
    let rendered = text(output, Surface::Cli)?;
    let rows: Vec<&str> = rendered.lines().skip(1).take(4).collect();
    let starts = [
        "src/z_rule.rs:1: pub fn decide() -> u8 · 1 use",
        "src/a_plan.rs:1: pub fn decide() -> u8",
        "src/gate.rs:3 in Gate: pub fn decide(&self) -> u8",
        "tests/fake.rs:1: fn decide() -> u8",
    ];
    for (row, start) in rows.iter().zip(starts) {
        assert!(row.starts_with(start), "{row:?}: {rendered}");
    }
    assert!(!rendered.contains("# "), "{rendered}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_type_is_one_choice_with_its_impl_blocks_under_it() -> TestResult {
    let mut live = LiveRoot::start(
        "inspect-blocks",
        &[
            ("alpha/Cargo.toml", "[package]\nname = \"alpha\"\n"),
            ("alpha/src/lib.rs", "pub mod record;\npub mod store;\n"),
            (
                "alpha/src/store.rs",
                "mod fork;\npub struct Session {\n    id: u8,\n}\nimpl Session {\n    fn id(&self) -> u8 { self.id }\n}\n",
            ),
            (
                "alpha/src/store/fork.rs",
                "use super::*;\nimpl Session {\n    fn fork(&self) {}\n}\n",
            ),
            (
                "alpha/src/record.rs",
                "use crate::store::Session;\nimpl Session {\n    pub fn record(&self) {}\n}\n",
            ),
            ("beta/Cargo.toml", "[package]\nname = \"beta\"\n"),
            (
                "beta/src/lib.rs",
                "mod show;\npub struct Session;\nimpl Default for Session {\n    fn default() -> Self { Self }\n}\n",
            ),
            // Another crate's type: neither of the two above.
            (
                "beta/src/show.rs",
                "use outside::Session;\nimpl crate::Show for Session {\n    fn show(&self) {}\n}\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let input = inspect_input("Session", AtlasFormat::Compact)?;
    let rendered = text(run(&live, AtlasRead::Inspect(input))?, Surface::Cli)?;
    assert!(
        rendered.starts_with(
            "2 definitions and 1 separate impl block of Session; inspect one by its path:line\n"
        ),
        "{rendered}"
    );
    for said in [
        "alpha/src/store.rs:2-4: pub struct Session",
        "\n  impl L5-7 · alpha/src/record.rs L2-4 · alpha/src/store/fork.rs L2-4\n",
        "beta/src/lib.rs:2: pub struct Session",
        "\n  impl L3-5\n",
        "beta/src/show.rs:2-4: impl crate::Show for Session · of a type declared elsewhere\n",
    ] {
        assert!(rendered.contains(said), "{said:?}: {rendered}");
    }
    let json = inspect_input("Session", AtlasFormat::Json)?;
    let AnyOutput::AtlasInspect(found) = run(&live, AtlasRead::Inspect(json))? else {
        return Err("not an inspect answer".into());
    };
    let Some(InspectFocus::Candidates { items, .. }) = &found.value.focus else {
        return Err("not a list to choose from".into());
    };
    let blocks: Vec<usize> = items.iter().map(|item| item.blocks.len()).collect();
    assert_eq!(blocks.iter().sum::<usize>(), 4, "{items:?}");
    let apart: Vec<_> = items.iter().filter_map(|item| item.apart).collect();
    assert_eq!(apart, [BlockApart::DeclaredElsewhere]);
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_type_with_blocks_in_other_files_is_still_one_definition() -> TestResult {
    let mut live = LiveRoot::start(
        "inspect-one-type",
        &[
            ("Cargo.toml", "[package]\nname = \"example\"\n"),
            (
                "src/lib.rs",
                "pub mod ledger;\npub mod left;\npub mod post;\npub mod right;\npub mod both;\n",
            ),
            (
                "src/ledger.rs",
                "pub struct Ledger {\n    pub total: u8,\n}\n",
            ),
            (
                "src/post.rs",
                "use crate::ledger::Ledger;\nimpl Ledger {\n    pub fn post(&self) {}\n}\npub fn open() -> Ledger {\n    Ledger { total: 0 }\n}\n",
            ),
            ("src/left.rs", "pub struct Hand;\n"),
            ("src/right.rs", "pub struct Hand;\n"),
            // Either one: the block says neither.
            (
                "src/both.rs",
                "use crate::{left::*, right::*};\nimpl Hand {\n    fn wave(&self) {}\n}\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let ask = |name: &str| -> Result<String, Box<dyn std::error::Error>> {
        let input = inspect_input(name, AtlasFormat::Compact)?;
        text(run(&live, AtlasRead::Inspect(input))?, Surface::Cli)
    };
    let one = ask("Ledger")?;
    assert!(
        one.starts_with("Struct src/ledger.rs:1-3\n  impl src/post.rs L2-4\n```\n"),
        "{one}"
    );
    assert!(one.contains("in open: Ledger { total: 0 }"), "{one}");
    let hands = ask("Hand")?;
    assert!(
        hands.starts_with("2 definitions and 1 separate impl block of Hand; "),
        "{hands}"
    );
    let said = "src/both.rs:2-4: impl Hand · which type it adds to is unclear\n";
    assert!(hands.contains(said), "{hands}");
    live.stop(STOP_TIMEOUT)
}

/// A symbol name defined once, as the index resolves it now.
fn defined(live: &LiveRoot, name: &str) -> Outcome<se_atlas::query::SymbolRef> {
    let target = AtlasTarget::Auto(QueryText::new(name)?);
    let se_atlas::query::Resolved::Symbols { symbols, .. } = live.root()?.resolve(&target)? else {
        return Err(format!("{name} resolved to no definition").into());
    };
    let [one] = <[_; 1]>::try_from(symbols)
        .map_err(|all: Vec<_>| format!("{name} has {} definitions", all.len()))?;
    Ok(one)
}

/// The parameter type a line of `alpha` declares.
fn alpha_type(line: &str) -> Option<&str> {
    ["u8", "u16", "u32", "u64", "i32", "i64"]
        .into_iter()
        .find(|ty| line.contains(&format!("alpha(x: {ty})")))
}

#[test]
fn a_signature_edited_on_its_own_line_shows_only_its_own_body() -> TestResult {
    let mut live = start("inspect-same-line-sig")?;
    let original = library();
    let before = defined(&live, "alpha")?;
    assert_eq!(
        before.revision,
        *blake3::hash(original.as_bytes()).as_bytes()
    );
    let edited = original.replacen("alpha(x: u32) -> u32", "alpha(x: u64) -> u64", 1);
    live.repo.write("src/lib.rs", &edited)?;
    let after = wait_until(SETTLE_TIMEOUT, "the new signature indexed", || {
        let symbol = defined(&live, "alpha")?;
        let indexed = symbol.sig.as_deref().and_then(alpha_type) == Some("u64");
        Ok(indexed.then_some(symbol))
    })?;
    // The edit keeps the symbol's key and lines: only the revision read with
    // the signature tells the two definitions apart.
    assert_eq!(
        (&after.key, after.line, after.end_line),
        (&before.key, before.line, before.end_line)
    );
    assert_eq!(after.revision, *blake3::hash(edited.as_bytes()).as_bytes());
    // Asked at once after each edit, a body is shown only under its own
    // signature, never under the one an older or newer snapshot listed.
    for ty in ["u8", "u16", "i32", "i64"] {
        let text = original.replacen(
            "alpha(x: u32) -> u32",
            &format!("alpha(x: {ty}) -> {ty}"),
            1,
        );
        live.repo.write("src/lib.rs", &text)?;
        let output = inspect(&live, inspect_input("alpha", AtlasFormat::Json)?)?;
        let Some(InspectFocus::Definition(definition)) = &output.focus else {
            continue;
        };
        let (Some(sig), Some(body)) = (&definition.candidate.sig, &definition.body) else {
            continue;
        };
        let first = body.text.lines().next().unwrap_or_default();
        assert_eq!(alpha_type(sig), alpha_type(first), "{sig:?} over {first:?}");
    }
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_changed_path_reads_its_own_file_not_one_that_differs_by_whitespace() -> TestResult {
    let mut live = committed(
        "impact-diff-exact",
        &[
            ("foo.py", "def shared():\n    return 1\n"),
            ("user.py", "from foo import shared\n\nres = shared()\n"),
            (" foo.py", "def spaced():\n    return 2\n"),
        ],
    )?;
    // foo.py has a dependent, so reading the changed name trimmed would list it.
    let control = live
        .root()?
        .impact(&impact_query("foo.py")?, &DenyAllRecords)?;
    let control = present(control.data)?;
    let reaches_user = |impact: &Impact| {
        impact
            .dependents
            .iter()
            .chain(&impact.tests)
            .any(|dependent| dependent.pointer.path.as_str() == "user.py")
    };
    assert!(reaches_user(&control), "{control:?}");

    live.repo
        .write(" foo.py", "def spaced():\n    return 3\n")?;
    let output = run(&live, AtlasRead::Impact(impact_of(None, Some("HEAD"))?))?;
    let (value, scope) = impact_answer(&output)?;
    let changed: Vec<_> = scope.paths.iter().map(|path| path.as_str()).collect();
    assert_eq!(changed, [" foo.py"], "{scope:?}");
    assert!(!reaches_user(value), "the trimmed twin was read: {value:?}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn diff_json_fits_its_budget_as_the_terminal_prints_it() -> TestResult {
    let mut live = committed(
        "impact-diff-bidi",
        &[("src/lib.rs", "pub fn shared() -> u32 { 1 }\n")],
    )?;
    // Printed JSON escapes each U+202E from 3 bytes to 6, so these names
    // double in size on the way to the terminal.
    let bidi = "\u{202e}".repeat(40);
    for n in 0..24 {
        live.repo.write(&format!("{bidi}{n:02}.txt"), "new\n")?;
    }
    let mut input = impact_of(None, Some("HEAD"))?;
    input.options.byte_budget = 4096;
    let output = run(&live, AtlasRead::Impact(input))?;
    let mut printed = Vec::new();
    se_types::terminal::write_json(&mut printed, &se_mcp::presented(&output))?;
    assert!(printed.len() <= 4096, "{} bytes printed", printed.len());
    let (_, scope) = impact_answer(&output)?;
    assert!(scope.more && !scope.paths.is_empty(), "{scope:?}");
    assert!(scope.paths.len() < 24, "{scope:?}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_diff_impact_trimmed_to_its_budget_fails_require_complete() -> TestResult {
    let (mut live, lib, _) = importers("impact-diff-trim", 34)?;
    live.repo
        .write("src/lib.rs", &format!("{lib}// edited\n"))?;
    let mut input = impact_of(None, Some("HEAD"))?;
    input.options.byte_budget = 4096;
    // Asked again until the edit is indexed, so only the byte budget cuts it.
    let output = wait_until(SETTLE_TIMEOUT, "the edit indexed", || {
        let output = run(&live, AtlasRead::Impact(input.clone()))?;
        let counted = impact_answer(&output)?.0.frontier_count_complete;
        Ok(counted.then_some(output))
    })?;
    let (value, _) = impact_answer(&output)?;
    assert!(!value.complete && value.omitted_frontier > 0, "{value:?}");
    assert!(!value.dependents.is_empty(), "{value:?}");
    // One page with no cursor: the rows it left out are a gap.
    assert_eq!(output.atlas_exit(true), Some(2));
    assert_eq!(output.atlas_exit(false), Some(0));
    live.stop(STOP_TIMEOUT)
}

#[test]
fn impact_default_with_many_name_only_matches_stays_complete() -> TestResult {
    let mut files = vec![(
        "src/lib.rs".to_owned(),
        "pub fn solo_needle() {}\n".to_owned(),
    )];
    for n in 0..31 {
        files.push((
            format!("extra/n{n:02}.rs"),
            format!("pub fn other_{n}() {{ let _ = \"solo_needle\"; }}\n"),
        ));
    }
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_str()))
        .collect();
    let mut live = committed("impact-name-only-cap", &refs)?;
    let output = run(
        &live,
        AtlasRead::Impact(impact_of(Some("solo_needle"), None)?),
    )?;
    let AnyOutput::AtlasImpact(out) = &output else {
        return Err("not an impact answer".into());
    };
    let Read::Present { value } = &out.value.answer.data else {
        return Err(format!("no impact: {:?}", out.value.answer.data).into());
    };
    assert!(value.dependents.is_empty(), "{value:?}");
    assert_eq!(value.omitted_frontier, 0, "{value:?}");
    assert!(value.complete, "{value:?}");
    assert_eq!(output.atlas_exit(false), Some(0));
    assert_eq!(output.atlas_exit(true), Some(0));
    live.stop(STOP_TIMEOUT)
}

#[test]
fn inspect_outline_limit_fails_require_complete() -> TestResult {
    let mut live = start("outline-require-complete")?;
    let mut input = inspect_input("src/lib.rs", AtlasFormat::Json)?;
    input.section = Some(InspectSection::Outline);
    input.options.limit = Some(1);
    let output = run(&live, AtlasRead::Inspect(input))?;
    let AnyOutput::AtlasInspect(out) = &output else {
        return Err("not an inspect answer".into());
    };
    let Some(outline_answer) = &out.value.outline else {
        return Err("missing outline section".into());
    };
    let Read::Present { value } = &outline_answer.data else {
        return Err(format!("no outline: {:?}", outline_answer.data).into());
    };
    assert!(!value.complete, "{value:?}");
    assert_eq!(output.atlas_exit(false), Some(0));
    assert_eq!(output.atlas_exit(true), Some(2));
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_definition_deep_in_a_long_file_counts_its_neighbours() -> TestResult {
    let mut deep = String::new();
    for n in 0..150 {
        let _ = writeln!(deep, "pub fn declared_{n:03}() -> u32 {{ {n} }}");
    }
    let mut live = LiveRoot::start("inspect-nearby-deep", &[("src/deep.rs", deep.as_str())])?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let input = inspect_input("declared_120", AtlasFormat::Compact)?;
    let output = run(&live, AtlasRead::Inspect(input))?;
    let rendered = text(output, Surface::Tool)?;
    // Past one outline page the count is still the whole file's.
    assert!(
        rendered.contains("149 more declarations in this file (section \"outline\")"),
        "{rendered}"
    );
    assert!(!rendered.contains("declared_119"), "{rendered}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_much_used_definition_shows_some_uses_and_counts_them_all() -> TestResult {
    let mut live = start("inspect-used-by")?;
    let output = run(
        &live,
        AtlasRead::Inspect(inspect_input("alpha", AtlasFormat::Compact)?),
    )?;
    let rendered = text(output, Surface::Tool)?;
    assert!(
        rendered.contains(
            "# used by 30 lines in 1 file\nsrc/caller.rs (import L1)\n  L2 pub fn call_0() "
        ),
        "{rendered}"
    );
    // Those without their code still say where they are.
    let named = |line: usize| rendered.contains(&format!("L{line}"));
    assert!((2..=31).all(named), "{rendered}");
    live.stop(STOP_TIMEOUT)
}
