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
        AtlasCursor, AtlasFormat, AtlasPrincipal, AtlasTarget, AtlasText as _, BulkReason,
        CodeChange, InspectFocus, InspectSection, QueryText,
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
    assert!(rendered.starts_with("# definition\n"), "{rendered}");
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
    assert!(rendered.starts_with("# 2 definitions"), "{rendered}");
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
    assert!(tool.starts_with("# refs: "), "{tool}");
    assert!(
        tool.contains("more: ") && tool.contains("section NAME"),
        "{tool}"
    );
    assert!(!tool.contains("se atlas"), "{tool}");
    let cli = text(output, Surface::Cli)?;
    assert!(
        cli.contains("se atlas inspect TARGET --section NAME"),
        "{cli}"
    );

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
    wait_find_path(live.root()?, "two", "e\u{202e}vil/two.rs")?;
    let mut budgeted = options(AtlasFormat::Compact);
    budgeted.byte_budget = 2048;
    let output = run(&live, AtlasRead::Map(AtlasMap { options: budgeted }))?;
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

#[test]
fn impact_of_a_diff_combines_changed_files_and_refuses_a_second_target() -> TestResult {
    let repo = TempDir::new("impact-diff-repo")?;
    let state = TempDir::new("impact-diff-state")?;
    repo.write(
        "src/lib.rs",
        "pub mod user;\npub mod other;\npub fn shared() -> u32 { 1 }\n",
    )?;
    repo.write(
        "src/user.rs",
        "use crate::shared;\npub fn user() -> u32 { shared() }\n",
    )?;
    repo.write("src/other.rs", "pub fn untouched() -> u32 { 2 }\n")?;
    repo.write(
        "tests/covers.rs",
        "use example::shared;\n#[test]\nfn shared_is_one() { assert_eq!(shared(), 1); }\n",
    )?;
    git(repo.path(), &["init", "-q"])?;
    git(repo.path(), &["add", "."])?;
    git(repo.path(), &["commit", "-q", "-m", "base"])?;
    let mut live = LiveRoot::start_in(repo, state)?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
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

    let both = impact_of(Some("shared"), Some("HEAD"))?;
    let refusal = se_core::ops::Validate::validate(&both)
        .err()
        .ok_or("a target with --diff was accepted")?;
    assert!(refusal.to_string().contains("not both"), "{refusal}");
    let bad = impact_of(None, Some("HEAD..main"))?;
    assert!(se_core::ops::Validate::validate(&bad).is_err());
    live.stop(STOP_TIMEOUT)
}
