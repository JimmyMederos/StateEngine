#![allow(
    dead_code,
    reason = "The shared real native fixture supports several public API consumers."
)]
use se_store::*;
use std::process::{Command, Output};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;

fn search(
    f: &Fixture,
    args: &[&str],
) -> Result<(Output, serde_json::Value), Box<dyn std::error::Error>> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_se"));
    command
        .arg("--json")
        .arg("--home")
        .arg(&f.options.state_directory)
        .args(["--project", f.project.as_str(), "search"])
        .args(args);
    for name in [
        "SE_HOME",
        "SE_PROJECT",
        "SE_CONFIG",
        "SE_LOG",
        "SE_SESSION",
        "CLAUDECODE",
        "CODEX_THREAD_ID",
        "CODEX_CI",
    ] {
        command.env_remove(name);
    }
    let output = command.output()?;
    let value = serde_json::from_slice(&output.stdout).unwrap_or(serde_json::Value::Null);
    Ok((output, value))
}

fn hit_ids(value: &serde_json::Value) -> Vec<String> {
    value["items"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item["event_id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Protects: the public search command finds committed history text case-insensitively, reports measured zero for absent text, and refuses an empty query.
#[test]
fn search_finds_committed_text_and_reports_honest_misses() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let wanted = store.append(
        f.working(
            "the Needle sits in this note 🦀",
            Expected::Absent,
            "wanted",
        )?,
        &*lease,
    )?;
    store.append(
        f.working("nothing to find here", revision(1)?, "other")?,
        &*lease,
    )?;
    store.close()?;
    drop(lease);

    let (output, value) = search(&f, &["needle"])?;
    assert!(
        output.status.success(),
        "search refused: {value}; {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let ids = hit_ids(&value);
    assert_eq!(
        ids,
        vec![wanted.primary_event.as_str().to_owned()],
        "actual search page: {value}"
    );
    let snippet = value["items"][0]["snippet"].as_str().unwrap_or_default();
    assert!(
        snippet.contains("Needle"),
        "snippet lost the match: {value}"
    );

    let (output, value) = search(&f, &["absent-term-xyz"])?;
    assert!(output.status.success(), "absent search refused: {value}");
    assert!(
        value["items"].as_array().is_some_and(Vec::is_empty),
        "absent text produced hits: {value}"
    );

    let (output, _) = search(&f, &[""])?;
    assert!(!output.status.success(), "an empty query was accepted");
    Ok(())
}

/// Protects: SQL search filtering returns hits on page 1 even after more than one page of non-matching events.
#[test]
fn search_returns_page_one_hits_past_many_nonmatches() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    for index in 0..35u64 {
        let expect = if index == 0 {
            Expected::Absent
        } else {
            revision(index)?
        };
        store.append(
            f.working(
                &format!("unrelated working note number {index}"),
                expect,
                &format!("noise-{index}"),
            )?,
            &*lease,
        )?;
    }
    let wanted = store.append(
        f.working("deeply buried PageOneNeedle token", revision(35)?, "needle")?,
        &*lease,
    )?;
    store.close()?;
    drop(lease);

    let (output, value) = search(&f, &["--limit", "5", "pageoneneedle"])?;
    assert!(
        output.status.success(),
        "search refused: {value}; {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        hit_ids(&value),
        vec![wanted.primary_event.as_str().to_owned()],
        "expected match on page 1 without empty cursor pages: {value}"
    );
    Ok(())
}

/// Protects: `se history` defaults to `session.turn`, hides lifecycle/plumbing events unless `--all` or `--raw` is passed, and honors explicit `--kind`.
#[test]
fn history_defaults_to_session_turn_and_honors_all_raw_and_kind() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    store.append(
        f.working(
            "working note for history default test",
            Expected::Absent,
            "ws-1",
        )?,
        &*lease,
    )?;
    store.close()?;
    drop(lease);

    let run_history =
        |extra: &[&str]| -> Result<(Output, serde_json::Value), Box<dyn std::error::Error>> {
            let mut command = Command::new(env!("CARGO_BIN_EXE_se"));
            command
                .arg("--json")
                .arg("--home")
                .arg(&f.options.state_directory)
                .args(["--project", f.project.as_str(), "history"])
                .args(extra);
            for name in [
                "SE_HOME",
                "SE_PROJECT",
                "SE_CONFIG",
                "SE_LOG",
                "SE_SESSION",
                "CLAUDECODE",
                "CODEX_THREAD_ID",
                "CODEX_CI",
            ] {
                command.env_remove(name);
            }
            let output = command.output()?;
            let value = serde_json::from_slice(&output.stdout).unwrap_or(serde_json::Value::Null);
            Ok((output, value))
        };

    // Default `se history` requests `session.turn` only -> no lifecycle/working_state events leaked.
    let (out, default_page) = run_history(&[])?;
    assert!(
        out.status.success(),
        "default history refused: {default_page}"
    );
    assert!(
        default_page["items"].as_array().is_some_and(Vec::is_empty),
        "default history should exclude non-turn events: {default_page}"
    );

    // `--all` and `--raw` include lifecycle and working_state events.
    for flag in ["--all", "--raw"] {
        let (out, all_page) = run_history(&[flag, "--limit", "50"])?;
        assert!(out.status.success(), "history {flag} refused: {all_page}");
        let items = all_page["items"].as_array().ok_or("items array")?;
        assert!(
            items.iter().any(|item| item["kind"] == "working_state.set"),
            "history {flag} omitted working_state.set: {all_page}"
        );
    }

    // Explicit `--kind` is honored.
    let (out, kind_page) = run_history(&["--kind", "working_state.set"])?;
    assert!(out.status.success(), "history --kind refused: {kind_page}");
    let items = kind_page["items"].as_array().ok_or("items array")?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["kind"], "working_state.set");
    Ok(())
}
