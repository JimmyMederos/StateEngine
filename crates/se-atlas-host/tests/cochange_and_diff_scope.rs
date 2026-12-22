#![cfg(feature = "listener")]
//! What an agent asks after an edit: which symbols it touched, who calls and
//! tests them, what Git history changed along with them and who else was
//! there. Answered by a live engine over a real repository.

mod support;

use se_atlas_host::atlas_queries::{Surface, compact, execute};
use se_core::ops::{AnyOutput, AtlasImpact, AtlasImpactOutput, AtlasRead};
use se_types::{
    Read,
    code::{AtlasPrincipal, AtlasText as _, AuthorHint, Impact},
};
use serde_json::json;
use std::{path::Path, process::Command};
use support::*;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

const LIB: &str = "pub mod only_alpha;\npub mod only_beta;\n\npub const LIMIT: u32 = 9;\n\npub fn alpha() -> u32 {\n    1\n}\n\npub fn beta() -> u32 {\n    2\n}\n";

fn git(repo: &Path, args: &[&str]) -> TestResult {
    let done = Command::new("git")
        .current_dir(repo)
        .args([
            "-c",
            "user.name=Example",
            "-c",
            "user.email=example@example.invalid",
        ])
        .args(["-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .output()?;
    if done.status.success() {
        return Ok(());
    }
    Err(format!("git {args:?}: {}", String::from_utf8_lossy(&done.stderr)).into())
}

fn commit(repo: &TempDir, files: &[(&str, &str)]) -> TestResult {
    for (path, text) in files {
        repo.write(path, text)?;
    }
    git(repo.path(), &["add", "-A"])?;
    git(repo.path(), &["commit", "-q", "-m", "change"])
}

/// Two functions with a caller and a test each, and a history in which
/// `docs/guide.md` alone keeps changing with the library.
fn repository(label: &str) -> Outcome<TempDir> {
    let repo = TempDir::new(&format!("{label}-repo"))?;
    git(repo.path(), &["init", "-q"])?;
    let user = |name: &str| {
        format!("use crate::{name};\n\npub fn user_of_{name}() -> u32 {{\n    {name}()\n}}\n")
    };
    let test = |name: &str| {
        format!(
            "use example::{name};\n\n#[test]\nfn checks_{name}() {{\n    assert!({name}() > 0);\n}}\n"
        )
    };
    repo.write("src/only_alpha.rs", &user("alpha"))?;
    repo.write("src/only_beta.rs", &user("beta"))?;
    repo.write("tests/covers_alpha.rs", &test("alpha"))?;
    repo.write("tests/covers_beta.rs", &test("beta"))?;
    commit(&repo, &[("Cargo.toml", "[package]\nname = \"example\"\n")])?;
    for round in ["1", "2", "3"] {
        let lib = format!("{LIB}// {round}\n");
        commit(&repo, &[("src/lib.rs", &lib), ("docs/guide.md", round)])?;
    }
    // Twice beside the library, but gone since.
    for round in ["4", "5"] {
        let lib = format!("{LIB}// {round}\n");
        commit(&repo, &[("src/lib.rs", &lib), ("src/dropped.rs", round)])?;
    }
    git(repo.path(), &["rm", "-q", "src/dropped.rs"])?;
    // Two bulk changes tie nothing together, and one commit is no habit.
    for round in ["6", "7"] {
        repo.write("src/lib.rs", &format!("{LIB}// {round}\n"))?;
        for n in 0..41 {
            repo.write(&format!("bulk/{n:02}.txt"), round)?;
        }
        commit(&repo, &[])?;
    }
    commit(&repo, &[("src/lib.rs", LIB), ("notes.txt", "once\n")])?;
    Ok(repo)
}

fn live(label: &str) -> Outcome<LiveRoot> {
    let state = TempDir::new(&format!("{label}-state"))?;
    let live = LiveRoot::start_in(repository(label)?, state)?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    Ok(live)
}

/// The request as a tool call or the command line spells it.
fn impact(live: &LiveRoot, request: serde_json::Value) -> Outcome<AnyOutput> {
    let input: AtlasImpact = serde_json::from_value(request)?;
    let viewer = AtlasPrincipal::Guest;
    Ok(execute(
        live.root()?,
        &AtlasRead::Impact(input),
        &DenyAllRecords,
        &viewer,
    )?)
}

fn body(output: &AnyOutput) -> Outcome<(&AtlasImpactOutput, &Impact)> {
    let AnyOutput::AtlasImpact(found) = output else {
        return Err("not an impact answer".into());
    };
    match &found.value.answer.data {
        Read::Present { value } => Ok((&found.value, value)),
        other => Err(format!("no impact: {other:?}").into()),
    }
}

fn reached(impact: &Impact) -> Vec<&str> {
    let rows = impact.dependents.iter().chain(&impact.tests);
    rows.map(|row| row.pointer.path.as_str()).collect()
}

fn companions(found: &AtlasImpactOutput) -> Vec<(&str, u32)> {
    let files = found.co_changed.iter().flat_map(|beside| &beside.files);
    files
        .map(|file| (file.path.as_str(), file.commits))
        .collect()
}

/// Ask until the background read of history has finished.
fn with_history(live: &LiveRoot, request: &serde_json::Value) -> Outcome<AnyOutput> {
    wait_until(SETTLE_TIMEOUT, "Git history read", || {
        let output = impact(live, request.clone())?;
        let done = body(&output)?
            .0
            .co_changed
            .as_ref()
            .is_some_and(|beside| beside.history_complete);
        Ok(done.then_some(output))
    })
}

#[test]
fn a_diff_inside_one_function_reaches_only_its_callers_and_tests() -> TestResult {
    let mut live = live("diff-scope")?;
    let edit = |text: &str| live.repo.write("src/lib.rs", text);
    // Asked at once after the edit: the answer waits for the index itself.
    edit(&LIB.replace("    1\n", "    1 + 0\n"))?;
    let output = impact(&live, json!({"diff": true, "format": "json"}))?;
    let (found, value) = body(&output)?;
    let scope = found.diff.as_ref().ok_or("no diff scope")?;
    let touched: Vec<_> = scope
        .symbols
        .iter()
        .map(|s| (s.name.as_str(), s.lines))
        .collect();
    assert_eq!(touched, [("alpha", (6, 8))], "{scope:?}");
    let paths = reached(value);
    assert!(paths.contains(&"src/only_alpha.rs"), "{paths:?}");
    assert!(paths.contains(&"tests/covers_alpha.rs"), "{paths:?}");
    assert!(!paths.iter().any(|path| path.contains("beta")), "{paths:?}");

    // A line outside every symbol reaches whatever imports the file.
    edit(&LIB.replace(
        "pub mod only_beta;\n",
        "pub mod only_beta;\npub use only_beta::*;\n",
    ))?;
    let output = impact(&live, json!({"diff": true, "format": "json"}))?;
    let (found, value) = body(&output)?;
    let scope = found.diff.as_ref().ok_or("no diff scope")?;
    assert!(scope.symbols.is_empty(), "{scope:?}");
    let paths = reached(value);
    assert!(paths.contains(&"src/only_alpha.rs"), "{paths:?}");
    assert!(paths.contains(&"src/only_beta.rs"), "{paths:?}");

    // Renamed while a caller still says `beta`: that caller must be found.
    edit(&LIB.replace("pub fn beta", "pub fn gamma"))?;
    let output = impact(&live, json!({"diff": true, "format": "json"}))?;
    let (found, value) = body(&output)?;
    let scope = found.diff.as_ref().ok_or("no diff scope")?;
    let gone = scope.removed.first().ok_or("the rename was missed")?;
    assert!(gone.name == "beta" && gone.named_elsewhere, "{scope:?}");
    assert!(reached(value).contains(&"src/only_beta.rs"), "{value:?}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn history_ranks_real_companions_and_an_older_store_gains_it_without_a_rebuild() -> TestResult {
    let mut live = live("cochange")?;
    let request = json!({"target": "src/lib.rs", "format": "json"});
    let output = with_history(&live, &request)?;
    let (found, value) = body(&output)?;
    // Not the callers and tests, the deleted file, the bulk one or the one seen once.
    assert_eq!(companions(found), [("docs/guide.md", 3)], "{found:?}");
    assert!(!reached(value).contains(&"docs/guide.md"), "{value:?}");

    // A store from before these tables: same version, everything else kept.
    live.stop(STOP_TIMEOUT)?;
    let store = epoch_db_path(live.state.path())?;
    let changes = |conn: &rusqlite::Connection| {
        conn.query_row("SELECT min(generation) FROM changes", [], |row| {
            row.get::<_, Option<i64>>(0)
        })
    };
    let conn = rusqlite::Connection::open(&store)?;
    conn.execute_batch(
        "DROP TABLE history_files; DROP TABLE history_paths;
         DROP TABLE history_commits; DROP TABLE history_head;",
    )?;
    let oldest = changes(&conn)?;
    assert!(oldest.is_some());
    drop(conn);
    live.restart()?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let output = with_history(&live, &request)?;
    assert_eq!(companions(body(&output)?.0), [("docs/guide.md", 3)]);
    assert_eq!(
        epoch_db_path(live.state.path())?,
        store,
        "the store was rebuilt"
    );
    assert_eq!(changes(&rusqlite::Connection::open(&store)?)?, oldest);

    // A new commit is read on its own, and a rewritten history replaces it.
    commit(
        &live.repo,
        &[("src/lib.rs", &format!("{LIB}\n")), ("docs/guide.md", "8")],
    )?;
    wait_until(SETTLE_TIMEOUT, "the new commit read", || {
        let output = impact(&live, request.clone())?;
        Ok((companions(body(&output)?.0) == [("docs/guide.md", 4)]).then_some(()))
    })?;
    git(live.repo.path(), &["reset", "-q", "--hard", "HEAD~7"])?;
    wait_until(SETTLE_TIMEOUT, "the shorter history read", || {
        let output = impact(&live, request.clone())?;
        Ok((companions(body(&output)?.0) == [("docs/guide.md", 2)]).then_some(()))
    })?;
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_folder_without_git_history_stays_current_and_lists_no_companion() -> TestResult {
    let file = [("src/lib.rs", LIB)];
    let mut plain = LiveRoot::start("cochange-plain", &file)?;
    let unborn = TempDir::new("cochange-unborn-repo")?;
    git(unborn.path(), &["init", "-q"])?;
    unborn.write("src/lib.rs", LIB)?;
    let mut unborn = LiveRoot::start_in(unborn, TempDir::new("cochange-unborn-state")?)?;
    for live in [&mut plain, &mut unborn] {
        let summary = wait_current(live.root()?, SETTLE_TIMEOUT)?;
        assert!(summary.coverage.reasons.is_empty(), "{summary:?}");
        let output = impact(live, json!({"target": "src/lib.rs", "format": "json"}))?;
        let beside = body(&output)?
            .0
            .co_changed
            .as_ref()
            .ok_or("no history answer")?;
        assert!(
            beside.files.is_empty() && beside.history_commits == 0,
            "{beside:?}"
        );
        live.stop(STOP_TIMEOUT)?;
    }
    Ok(())
}

/// The command line and a tool call spell the same request and read the same
/// digest, in JSON and as text, within the budget each asks for.
#[test]
fn the_whole_digest_reads_the_same_from_either_surface_and_fits_its_budget() -> TestResult {
    let mut live = live("digest")?;
    live.repo
        .write("src/lib.rs", &LIB.replace("    1\n", "    1 + 0\n"))?;
    with_history(&live, &json!({"diff": true}))?;
    let hint = AuthorHint::Witnessed {
        agent: agent_id(7)?,
        name: Some("rhea\u{202e}".into()),
    };
    let conn = rusqlite::Connection::open(epoch_db_path(live.state.path())?)?;
    conn.busy_timeout(QUERY_TIMEOUT)?;
    let marked = conn.execute(
        "INSERT INTO authors(generation, ordinal, resolved_at_generation, hint_json)
         SELECT generation, 0, generation, ?1 FROM changes
         WHERE path = 'src/lib.rs' AND ordinal = 0 ORDER BY generation DESC LIMIT 1",
        [serde_json::to_string(&hint)?],
    )?;
    assert_eq!(marked, 1);

    for format in ["json", "compact"] {
        let tool = impact(&live, json!({"diff": true, "format": format}))?;
        let shell = impact(&live, json!({"diff": "HEAD", "format": format}))?;
        assert_eq!(serde_json::to_value(&tool)?, serde_json::to_value(&shell)?);
    }
    let output = impact(&live, json!({"diff": true, "format": "compact"}))?;
    let text = compact(&output, 4096, false, Surface::Tool)?.ok_or("no text")?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[0], "diff against HEAD: 1 changed file · src/lib.rs",
        "{text}"
    );
    assert_eq!(
        lines[1], "touched symbols: alpha (src/lib.rs:6-8)",
        "{text}"
    );
    assert!(
        lines[2].starts_with("recent edits by others: src/lib.rs by rhea"),
        "{text}"
    );
    assert!(!text.contains('\u{202e}'), "{text}");
    assert!(
        text.contains("tests/covers_alpha.rs · 1 hop · possible test"),
        "{text}"
    );
    assert!(
        text.contains("docs/guide.md · changed together in 3 commits\n"),
        "{text}"
    );
    assert_eq!(
        Some(text.as_str()),
        compact(&output, 4096, false, Surface::Cli)?.as_deref()
    );

    for budget in [1024, 1200, 1500, 2048] {
        let output = impact(
            &live,
            json!({"diff": true, "format": "json", "byte_budget": budget}),
        )?;
        let mut printed = Vec::new();
        se_types::terminal::write_json(&mut printed, &se_mcp::presented(&output))?;
        assert!(
            printed.len() <= budget,
            "{} of {budget} bytes",
            printed.len()
        );
        let output = impact(
            &live,
            json!({"diff": true, "format": "compact", "byte_budget": budget}),
        )?;
        let text = compact(&output, budget - 256, false, Surface::Cli)?.ok_or("no text")?;
        assert!(text.len() <= budget - 256, "{text}");
    }
    live.stop(STOP_TIMEOUT)
}

/// A companion is a habit, never a test: an untested target still says so.
#[test]
fn a_companion_never_counts_as_a_test() -> TestResult {
    let mut live = live("untested")?;
    let request = json!({"target": {"File": "Cargo.toml"}, "format": "json"});
    with_history(&live, &request)?;
    for round in ["a", "b"] {
        let manifest = format!("[package]\nname = \"example\"\n# {round}\n");
        commit(
            &live.repo,
            &[
                ("Cargo.toml", &manifest),
                ("tests/covers_beta.rs", "// none\n"),
            ],
        )?;
        live.repo.write("tests/covers_beta.rs", round)?;
    }
    commit(
        &live.repo,
        &[("Cargo.toml", "[package]\nname = \"example\"\n")],
    )?;
    let output = wait_until(SETTLE_TIMEOUT, "both commits read", || {
        let output = impact(&live, json!({"target": {"File": "Cargo.toml"}}))?;
        let seen = !companions(body(&output)?.0).is_empty();
        Ok(seen.then_some(output))
    })?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let text = compact(&output, 4096, false, Surface::Tool)?.ok_or("no text")?;
    assert!(text.contains("tests: none reach this target"), "{text}");
    assert!(
        text.contains("tests/covers_beta.rs · changed together in 3 commits"),
        "{text}"
    );
    live.stop(STOP_TIMEOUT)
}
