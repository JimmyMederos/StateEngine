#![cfg(feature = "listener")]
//! After an edit, `impact --diff` pairs each old name with its new one and
//! lists what still says the old one: unfinished work, or none left.

mod support;

use se_atlas_host::atlas_queries::{Surface, compact, execute};
use se_core::ops::{AnyOutput, AtlasImpact, AtlasRead};
use se_types::code::{
    AtlasPrincipal, AtlasText as _, ChangedName, DiffScope, NameChange, UsePlace,
};
use serde_json::json;
use std::{path::Path, process::Command};
use support::*;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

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

const GUARD: &str = concat!(
    "pub const MAX_WAIT: u32 = 25;\n",
    "\n",
    "pub fn exact_host(headers: &str, port: u16) -> bool {\n",
    "    let wanted = format!(\"localhost:{port}\");\n",
    "    headers.contains(&wanted)\n",
    "}\n",
    "\n",
    "pub fn unused_helper() -> u32 {\n",
    "    7\n",
    "}\n",
);
const USER: &str = concat!(
    "use crate::guard::{MAX_WAIT, exact_host};\n",
    "\n",
    "pub fn admit(headers: &str) -> bool {\n",
    "    exact_host(headers, 80) && MAX_WAIT > 1\n",
    "}\n",
);

fn live(label: &str) -> Outcome<LiveRoot> {
    let repo = TempDir::new(&format!("{label}-repo"))?;
    for (path, text) in [
        ("Cargo.toml", "[package]\nname = \"example\"\n"),
        ("src/lib.rs", "pub mod guard;\npub mod user;\n"),
        ("src/guard.rs", GUARD),
        ("src/user.rs", USER),
        ("docs/guide.md", "`exact_host` compares the Host header.\n"),
    ] {
        repo.write(path, text)?;
    }
    git(repo.path(), &["init", "-q"])?;
    git(repo.path(), &["add", "-A"])?;
    git(repo.path(), &["commit", "-q", "-m", "base"])?;
    let live = LiveRoot::start_in(repo, TempDir::new(&format!("{label}-state"))?)?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    Ok(live)
}

/// The diff's scope as JSON carries it, and the text an agent reads.
fn after_edit(live: &LiveRoot) -> Outcome<(DiffScope, String)> {
    let ask = |format: &str| -> Outcome<AnyOutput> {
        let request = json!({"diff": "HEAD", "format": format});
        let input: AtlasImpact = serde_json::from_value(request)?;
        let read = AtlasRead::Impact(input);
        let viewer = AtlasPrincipal::Guest;
        Ok(execute(live.root()?, &read, &DenyAllRecords, &viewer)?)
    };
    let output = ask("json")?;
    // A changed name is an answer, whatever else the diff reaches.
    assert_eq!(output.atlas_exit(false), Some(0), "{output:?}");
    let AnyOutput::AtlasImpact(found) = output else {
        return Err("not an impact answer".into());
    };
    let scope = found.value.diff.ok_or("no diff scope")?;
    let text = compact(&ask("compact")?, 16_128, false, Surface::Cli)?.ok_or("no text")?;
    Ok((scope, text))
}

fn only(scope: &DiffScope) -> Outcome<&ChangedName> {
    match scope.names.as_slice() {
        [one] => Ok(one),
        other => Err(format!("expected one changed name: {other:?}").into()),
    }
}

fn lines(name: &ChangedName) -> Vec<(&str, u32, UsePlace)> {
    let uses = name.uses.iter();
    uses.map(|one| (one.path.as_str(), one.line, one.place))
        .collect()
}

#[test]
fn a_rename_lists_every_leftover_until_none_is_left() -> TestResult {
    let mut live = live("diff-names-rename")?;
    let guard = GUARD.replace("exact_host", "host_matches");
    live.repo.write("src/guard.rs", &guard)?;
    let (scope, text) = after_edit(&live)?;
    let name = only(&scope)?;
    assert!(
        matches!(&name.change, NameChange::Renamed { to, line: 3, .. } if to == "host_matches"),
        "{name:?}"
    );
    let left = [
        ("src/user.rs", 1, UsePlace::Code),
        ("src/user.rs", 4, UsePlace::Code),
        ("docs/guide.md", 1, UsePlace::Docs),
    ];
    assert_eq!(lines(name), left, "{name:?}");
    assert!(name.complete, "{name:?}");
    let said = concat!(
        "renamed: exact_host → host_matches (src/guard.rs:3)\n",
        "still used in 2 lines in 1 file\n",
        "src/user.rs\n",
        "  L1 use crate::guard::{MAX_WAIT, exact_host};\n",
        "  L4 in admit: exact_host(headers, 80) && MAX_WAIT > 1\n",
        "still named in comments, strings, docs or config in 1 line in 1 file\n",
        "docs/guide.md\n",
        "  L1 `exact_host` compares the Host header.\n",
    );
    assert!(text.contains(said), "{text}");
    // Listed with its lines, a file is not listed again as a dependent.
    assert_eq!(text.matches("src/user.rs").count(), 1, "{text}");

    let user = USER.replace("exact_host", "host_matches");
    live.repo.write("src/user.rs", &user)?;
    live.repo.write(
        "docs/guide.md",
        "`host_matches` compares the Host header.\n",
    )?;
    let (scope, text) = after_edit(&live)?;
    let name = only(&scope)?;
    assert!(name.uses.is_empty() && name.complete, "{name:?}");
    let said = "renamed, no uses of the old name left: exact_host → host_matches (src/guard.rs)\n";
    assert!(text.contains(said), "{text}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_new_signature_or_value_lists_what_uses_it_and_a_new_body_does_not() -> TestResult {
    let mut live = live("diff-names-redeclared")?;
    let edit = |from: &str, to: &str| live.repo.write("src/guard.rs", &GUARD.replace(from, to));
    edit("port: u16)", "port: u16, strict: bool)")?;
    let (scope, text) = after_edit(&live)?;
    let name = only(&scope)?;
    assert!(
        matches!(&name.change, NameChange::Redeclared { was, now, .. }
            if !was.contains("strict") && now.contains("strict: bool")),
        "{name:?}"
    );
    assert_eq!(lines(name), [("src/user.rs", 4, UsePlace::Code)]);
    assert!(text.contains("\n  was: pub fn exact_host("), "{text}");
    assert!(
        text.contains("used in 1 line in 1 file\nsrc/user.rs\n  L4 in admit: "),
        "{text}"
    );

    edit("= 25;", "= 40;")?;
    let (scope, _) = after_edit(&live)?;
    let name = only(&scope)?;
    assert_eq!(name.name, "MAX_WAIT");
    assert_eq!(lines(name), [("src/user.rs", 4, UsePlace::Code)]);

    edit("headers.contains(&wanted)", "!headers.is_empty()")?;
    let (scope, _) = after_edit(&live)?;
    assert!(scope.names.is_empty(), "{:?}", scope.names);
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_new_signature_counts_the_imports_prose_and_namesakes_it_leaves_out() -> TestResult {
    let mut live = live("diff-names-unlisted")?;
    let seat = concat!(
        "pub struct Seat;\n",
        "impl Seat {\n",
        "    pub fn exact_host(&self) -> bool { true }\n",
        "    pub fn sits(&self) -> bool { self.exact_host() }\n",
        "}\n",
    );
    live.repo.write("src/seat.rs", seat)?;
    live.repo.write(
        "src/lib.rs",
        "pub mod guard;\npub mod seat;\npub mod user;\n",
    )?;
    let rows = "  {\"function\": \"guard::exact_host\"},\n".repeat(4);
    live.repo
        .write("inventory.json", &format!("[\n{rows}  {{}}\n]\n"))?;
    git(live.repo.path(), &["add", "-A"])?;
    git(live.repo.path(), &["commit", "-q", "-m", "more"])?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let guard = GUARD.replace("port: u16)", "port: u16, strict: bool)");
    live.repo.write("src/guard.rs", &guard)?;
    let (scope, text) = after_edit(&live)?;
    let name = only(&scope)?;
    assert_eq!(lines(name), [("src/user.rs", 4, UsePlace::Code)]);
    let totals = [name.code, name.imports, name.text, name.others];
    let totals = totals.map(|total| (total.lines, total.files));
    // Every line that says the name but its own declaration is in one of them.
    assert_eq!(totals, [(1, 1), (1, 1), (5, 2), (2, 1)], "{name:?}");
    let said = concat!(
        "  [not listed: 1 line in 1 file importing it",
        " · 5 lines in 2 files naming it in comments, strings, docs or data",
        " · 2 lines in 1 file with the same name, not tied to this one]\n",
    );
    assert!(text.contains(said), "{text}");

    // The same data once the name is gone: two lines, and a true total.
    let guard = GUARD.replace("exact_host", "host_matches");
    live.repo.write("src/guard.rs", &guard)?;
    let (_, text) = after_edit(&live)?;
    let said = concat!(
        "still named in comments, strings, docs or config in 5 lines in 2 files\n",
        "docs/guide.md\n",
        "  L1 `exact_host` compares the Host header.\n",
        "inventory.json\n",
        "  L2 {\"function\": \"guard::exact_host\"},\n",
        "  L3 {\"function\": \"guard::exact_host\"},\n",
        "  +2 more lines in this file\n",
    );
    assert!(text.contains(said), "{text}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_removed_function_and_a_deleted_file_say_what_still_needs_them() -> TestResult {
    let mut live = live("diff-names-removed")?;
    let at = GUARD.find("pub fn unused_helper").ok_or("no helper")?;
    live.repo.write("src/guard.rs", &GUARD[..at])?;
    let (scope, text) = after_edit(&live)?;
    assert!(only(&scope)?.uses.is_empty());
    let said = "removed, no uses left: unused_helper (src/guard.rs)\n";
    assert!(text.contains(said), "{text}");

    std::fs::remove_file(live.repo.join("src/guard.rs"))?;
    let (scope, text) = after_edit(&live)?;
    let of = |wanted: &str| {
        let found = scope.names.iter().find(|name| name.name == wanted);
        found.ok_or_else(|| format!("{wanted} is not told: {:?}", scope.names))
    };
    let file = [
        ("src/lib.rs", 1, UsePlace::Code),
        ("src/user.rs", 1, UsePlace::Code),
    ];
    assert_eq!(lines(of("guard.rs")?), file);
    assert_eq!(of("exact_host")?.code.lines, 2);
    assert!(
        text.contains("removed: guard.rs (src/guard.rs)\n"),
        "{text}"
    );
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_small_budget_drops_uses_but_keeps_their_count() -> TestResult {
    let mut live = live("diff-names-budget")?;
    let mut user = String::from("use crate::guard::exact_host;\n");
    for n in 0..80 {
        user.push_str(&format!(
            "pub fn caller_number_{n:02}() -> bool {{ exact_host(\"a fairly long header\", {n}) }}\n"
        ));
    }
    live.repo.write("src/user.rs", &user)?;
    git(live.repo.path(), &["commit", "-q", "-am", "many callers"])?;
    let guard = GUARD.replace("exact_host", "host_matches");
    live.repo.write("src/guard.rs", &guard)?;
    let ask = |format: &str| -> Outcome<AnyOutput> {
        let request = json!({"diff": "HEAD", "format": format, "byte_budget": 4096});
        let input: AtlasImpact = serde_json::from_value(request)?;
        let read = AtlasRead::Impact(input);
        let viewer = AtlasPrincipal::Guest;
        Ok(execute(live.root()?, &read, &DenyAllRecords, &viewer)?)
    };
    let output = ask("json")?;
    assert!(serde_json::to_vec(&output)?.len() <= 4096, "{output:?}");
    let AnyOutput::AtlasImpact(found) = &output else {
        return Err("not an impact answer".into());
    };
    let scope = found.value.diff.as_ref().ok_or("no diff scope")?;
    let name = only(scope)?;
    assert_eq!(name.code.lines, 81, "{name:?}");
    assert!(name.uses.len() < 81, "{name:?}");
    let text = compact(&ask("compact")?, 4096 - 256, false, Surface::Cli)?.ok_or("no text")?;
    assert!(text.len() <= 4096 - 256, "{}", text.len());
    assert!(
        text.contains("still used in 81 lines in 1 file\n"),
        "{text}"
    );
    // What has no room for its code keeps its line number, or is counted.
    assert!(
        text.contains("more lines not shown") || text.contains("L81"),
        "{text}"
    );
    live.stop(STOP_TIMEOUT)
}

/// Enum values and fields, which the index holds as members of their type.
#[test]
fn renamed_enum_values_and_fields_list_what_still_says_the_old_name() -> TestResult {
    let repo = TempDir::new("diff-members-repo")?;
    let kinds = concat!(
        "pub enum Reason {\n    Partial,\n    RetentionGap,\n    Limit = 3,\n}\n\n",
        "pub struct Page {\n    pub omitted_rows: u32,\n    pub total: u32,\n}\n",
    );
    let user = concat!(
        "use crate::kinds::{Page, Reason};\n\n",
        "pub fn gap(reason: &Reason) -> bool {\n    matches!(reason, Reason::RetentionGap)\n}\n\n",
        "pub fn left(page: &Page) -> u32 {\n    page.total - page.omitted_rows\n}\n",
    );
    for (path, text) in [
        ("Cargo.toml", "[package]\nname = \"example\"\n"),
        ("src/lib.rs", "pub mod kinds;\npub mod user;\n"),
        ("src/kinds.rs", kinds),
        ("src/user.rs", user),
    ] {
        repo.write(path, text)?;
    }
    git(repo.path(), &["init", "-q"])?;
    git(repo.path(), &["add", "-A"])?;
    git(repo.path(), &["commit", "-q", "-m", "base"])?;
    let mut live = LiveRoot::start_in(repo, TempDir::new("diff-members-state")?)?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let edited = kinds
        .replace("RetentionGap", "HistoryGap")
        .replace("omitted_rows", "left_out")
        .replace("Limit = 3", "Limit = 4");
    live.repo.write("src/kinds.rs", &edited)?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let (scope, text) = after_edit(&live)?;
    let used = |old: &str| -> Vec<(&str, u32)> {
        let names = scope.names.iter().filter(|name| name.name.ends_with(old));
        names
            .flat_map(|name| &name.uses)
            .map(|one| (one.path.as_str(), one.line))
            .collect()
    };
    assert_eq!(used("RetentionGap"), [("src/user.rs", 4)], "{text}");
    assert_eq!(used("omitted_rows"), [("src/user.rs", 8)], "{text}");
    assert!(text.contains("RetentionGap → "), "{text}");
    assert!(text.contains("omitted_rows → "), "{text}");
    assert!(text.contains("Limit"), "{text}");
    live.stop(STOP_TIMEOUT)
}
