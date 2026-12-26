#![cfg(feature = "listener")]
//! After an edit, `impact --diff` pairs each old name with its new one and
//! lists what still says the old one: unfinished work, or none left.

mod support;

use se_atlas_host::atlas_queries::{Surface, compact, open_work};
use se_core::ops::{AnyOutput, AtlasImpact, AtlasRead};
use se_types::code::{
    AtlasPrincipal, AtlasText as _, ChangedName, DiffScope, NameChange, OpenWork, UsePlace,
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
    let files = [
        ("Cargo.toml", "[package]\nname = \"example\"\n"),
        ("src/lib.rs", "pub mod guard;\npub mod user;\n"),
        ("src/guard.rs", GUARD),
        ("src/user.rs", USER),
        ("docs/guide.md", "`exact_host` compares the Host header.\n"),
    ];
    live_with(label, &files)
}

fn live_with(label: &str, files: &[(&str, &str)]) -> Outcome<LiveRoot> {
    let repo = TempDir::new(&format!("{label}-repo"))?;
    for (path, text) in files {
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
fn a_new_signature_value_or_body_changes_no_name() -> TestResult {
    let mut live = live("diff-names-same")?;
    for (from, to) in [
        ("port: u16)", "port: u16, strict: bool)"),
        ("= 25;", "= 40;"),
        ("headers.contains(&wanted)", "!headers.is_empty()"),
    ] {
        live.repo.write("src/guard.rs", &GUARD.replace(from, to))?;
        let (scope, _) = after_edit(&live)?;
        assert!(scope.names.is_empty(), "{:?}", scope.names);
    }
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_data_file_shows_two_lines_of_a_lost_name_and_counts_the_rest() -> TestResult {
    let mut live = live("diff-names-data")?;
    let rows = "  {\"function\": \"guard::exact_host\"},\n".repeat(4);
    live.repo
        .write("inventory.json", &format!("[\n{rows}  {{}}\n]\n"))?;
    git(live.repo.path(), &["add", "-A"])?;
    git(live.repo.path(), &["commit", "-q", "-m", "more"])?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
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
fn a_removed_function_and_those_of_a_deleted_file_say_what_still_needs_them() -> TestResult {
    let mut live = live("diff-names-removed")?;
    let at = GUARD.find("pub fn unused_helper").ok_or("no helper")?;
    live.repo.write("src/guard.rs", &GUARD[..at])?;
    let (scope, text) = after_edit(&live)?;
    assert!(only(&scope)?.uses.is_empty());
    let said = "removed, no uses found: unused_helper (src/guard.rs)\n";
    assert!(text.contains(said), "{text}");

    std::fs::remove_file(live.repo.join("src/guard.rs"))?;
    let (scope, text) = after_edit(&live)?;
    let of = |wanted: &str| {
        let found = scope.names.iter().find(|name| name.name == wanted);
        found.ok_or_else(|| format!("{wanted} is not told: {:?}", scope.names))
    };
    assert_eq!(of("exact_host")?.code.lines, 2);
    assert!(
        text.contains("removed: exact_host (src/guard.rs)\n"),
        "{text}"
    );
    // `pub mod guard;` names the file and none of what it held.
    let said = "removed, but the old file is still imported by src/lib.rs: unused_helper";
    assert!(text.contains(said), "{text}");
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
        .replace("omitted_rows", "left_out");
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
    live.stop(STOP_TIMEOUT)
}

/// Whoever imports a default export calls it what they like, so no line need
/// say its name; the files that take it are named instead.
#[test]
fn a_default_export_taken_out_of_a_file_that_stays_names_who_imports_it() -> TestResult {
    let kept = "export const size = 1;\n";
    let card = format!("{kept}export default function Card() {{\n  return size;\n}}\n");
    let tile = format!("{kept}export default {{ wide: true }};\n");
    let lone = format!("{kept}export default function Lone() {{\n  return size * 2;\n}}\n");
    let named = format!(
        "{kept}function Panel() {{\n  return size + 3;\n}}\nexport {{\n  Panel as default,\n}};\n"
    );
    let both = format!("export const gap = 24;\n{kept}export default function Both() {{}}\n");
    let mut live = live_with(
        "names-default",
        &[
            ("ui/deck.tsx", card.as_str()),
            ("ui/wall.ts", tile.as_str()),
            ("ui/solo.tsx", lone.as_str()),
            ("ui/side.tsx", named.as_str()),
            ("ui/both.ts", both.as_str()),
            (
                "ui/e.ts",
                "import Two from \"./both\";\nexport const e = Two();\n",
            ),
            (
                "ui/a.tsx",
                "import MyCard from \"./deck\";\nexport const a = MyCard();\n",
            ),
            (
                "ui/index.ts",
                "export { default as Shown } from \"./deck\";\n",
            ),
            (
                "ui/late.ts",
                "export const late = () => import(\"./deck\");\n",
            ),
            ("ui/old.js", "use(require(\"./deck\"));\n"),
            (
                "ui/sized.ts",
                "import { size } from \"./deck\";\nexport const s = size;\n",
            ),
            (
                "ui/b.ts",
                "import options from \"./wall\";\nexport const b = options.wide;\n",
            ),
            (
                "ui/c.ts",
                "import { size } from \"./solo\";\nexport const c = size;\n",
            ),
            (
                "ui/d.ts",
                "import Side from \"./side\";\nexport const d = Side();\n",
            ),
        ],
    )?;
    for path in [
        "ui/deck.tsx",
        "ui/wall.ts",
        "ui/solo.tsx",
        "ui/side.tsx",
        "ui/both.ts",
    ] {
        live.repo.write(path, kept)?;
    }
    let (_, text) = after_edit(&live)?;
    let still = "removed, but the old file is still imported by";
    for told in [
        format!("{still} ui/a.tsx, ui/index.ts, ui/late.ts, ui/old.js: Card (ui/deck.tsx)\n"),
        // The word `default` in `ui/index.ts` is of another file.
        format!("{still} ui/b.ts: default (ui/wall.ts)\n"),
        format!("{still} ui/e.ts: Both (ui/both.ts)\n"),
        format!("{still} ui/d.ts: Panel (ui/side.tsx)\n"),
        // Its other name is all that is imported.
        // The other name a file lost is nothing to who imports the default.
        "removed, no uses found: gap (ui/both.ts), Lone (ui/solo.tsx)\n".to_owned(),
    ] {
        assert!(text.contains(&told), "{told}{text}");
    }

    // What it became is still its default, so every import of it holds.
    live.repo
        .write("ui/deck.tsx", &card.replace("Card", "Tag"))?;
    live.repo.write(
        "ui/wall.ts",
        &format!("{kept}export {{ default }} from \"./wide\";\n"),
    )?;
    live.repo
        .write("ui/wide.ts", "export default { wide: true };\n")?;
    let (_, text) = after_edit(&live)?;
    assert!(
        text.contains("renamed, no uses of the old name left: Card → Tag (ui/deck.tsx)"),
        "{text}"
    );
    // `default::wide` moved along; the default itself is not lost.
    assert!(!text.contains(": default "), "{text}");
    live.stop(STOP_TIMEOUT)
}

/// A list may name what a file exports far below the word `export`, and give
/// it another name, which is all that the importing files say.
#[test]
fn a_name_exported_by_a_list_of_several_lines_is_not_taken_for_private() -> TestResult {
    let with = |name: &str, list: &str| {
        format!(
            "function {name}(d) {{\n  return {name}Help(d) * 2;\n}}\n\
             function {name}Help(d) {{\n  return d + 7;\n}}\n{list}\n"
        )
    };
    let (listed, given, renamed) = (
        with("area", "export {\n  area,\n};"),
        with("edge", "module.exports = {\n  edge,\n};"),
        with("face", "export {\n  face as size,\n};"),
    );
    let mut live = live_with(
        "names-list",
        &[
            ("ts/listed.ts", listed.as_str()),
            ("ts/given.js", given.as_str()),
            ("ts/renamed.ts", renamed.as_str()),
            (
                "ts/a.ts",
                "import { area } from \"./listed\";\nexport const a = area(1);\n",
            ),
            (
                "ts/b.js",
                "const {\n  edge,\n} = require(\"./given\");\nexports.b = edge(1);\n",
            ),
            (
                "ts/c.ts",
                "import { size } from \"./renamed\";\nexport const c = size(1);\n",
            ),
        ],
    )?;
    for path in ["ts/listed.ts", "ts/given.js", "ts/renamed.ts"] {
        live.repo.write(path, "export const other = 1;\n")?;
    }
    let (scope, text) = after_edit(&live)?;
    for (name, user, at) in [("area", "ts/a.ts", [1, 2]), ("edge", "ts/b.js", [2, 4])] {
        let lost = scope.names.iter().find(|one| one.name == name);
        let expected = at.map(|line| (user, line, UsePlace::Code));
        assert_eq!(
            lines(lost.ok_or("the name is not listed")?),
            expected,
            "{text}"
        );
    }
    for told in [
        "removed, but the old file is still imported by ts/c.ts: face (ts/renamed.ts)\n",
        // These are private in truth.
        "removed, no uses found: edgeHelp (ts/given.js), areaHelp (ts/listed.ts), \
         faceHelp (ts/renamed.ts)\n",
    ] {
        assert!(text.contains(told), "{told}{text}");
    }
    // Another function goes by that name now, so its importers are served.
    live.repo
        .write("ts/renamed.ts", &renamed.replace("face", "side"))?;
    let (_, text) = after_edit(&live)?;
    let done = "renamed, no uses of the old name left: face → side, faceHelp → sideHelp";
    assert!(text.contains(done), "{text}");
    live.stop(STOP_TIMEOUT)
}

/// A mock names the old path in a string, which is no import, so a moved name
/// is never said to be followed by everything.
#[test]
fn a_move_speaks_only_of_the_imports_that_were_found() -> TestResult {
    let format = "export function shown(d) {\n  return `${d}`;\n}\nexport function idle(d) {\n  return d + 1;\n}\n";
    let mut live = live_with(
        "names-mock",
        &[
            ("ts/format.ts", format),
            (
                "ts/user.ts",
                "import { shown } from \"./format\";\nexport const u = shown(1);\n",
            ),
            (
                "ts/user.test.ts",
                "jest.mock(\"./format\");\ntest(\"a\", () => {});\n",
            ),
        ],
    )?;
    std::fs::remove_file(live.repo.path().join("ts/format.ts"))?;
    live.repo.write("ts/dates.ts", format)?;
    live.repo.write(
        "ts/user.ts",
        "import { shown } from \"./dates\";\nexport const u = shown(1);\n",
    )?;
    let (_, text) = after_edit(&live)?;
    for told in [
        // Both lines take it from its new place: a number is enough.
        "moved, the name also stands on other lines: \
         shown → ts/dates.ts:1 [2 lines in 1 file] (ts/format.ts)\n",
        // Nothing else says this one.
        "moved, every import found follows: idle → ts/dates.ts:4 (ts/format.ts)\n",
    ] {
        assert!(text.contains(told), "{told}{text}");
    }
    live.stop(STOP_TIMEOUT)
}

/// Kotlin and Java name no file in an import, so nothing is judged there: the
/// lines are given as they stand, and "no uses" only where there are none.
#[test]
fn an_old_name_that_stands_somewhere_is_shown_and_never_called_unused() -> TestResult {
    let model = "class Model {\n    private var seen = 0\n    private var spare = 0\n    fun next() { seen++ }\n}\n";
    let money = "package k.a\n\nfun money(c: Int): String {\n  val s = \"$c\"\n  return s\n}\n";
    let mut live = live_with(
        "names-stand",
        &[
            ("k/Model.kt", model),
            ("k/a/Fmt.kt", money),
            ("k/a/Near.kt", "package k.a\n\nval near = money(1)\n"),
            (
                "k/b/Far.kt",
                "package k.b\n\nimport k.a.money\n\nval far = money(2)\n",
            ),
        ],
    )?;
    let edited = model
        .replace("var seen", "var known")
        .replace("var spare", "var extra");
    live.repo.write("k/Model.kt", &edited)?;
    std::fs::remove_file(live.repo.path().join("k/a/Fmt.kt"))?;
    live.repo
        .write("k/c/Fmt.kt", &money.replace("k.a", "k.c"))?;
    let (scope, text) = after_edit(&live)?;
    for told in [
        "renamed: Model::seen → known (k/Model.kt:2)\n\
         the old name still stands on 1 line in 1 file\n\
         k/Model.kt\n  L4 fun next() { seen++ }\n",
        "renamed, no uses of the old name left: Model::spare → extra (k/Model.kt)\n",
        "the name also stands on 3 lines in 2 files\n\
         k/a/Near.kt\n  L3 val near = money(1)\n\
         k/b/Far.kt\n  L3 import k.a.money\n  L5 val far = money(2)\n",
    ] {
        assert!(text.contains(told), "{told}{text}");
    }
    let near = scope.names.iter().map(|name| name.near.len());
    assert_eq!(near.sum::<usize>(), 4, "{text}");
    live.stop(STOP_TIMEOUT)
}

/// Protects: an agent that lost its context learns which files it had not
/// committed and which line a half-done rename still needs, latest edit first.
#[test]
fn open_work_names_uncommitted_files_and_what_a_rename_left() -> TestResult {
    let live = live("open-work")?;
    let work = || -> Outcome<OpenWork> {
        let until = std::time::Instant::now() + SETTLE_TIMEOUT;
        Ok(open_work(live.root()?, None, until)?)
    };
    let clean = OpenWork {
        changed: Some(0),
        more: Some(0),
        ..OpenWork::default()
    };
    assert_eq!(work()?, clean);
    // A file with no names to lose, known to Git alone, leaves no doubt.
    live.repo.write("shot.png", "\u{0}\u{1}pixels")?;
    let renamed = GUARD.replace("fn exact_host", "fn host_matches");
    live.repo.write("src/guard.rs", &renamed)?;
    let found = wait_until(SETTLE_TIMEOUT, "the edits indexed", || {
        let found = work()?;
        Ok((!found.leftovers.is_empty()).then_some(found))
    })?;
    assert_eq!((found.changed, found.more), (Some(2), Some(0)), "{found:?}");
    assert_eq!(found.uncommitted[0].path, "src/guard.rs", "latest first");
    for line in &found.leftovers {
        assert_eq!(line.name, "exact_host");
        assert_eq!(line.now.as_deref(), Some("host_matches"));
        assert_eq!(line.path, "src/user.rs");
    }
    assert_eq!(found.also_edited, []);
    git(live.repo.path(), &["add", "-A"])?;
    git(live.repo.path(), &["commit", "-q", "-m", "done"])?;
    let after = work()?;
    assert_eq!(after.uncommitted, []);
    assert_eq!(after.changed, Some(0));
    assert_eq!(after.also_edited[0].path, "src/guard.rs", "{after:?}");
    Ok(())
}

#[test]
fn open_work_omits_previously_indexed_file_after_added_to_atlasignore() -> TestResult {
    let mut live = live_with(
        "open-work-atlasignore-history",
        &[
            ("src/keep.rs", "pub fn keep_fn() {}\n"),
            ("src/secret_later.rs", "pub fn secret_v1() {}\n"),
        ],
    )?;
    let work = || -> Outcome<OpenWork> {
        let until = std::time::Instant::now() + SETTLE_TIMEOUT;
        Ok(open_work(live.root()?, None, until)?)
    };
    live.repo
        .write("src/secret_later.rs", "pub fn secret_v2() {}\n")?;
    wait_until(SETTLE_TIMEOUT, "secret_later edit recorded", || {
        let found = work()?;
        Ok(found
            .uncommitted
            .iter()
            .any(|f| f.path == "src/secret_later.rs" && f.minutes_ago.is_some())
            .then_some(()))
    })?;
    git(live.repo.path(), &["add", "-A"])?;
    git(live.repo.path(), &["commit", "-q", "-m", "edit secret"])?;
    let before = work()?;
    assert!(
        before
            .also_edited
            .iter()
            .any(|f| f.path == "src/secret_later.rs"),
        "expected secret_later in also_edited before ignoring: {before:?}"
    );
    live.repo.write(".atlasignore", "src/secret_later.rs\n")?;
    git(live.repo.path(), &["add", ".atlasignore"])?;
    git(live.repo.path(), &["commit", "-q", "-m", "ignore secret"])?;
    wait_until(SETTLE_TIMEOUT, "atlasignore applied to open_work", || {
        let found = work()?;
        Ok((!found
            .also_edited
            .iter()
            .any(|f| f.path == "src/secret_later.rs")
            && !found
                .uncommitted
                .iter()
                .any(|f| f.path == "src/secret_later.rs"))
        .then_some(()))
    })?;
    live.stop(STOP_TIMEOUT)
}

#[test]
fn atlasignored_tracked_file_edited_on_disk_never_leaks_into_live_search_via_diff() -> TestResult {
    let live = live_with(
        "atlasignore-diff-live",
        &[
            (".atlasignore", "ignored.rs\n"),
            ("src/lib.rs", "pub fn kept_fn() {}\n"),
            ("ignored.rs", "pub fn hidden_original() {}\n"),
        ],
    )?;
    live.repo
        .write("ignored.rs", "pub fn ATLASIGNORE_LIVE_CANARY_9911() {}\n")?;
    let _ = after_edit(&live)?;
    let q = find_query(
        se_types::code::SearchKind::All,
        "ATLASIGNORE_LIVE_CANARY_9911",
        budget(10, 65_536)?,
        None,
    )?;
    let found = code_hit_paths(&present(live.root()?.find(&q, &DenyAllRecords)?.data)?);
    assert!(
        found.is_empty(),
        "atlasignored file leaked into live search: {found:?}"
    );
    Ok(())
}

#[test]
fn remote_diff_withholds_deleted_atlasignored_declarations_and_private_env_paths() -> TestResult {
    let live = live_with(
        "remote-diff-withhold",
        &[
            (".atlasignore", "secret_mod.rs\n"),
            (".env", "API_SECRET=BASE_VALUE\n"),
            ("src/lib.rs", "pub fn public_symbol() -> u32 { 1 }\n"),
            (
                "secret_mod.rs",
                "pub fn SECRET_DELETED_DECL() -> u32 { 42 }\n",
            ),
        ],
    )?;
    // Delete the .atlasignore'd Rust file, modify tracked .env, and edit a public file.
    std::fs::remove_file(live.repo.join("secret_mod.rs"))?;
    live.repo.write(".env", "API_SECRET=UPDATED_VALUE\n")?;
    live.repo
        .write("src/lib.rs", "pub fn public_symbol() -> u32 { 2 }\n")?;

    let request = json!({"diff": "HEAD", "format": "json"});
    let input: AtlasImpact = serde_json::from_value(request)?;
    let read = AtlasRead::Impact(input);
    let viewer = AtlasPrincipal::Guest;
    let output = execute(live.root()?, &read, &DenyAllRecords, &viewer)?;
    let remote = se_core::ops::remote::remote_atlas_body(output)?;
    let serialized = serde_json::to_string(&remote)?;
    assert!(
        !serialized.contains(".env"),
        "remote diff leaked private .env path: {serialized}"
    );
    assert!(
        !serialized.contains("secret_mod.rs"),
        "remote diff leaked atlasignored path: {serialized}"
    );
    assert!(
        !serialized.contains("SECRET_DELETED_DECL"),
        "remote diff leaked deleted atlasignored declaration: {serialized}"
    );
    assert!(
        serialized.contains("src/lib.rs"),
        "public changed file should remain present: {serialized}"
    );
    Ok(())
}
