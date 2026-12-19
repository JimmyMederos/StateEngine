//! What a provider tool call becomes for the Atlas hook: an edit names the
//! file it changes, a shell line names its search or read through leading
//! `cd` steps and trailing `|` filters, and anything unsure stays silent. An
//! edit target reads its importers and covering tests from the live index,
//! and its heads-up is one sanitized line under 300 bytes, or nothing.
mod support;

use se_atlas_host::{
    atlas_hooks::{HEADS_UP_BYTES, classify, heads_up, hook_configuration},
    service::{HookEdit, HookRead},
};
use se_core::ops::AtlasHookTarget;
use se_types::code::{AtlasPrincipal, AtlasText};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use support::*;

fn cwd() -> PathBuf {
    std::env::temp_dir()
}

fn event(tool: &str, input: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": input,
        "cwd": cwd().to_string_lossy(),
    })
}

fn shell(command: &str) -> Option<AtlasHookTarget> {
    classify(&event("Bash", serde_json::json!({ "command": command })))
}

fn symbol(target: Option<AtlasHookTarget>) -> Option<String> {
    match target? {
        AtlasHookTarget::Symbol(name) => Some(name.as_str().to_owned()),
        AtlasHookTarget::File(_) | AtlasHookTarget::Edit(_) => None,
    }
}

fn read(target: Option<AtlasHookTarget>) -> Option<PathBuf> {
    match target? {
        AtlasHookTarget::File(path) => path.to_local().ok(),
        AtlasHookTarget::Symbol(_) | AtlasHookTarget::Edit(_) => None,
    }
}

fn edit(target: Option<AtlasHookTarget>) -> Option<PathBuf> {
    match target? {
        AtlasHookTarget::Edit(path) => path.to_local().ok(),
        AtlasHookTarget::Symbol(_) | AtlasHookTarget::File(_) => None,
    }
}

const EDIT_TOOLS: [(&str, &str); 7] = [
    ("Edit", "file_path"),
    ("MultiEdit", "file_path"),
    ("Write", "file_path"),
    ("edit_file", "path"),
    ("write_file", "path"),
    ("mcp__filesystem__edit_file", "path"),
    ("mcp__filesystem__write_file", "path"),
];

#[test]
fn the_installed_matcher_names_every_classified_tool() -> TestResult {
    let config = hook_configuration(Path::new("/opt/se/se"), Path::new("/opt/se/home"))
        .ok_or("a quotable executable and home")?;
    let entries = config["PreToolUse"]
        .as_array()
        .ok_or("PreToolUse entries")?;
    assert_eq!(
        entries.len(),
        1,
        "one entry, so adoption keeps one logical hook"
    );
    let matcher = entries[0]["matcher"].as_str().ok_or("a matcher")?;
    assert_eq!(matcher, se_core::ops::atlas_hook::HOOK_MATCHER);
    let listed = matcher
        .strip_prefix("^(")
        .and_then(|m| m.strip_suffix(")$"));
    let tools: Vec<&str> = listed
        .ok_or("an anchored alternation")?
        .split('|')
        .collect();
    let read = ["Grep", "Read", "Bash", "exec_command", "read_file"];
    for tool in EDIT_TOOLS.map(|(tool, _)| tool).into_iter().chain(read) {
        assert!(tools.contains(&tool), "{tool}");
    }
    Ok(())
}

#[test]
fn every_edit_tool_names_the_file_it_changes() {
    let absolute = cwd().join("src").join("door.rs");
    let spelled = absolute.to_string_lossy().into_owned();
    for (tool, field) in EDIT_TOOLS {
        let target = classify(&event(tool, serde_json::json!({ field: spelled })));
        assert_eq!(edit(target), Some(absolute.clone()), "{tool}");
    }
    let relative = classify(&event(
        "Write",
        serde_json::json!({"file_path": "src/new.rs"}),
    ));
    assert_eq!(edit(relative), Some(cwd().join("src/new.rs")));
    for path in ["../outside.rs", "src/../../outside.rs"] {
        let target = classify(&event("Edit", serde_json::json!({ "file_path": path })));
        assert!(target.is_none(), "{path}");
    }
    // A read stays a read: the edit heads-up never replaces the outline.
    let target = classify(&event("Read", serde_json::json!({ "file_path": spelled })));
    assert_eq!(read(target), Some(absolute));
    assert!(
        classify(&event(
            "NotebookEdit",
            serde_json::json!({"notebook_path": "a"})
        ))
        .is_none()
    );
}

#[test]
fn a_search_is_read_through_cd_steps_flag_values_and_pipes() {
    for command in [
        "cd sub && grep -rn --include '*.rs' Foo src | head -n 5",
        "cd sub && grep -rn --include='*.rs' -m 3 -A 2 Foo src | head -n 5",
        "cd sub; rg -g '*.rs' --glob \"!target\" -m 3 -B 1 -C 2 Foo src | head -n 5",
        "cd 'my dir' && cd sub && rg -n Foo src | wc -l",
        "rg --max-count 1 -t rust Foo | sort | head",
        "rg -e Foo -A 3 src",
        "grep -rn -e Foo -C2 src | head -20",
        "rg Foo src/main.rs src/lib.rs",
    ] {
        assert_eq!(symbol(shell(command)).as_deref(), Some("Foo"), "{command}");
    }
}

#[test]
fn a_read_lands_where_its_cd_steps_lead() {
    let sub = cwd().join("sub");
    for (command, path) in [
        ("cat src/lib.rs", cwd().join("src/lib.rs")),
        ("cd sub && cat -n src/lib.rs", sub.join("src/lib.rs")),
        (
            "cd sub && sed -n '10,40p' src/lib.rs",
            sub.join("src/lib.rs"),
        ),
        ("cd sub; sed -n 5p src/lib.rs | nl", sub.join("src/lib.rs")),
        ("cd sub && head -n 50 src/lib.rs", sub.join("src/lib.rs")),
        ("head -50 src/lib.rs | tail -n 5", cwd().join("src/lib.rs")),
        ("tail -n +20 src/lib.rs", cwd().join("src/lib.rs")),
        (
            "nl -ba src/lib.rs | sed -n '1,20p'",
            cwd().join("src/lib.rs"),
        ),
        (
            "cat \"name with space.rs\"",
            cwd().join("name with space.rs"),
        ),
    ] {
        assert_eq!(
            read(shell(command)).as_deref(),
            Some(path.as_path()),
            "{command}"
        );
    }
}

#[test]
fn an_unsure_shell_line_stays_silent() {
    for command in [
        // More than filters after the command could run anything.
        "rg alpha; launch-provider",
        "rg alpha && rm -rf src",
        "rg alpha || true",
        "rg alpha &",
        "rg alpha |",
        "rg alpha > out.txt",
        "rg alpha 2>/dev/null | head",
        "rg $(credential)",
        "rg \"$HOME\"",
        // A cd that leaves the tree, depends on home, or is not one plain step.
        "cd .. && cat src/lib.rs",
        "cd ~ && cat src/lib.rs",
        "cd - && cat src/lib.rs",
        "cd && cat src/lib.rs",
        "cd a b && cat src/lib.rs",
        "cd src | cat lib.rs",
        "cd sub && echo hello",
        // Options and programs this reader does not know.
        "rg -i alpha",
        "rg -l alpha",
        "grep -v alpha src",
        "ls src | head",
        "git grep alpha",
        "cat a.rs b.rs",
        "cat -v a.rs",
        "head -f a.rs",
        "sed -i 's/a/b/' a.rs",
        "sed -n '/alpha/p' a.rs",
        "sed -n 1,5p",
        "nl -x a.rs",
        "cat ~/secrets",
        "cat -- -rf",
    ] {
        assert!(shell(command).is_none(), "{command}");
    }
}

#[test]
fn an_edit_target_reads_importers_and_tests_from_the_index() -> TestResult {
    let mut live = LiveRoot::start(
        "edit-hook",
        &[
            ("src/door.js", "export function scan() {}\n"),
            (
                "src/user.js",
                "import { scan } from './door.js';\nscan();\n",
            ),
            ("src/other.js", "import './door.js';\n"),
            (
                "test/door.test.js",
                "import { scan } from '../src/door.js';\nscan();\n",
            ),
            ("src/alone.js", "export const alone = 1;\n"),
        ],
    )?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let hook = HookRead::new(
        AtlasPrincipal::Agent(agent_id(1)?),
        Instant::now() + Duration::from_secs(30),
    );
    let found = live
        .root()?
        .hook_edit("src/door.js", &hook)?
        .ok_or("the edited file must resolve")?;
    assert_eq!(found.path, "src/door.js");
    assert_eq!(found.importer_total, 3);
    assert_eq!(
        found.importers,
        ["src/other.js", "src/user.js", "test/door.test.js"]
    );
    assert_eq!(found.tests, ["test/door.test.js"]);
    assert_eq!(found.test_total, 1);
    assert!(found.others.is_empty());
    let alone = live.root()?.hook_edit("src/alone.js", &hook)?;
    assert_eq!(
        alone.map(|a| (a.importer_total, a.test_total)),
        Some((0, 0))
    );
    assert!(live.root()?.hook_edit("src/new.js", &hook)?.is_none());
    live.stop(STOP_TIMEOUT)
}

fn reach() -> HookEdit {
    HookEdit {
        path: "src/door.rs".into(),
        importers: vec!["src/a.rs".into(), "tests/door.rs".into(), "src/b.rs".into()],
        importer_total: 14,
        tests: vec!["tests/door.rs".into()],
        test_total: 1,
        mentions: 2,
        others: vec![],
    }
}

const NOW: i64 = 1_800_000_000_000;

#[test]
fn an_edit_heads_up_names_reach_and_recent_activity() {
    let mut found = reach();
    found.others = vec![
        ("nell".into(), NOW - 4 * 60_000),
        ("nell".into(), NOW - 9 * 60_000),
        ("milo".into(), NOW - 12 * 60_000),
        ("old".into(), NOW - 90 * 60_000),
    ];
    assert_eq!(
        heads_up(&found, true, Some(NOW)).as_deref(),
        Some(
            "Atlas heads-up for src/door.rs: recent activity by nell 4m ago, milo 12m ago; \
             2 linked messages; 14 importers (e.g. src/a.rs, src/b.rs); tests: tests/door.rs"
        )
    );
    // A lagging record feed hides mentions; an unread clock hides activity.
    let quiet = heads_up(&found, false, None).unwrap_or_default();
    assert_eq!(
        quiet,
        "Atlas heads-up for src/door.rs: 14 importers (e.g. src/a.rs, src/b.rs); tests: tests/door.rs"
    );
}

#[test]
fn an_edit_with_no_reach_says_nothing() {
    let mut found = HookEdit {
        path: "src/door.rs".into(),
        mentions: 3,
        others: vec![("nell".into(), NOW - 31 * 60_000)],
        ..Default::default()
    };
    // Mentions the feed cannot vouch for and stale activity are not reach.
    assert_eq!(heads_up(&found, false, Some(NOW)), None);
    found.mentions = 1;
    assert_eq!(
        heads_up(&found, true, Some(NOW)).as_deref(),
        Some("Atlas heads-up for src/door.rs: 1 linked message")
    );
}

#[test]
fn a_hostile_edit_heads_up_stays_sanitized_and_under_300_bytes() {
    let hostile = "src/\u{202e}evil\u{1b}[31m\u{200b}\u{2028}界".repeat(40);
    let found = HookEdit {
        path: hostile.clone(),
        importers: vec![
            hostile.clone(),
            format!("{hostile}2"),
            format!("{hostile}3"),
        ],
        importer_total: 3,
        tests: vec![format!("{hostile}.test"), format!("{hostile}.spec")],
        test_total: 9,
        mentions: 7,
        others: vec![
            (hostile.clone(), NOW),
            (format!("λ{hostile}"), NOW - 60_000),
        ],
    };
    for counted in [true, false] {
        let text = heads_up(&found, counted, Some(NOW)).unwrap_or_default();
        assert!(text.starts_with("Atlas heads-up for src/"), "{text:?}");
        assert!(
            text.len() < 300 && text.len() <= HEADS_UP_BYTES,
            "{}",
            text.len()
        );
        let raw = ['\u{202e}', '\u{1b}', '\u{200b}', '\u{2028}', '\n'];
        assert!(!text.contains(raw), "{text:?}");
    }
}
