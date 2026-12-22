use super::*;
#[test]
fn native_inputs_are_narrow_and_output_cannot_decide_permissions() -> Result<()> {
    let event = |tool: &str, input: serde_json::Value| serde_json::json!({"hook_event_name":"PreToolUse","tool_name":tool,"tool_input":input,"cwd":std::env::current_dir().map(|p|p.to_string_lossy().into_owned()).unwrap_or_default()});
    assert!(matches!(
        classify(&event("Grep", serde_json::json!({"pattern":"alpha"}))),
        Some(AtlasHookTarget::Symbol(_))
    ));
    assert!(matches!(
        classify(&event(
            "exec_command",
            serde_json::json!({"cmd":"rg -n alpha"})
        )),
        Some(AtlasHookTarget::Symbol(_))
    ));
    for command in [
        "rg alpha; launch-provider",
        "rg alpha | cat > out",
        "rg $(credential)",
        "cat ../private",
    ] {
        assert!(classify(&event("Bash", serde_json::json!({"command":command}))).is_none());
    }
    assert!(classify(&event("Grep", serde_json::json!({"pattern":"alpha.*"}))).is_none());
    let mut text = "Atlas indexed context (sample) \u{009b}\u{202e}".to_owned();
    for _ in 0..30 {
        add(&mut text, "调用者: λ界.ts:23".into());
    }
    let output =
        encode(&text).ok_or_else(|| se_types::SeError::invalid("hook test", "bounded JSON"))?;
    assert!(output.len() <= 600);
    assert!(output.contains(r"\u009b\u202e"));
    assert!(!output.contains(['\u{009b}', '\u{202e}']));
    // The raw JSON fits, but repeating a two-byte control expands past the cap.
    assert!(encode(&"\u{009b}".repeat(100)).is_none());
    let value: serde_json::Value = serde_json::from_str(&output)
        .map_err(|e| se_types::SeError::invalid("hook JSON", &e.to_string()))?;
    assert_eq!(value["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(value["hookSpecificOutput"]["additionalContext"], text);
    assert_eq!(
        value["hookSpecificOutput"].as_object().map(|v| v.len()),
        Some(2)
    );
    assert!(se_core::ops::decode_tool("stateengine_atlas_augment", serde_json::json!({})).is_err());
    Ok(())
}
#[test]
fn ingress_deadline_cannot_be_supplied_by_a_native_peer() {
    assert!(
        serde_json::from_value::<AtlasAugment>(
            serde_json::json!({"target":{"Symbol":"alpha"},"deadline":9000000000u64})
        )
        .is_err()
    );
}
#[test]
fn a_repeated_line_is_given_once() {
    let mut text = "Atlas outline (sample): src/door.rs".to_owned();
    for line in ["new:12", "new:12", "new:40", "new:12"] {
        add(&mut text, line.into());
    }
    assert_eq!(text, "Atlas outline (sample): src/door.rs\nnew:12\nnew:40");
}

#[test]
fn an_edit_heads_up_names_reach_and_recent_activity() {
    const NOW: i64 = 1_800_000_000_000;
    let found = crate::service::HookEdit {
        path: "src/door.rs".into(),
        importers: vec!["src/a.rs".into(), "tests/door.rs".into(), "src/b.rs".into()],
        importer_total: 14,
        importer_total_is_floor: false,
        tests: vec!["tests/door.rs".into()],
        test_total: 1,
        message_mentions: 2,
        edits: Vec::new(),
        others: vec![
            ("nell".into(), NOW - 4 * 60_000),
            ("nell".into(), NOW - 9 * 60_000),
            ("milo".into(), NOW - 12 * 60_000),
            ("old".into(), NOW - 90 * 60_000),
        ],
    };
    assert_eq!(
        edit::heads_up(&found, true, Some(NOW)).as_deref(),
        Some(
            "Atlas heads-up for src/door.rs: recent activity by nell 4m ago, milo 12m ago; \
             2 linked messages; 14 importers (e.g. src/a.rs, src/b.rs); tests: tests/door.rs"
        )
    );
    // A lagging record feed hides both record activity and linked messages.
    assert_eq!(
        edit::heads_up(&found, false, Some(NOW)).as_deref(),
        Some(
            "Atlas heads-up for src/door.rs: 14 importers (e.g. src/a.rs, src/b.rs); \
             tests: tests/door.rs"
        )
    );
    // An unread clock hides activity while preserving current message counts.
    assert_eq!(
        edit::heads_up(&found, true, None).as_deref(),
        Some(
            "Atlas heads-up for src/door.rs: 2 linked messages; \
             14 importers (e.g. src/a.rs, src/b.rs); tests: tests/door.rs"
        )
    );
}

const AGENT: &str = "ag_01890000-0000-7000-8000-000000000001";

/// Protects: a witnessed edit shows without the record feed, only while it is
/// recent and its age is known.
#[test]
fn a_witnessed_edit_is_named_while_it_is_recent() -> Result<()> {
    const NOW: i64 = 1_800_000_000_000;
    let edited = |name: &str, minutes: i64| -> Result<_> {
        Ok(crate::service::RecentEdit {
            agent: AGENT.parse()?,
            name: name.into(),
            at_unix_ms: NOW - minutes * 60_000,
        })
    };
    let found = crate::service::HookEdit {
        path: "src/door.rs".into(),
        edits: vec![edited("Ada", 6)?, edited("Ben", 31)?],
        ..Default::default()
    };
    assert_eq!(
        edit::heads_up(&found, false, Some(NOW)).as_deref(),
        Some("Atlas heads-up for src/door.rs: recent: Ada edited 6m ago")
    );
    assert_eq!(edit::heads_up(&found, true, None), None);
    Ok(())
}

#[test]
fn an_edit_with_no_reach_says_nothing() {
    const NOW: i64 = 1_800_000_000_000;
    let mut found = crate::service::HookEdit {
        path: "src/door.rs".into(),
        message_mentions: 3,
        others: vec![("nell".into(), NOW - 31 * 60_000)],
        ..Default::default()
    };
    assert_eq!(edit::heads_up(&found, false, Some(NOW)), None);
    found.message_mentions = 1;
    assert_eq!(
        edit::heads_up(&found, true, Some(NOW)).as_deref(),
        Some("Atlas heads-up for src/door.rs: 1 linked message")
    );
}

#[test]
fn a_hostile_edit_heads_up_stays_sanitized_and_under_300_bytes() {
    const NOW: i64 = 1_800_000_000_000;
    let long = |tag: &str| format!("src/{tag}_{}\u{202e}\x1b[31m\n\t.rs", "λ".repeat(40));
    let found = crate::service::HookEdit {
        path: long("target"),
        importers: vec![long("imp_one"), long("imp_two"), long("imp_three")],
        importer_total: 42,
        importer_total_is_floor: false,
        tests: vec![long("test_one"), long("test_two"), long("test_three")],
        test_total: 9,
        message_mentions: 7,
        edits: [("ada", 3), ("bo", 5)]
            .map(|(name, minutes)| crate::service::RecentEdit {
                agent: AGENT.parse().unwrap_or_else(|_| panic!("a valid agent ID")),
                name: format!("{name}\u{202e}\x1b[31m_{}", "界".repeat(30)),
                at_unix_ms: NOW - minutes * 60_000,
            })
            .into(),
        others: vec![
            (
                format!("Ada\u{202e}\x1b[31m_{}", "界".repeat(30)),
                NOW - 60_000,
            ),
            (format!("milo\u{009b}_{}", "界".repeat(30)), NOW - 120_000),
        ],
    };
    for counted in [true, false] {
        let text = edit::heads_up(&found, counted, Some(NOW)).unwrap_or_default();
        assert!(
            text.contains(": recent: ada") && text.len() < 300 && text.len() <= edit::MAX_BYTES,
            "heads-up length {} out of bounds: {text:?}",
            text.len()
        );
        assert!(
            !text.contains(['\x1b', '\n', '\r', '\t', '\u{009b}', '\u{202e}']),
            "unsanitized control or BiDi character in {text:?}"
        );
    }
}

#[test]
fn filter_globs_and_alternation_classify_while_expansion_still_refuses() {
    let symbol = |command: &str| {
        let event = serde_json::json!({"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":command},"cwd":"/repo"});
        match classify(&event) {
            Some(AtlasHookTarget::Symbol(name)) => Some(name.as_str().to_owned()),
            _ => None,
        }
    };
    assert_eq!(
        symbol("grep -rn --include=*.rs alpha .").as_deref(),
        Some("alpha")
    );
    assert_eq!(symbol("rg --glob=*.rs alpha").as_deref(), Some("alpha"));
    assert_eq!(symbol("grep -E 'alpha|beta' src").as_deref(), Some("alpha"));
    assert_eq!(symbol("rg '(^alpha$|beta)'").as_deref(), Some("alpha"));
    assert_eq!(symbol("rg 'alpha|beta'").as_deref(), Some("alpha"));
    // A group around part of the pattern leaves only pieces of names.
    for partial in [
        "foo(bar|baz)",
        "(foo|bar)baz",
        "(foo)|(bar)",
        "(foo|bar",
        "foo|bar)",
    ] {
        assert_eq!(symbol(&format!("rg '{partial}'")), None, "{partial}");
    }
    // Basic grep reads `|` literally, so `alpha|beta` names no identifier.
    assert_eq!(symbol("grep 'alpha|beta' src"), None);
    assert_eq!(symbol("grep -E -F 'alpha|beta'"), None);
    for refused in [
        "grep --include={..,src} alpha",
        "grep --include=~/x alpha",
        "grep alpha *.rs",
        "grep --inc*=x alpha",
        "grep --regexp=* alpha",
    ] {
        assert_eq!(symbol(refused), None, "{refused}");
    }
}

#[test]
fn a_filter_glob_after_the_options_end_refuses() {
    assert!(shell::command("grep --include=*.rs -- alpha src").is_some());
    for refused in [
        "grep -- --include=*.rs src",
        "grep alpha -- --include=*.rs",
        "rg -- --glob=*.rs",
    ] {
        assert!(shell::command(refused).is_none(), "{refused}");
    }
}

fn searched(command: &str) -> Option<String> {
    let event = serde_json::json!({"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":command},"cwd":"/repo"});
    match classify(&event) {
        Some(AtlasHookTarget::Symbol(name)) => Some(name.as_str().to_owned()),
        _ => None,
    }
}

#[test]
fn basic_alternation_reads_escaped_bars_only() {
    for command in [
        "grep 'alpha\\|beta' src",
        "grep \"alpha\\|beta\" src",
        "grep '\\(alpha\\|beta\\)' src",
        "grep 'a.*z\\|\\balpha\\b' src",
        "grep -E -G 'alpha\\|beta' src",
    ] {
        assert_eq!(searched(command).as_deref(), Some("alpha"), "{command}");
    }
    for command in [
        // A bar that is text in this syntax, or an escaped backslash before it.
        "grep 'alpha|beta' src",
        "grep -F 'alpha\\|beta' src",
        "grep -E 'alpha\\|beta' src",
        "rg 'alpha\\|beta' src",
        "grep 'alpha\\\\|beta' src",
        // A group around part of the pattern, or one left open.
        "grep 'foo\\(bar\\|baz\\)' src",
        "grep '\\(foo\\|bar' src",
        // Escapes the shell itself would read.
        "grep \"alpha\\$beta\" src",
        "grep \"alpha\\\\|beta\" src",
        "grep alpha\\|beta src",
    ] {
        assert_eq!(searched(command), None, "{command}");
    }
}

#[test]
fn a_declaration_search_names_what_it_declares() {
    for (pattern, name) in [
        ("fn foo", "foo"),
        ("pub fn foo", "foo"),
        ("async fn foo", "foo"),
        ("pub async fn foo", "foo"),
        ("def foo", "foo"),
        ("func foo", "foo"),
        ("export default function foo", "foo"),
        ("class Foo", "Foo"),
        ("struct Foo", "Foo"),
        ("enum Foo", "Foo"),
        ("trait Foo", "Foo"),
        ("type Foo", "Foo"),
        ("interface Foo", "Foo"),
        ("const Foo", "Foo"),
        ("^fn foo$", "foo"),
    ] {
        for tool in ["rg", "grep", "git grep", "grep -E"] {
            let command = format!("{tool} '{pattern}'");
            assert_eq!(searched(&command).as_deref(), Some(name), "{command}");
        }
    }
    for pattern in [
        "return foo",
        "fn foo bar",
        "fn  foo",
        "fn foo.*",
        "pub fn",
        "foo fn bar",
        "pub foo",
        "fn ",
    ] {
        assert_eq!(searched(&format!("rg '{pattern}'")), None, "{pattern}");
    }
}
