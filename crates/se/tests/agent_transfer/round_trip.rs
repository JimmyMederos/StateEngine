//! An agent that worked in one home continues in another with what it knew.
use crate::home::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    time::{Duration, Instant},
};

/// Protects: settings, note and a real multi-turn history, captured and
/// published, arrive unchanged with their speakers and times; credentials
/// stay behind; and the agent launches in its new home.
#[test]
fn an_agent_keeps_its_settings_note_and_history_in_another_home() -> Check {
    let (old, new) = (Home::new("old-home")?, Home::new("new-home")?);
    let row = work(&old)?;
    let file = old.file("porter.json");
    let saved = export(&old, &file)?;
    arrive(&new, &old, &row, &file)?;
    same_words(&old, &new)?;
    same_facts(&old, &new)?;

    // A second hop loses nothing the first one kept.
    let again = new.file("again.json");
    new.json(&["agent", "export", "porter", "--output", &again])?;
    let second: Value = serde_json::from_slice(&fs::read(&again)?)?;
    assert_eq!(second["agent"], saved["agent"]);
    assert_eq!(second["working_note"], saved["working_note"]);
    assert_eq!(second["history"]["turns"], saved["history"]["turns"]);

    new.add_harness("porter-acp")?;
    new.up()?;
    new.json(&["launch", "porter", "--detach", "--task", "carry on"])?;
    heard(&new, 6)?;
    new.store_is_sound()?;
    new.json(&["stop", "porter"])?;
    Ok(())
}

/// Wait until the porter's history holds `turns` turns.
fn heard(home: &Home, turns: usize) -> Check {
    let deadline = Instant::now() + Duration::from_secs(30);
    while home.said("porter")?.len() < turns {
        assert!(Instant::now() < deadline, "the reply was never captured");
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// The porter holds a real conversation, publishes two turns and leaves a
/// note; its row while it ran.
fn work(old: &Home) -> Fallible<Value> {
    old.add_harness("porter-acp")?;
    old.json(&[
        "agent",
        "add",
        "porter",
        "--harness",
        "porter-acp",
        "--model",
        "porter-model",
        "--role",
        "Carries work between homes",
        "--can-create",
    ])?;
    old.up()?;
    old.json(&["launch", "porter", "--detach", "--task", "first question"])?;
    heard(old, 2)?;
    let row = old.agent("porter")?;
    let body = "Published answer";
    old.publish(&row, "published-1", json!({
        "occurred_at_us": 1_795_000_000_000_000_i64, "body_text": body,
        "content_sha256": se_types::hex_lower(&Sha256::digest(body)),
        "usage": { "input_tokens": 11, "output_tokens": 7, "cost_usd": 0.25 },
        "diff_summary": { "files_changed": 1, "insertions": 2, "deletions": 3, "paths": ["src/a.rs"] },
        "decision": { "title": "Keep it", "rationale": "It works", "scope": "all" },
        "nesting": {
            "parent_session_id": row["session"]["session_id"], "nested_agent_id": "helper", "depth": 1,
        },
    }))?;
    let secret = "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789";
    old.publish(
        &row,
        "published-2",
        json!({
            "occurred_at_us": 1_795_000_001_000_000_i64, "role": "user", "body_text": secret,
            "content_sha256": se_types::hex_lower(&Sha256::digest(secret)),
        }),
    )?;
    old.json(&["stop", "porter"])?;
    old.json(&[
        "working-state",
        "set",
        "Half done: see src/a.rs",
        "--agent",
        "porter",
        "--expect",
        "absent",
    ])?;
    Ok(row)
}

/// The bundle, whole and free of anything private to its home.
fn export(old: &Home, file: &str) -> Fallible<Value> {
    let exported = old.json(&["agent", "export", "porter", "--output", file])?;
    let bytes = fs::read(file)?;
    assert_eq!(exported["bytes"], bytes.len());
    assert_eq!(
        exported["sha256"],
        se_types::hex_lower(&Sha256::digest(&bytes))
    );
    assert_eq!(
        (&exported["redacted"], &exported["omitted"]["older"]),
        (&json!(1), &json!(0))
    );
    assert!(exported["bundle"].is_null(), "{exported}");
    let written = String::from_utf8(bytes.clone())?;
    assert!(
        !written.contains("abcdefghijklmnopqrstuvwxyz0123456789"),
        "{written}"
    );
    let credential = fs::read(old.home.join("credential"))?;
    assert!(!written.contains(&se_types::hex_lower(&credential)));
    assert!(
        !written.contains(&old.root.path().display().to_string()),
        "{written}"
    );
    // Without a file the bundle itself is printed: the same document, whole.
    let mut printed: Value = serde_json::from_str(&old.plain(&["agent", "export", "porter"])?)?;
    let mut saved: Value = serde_json::from_slice(&bytes)?;
    for copy in [&mut printed, &mut saved] {
        copy["source"]["exported_at"] = Value::Null;
    }
    assert_eq!(printed, saved);
    Ok(saved)
}

fn arrive(new: &Home, old: &Home, row: &Value, file: &str) -> Check {
    let imported = new.json(&["agent", "import", file])?;
    assert_eq!(imported["outcome"], "imported");
    assert_eq!(imported["unsupported"], json!([]), "{imported}");
    assert_eq!(
        (&imported["turns"], &imported["can_create"]),
        (&json!(4), &json!(true))
    );
    assert_ne!(imported["agent"]["id"], row["id"]);
    let warnings = imported["warnings"].to_string();
    assert!(
        warnings.contains("porter-acp") && warnings.contains("se harness add"),
        "{warnings}"
    );

    let here = new.agent("porter")?;
    for field in ["name", "role", "model", "harness", "provider", "profile"] {
        assert_eq!(here[field], row[field], "{field}");
    }
    assert_eq!(
        new.json(&["config", "get", "agent.porter.can-create"])?["value"],
        old.json(&["config", "get", "agent.porter.can-create"])?["value"]
    );
    let note = new.json(&["working-state", "--agent", "porter"])?;
    assert_eq!(
        note["value"]["value"]["text"], "Half done: see src/a.rs",
        "{note}"
    );
    assert_eq!(here["resume"]["mode"], "new", "{here}");
    Ok(())
}

/// Every turn has its speaker and time, and its words but for a credential.
fn same_words(old: &Home, new: &Home) -> Check {
    let (before, after) = (old.said("porter")?, new.said("porter")?);
    assert_eq!(before.len(), 4);
    let spoken = |said: &[(String, String, String)]| {
        said.iter()
            .map(|(at, role, _)| (at.clone(), role.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(spoken(&before), spoken(&after));
    for (was, is) in before.iter().zip(&after) {
        if !was.2.contains("Bearer") {
            assert_eq!(was, is);
        }
    }
    Ok(())
}

/// A published turn keeps everything its harness reported beside the words.
fn same_facts(old: &Home, new: &Home) -> Check {
    let published = |home: &Home| -> Fallible<Value> {
        let page = home.json(&[
            "history",
            "--agent",
            "porter",
            "--kind",
            "session.turn_published",
        ])?;
        let turn = page["items"]
            .as_array()
            .ok_or("page")?
            .iter()
            .find(|event| event["payload"]["vendor_turn_id"] == "published-1")
            .ok_or("published turn")?["payload"]
            .clone();
        Ok(turn)
    };
    let (was, is) = (published(old)?, published(new)?);
    for field in [
        "usage",
        "prose",
        "diff",
        "content_sha256",
        "content_verified",
        "model",
        "harness",
    ] {
        assert_eq!(was[field], is[field], "{field}: {was} {is}");
    }
    Ok(())
}

/// Protects: the largest bundle passes a running host in one request, commits
/// whole, and comes back out turn for turn.
#[test]
fn a_full_bundle_passes_through_a_running_host_unchanged() -> Check {
    let home = Home::new("full-home")?;
    let mut full = bundle("archivist");
    full["history"] = conversation(2000, &"é".repeat(200));
    let file = save(&home, "full.json", &full)?;
    let size = fs::metadata(&file)?.len();
    assert!((900_000..=960 * 1024).contains(&size), "{size}");
    home.up()?;
    let imported = home.json(&["agent", "import", &file])?;
    assert_eq!(
        (&imported["turns"], &imported["sessions"]),
        (&json!(2000), &json!(1))
    );
    assert_eq!(imported["commit"]["writer"]["mode"], "host", "{imported}");

    let out = home.json(&["agent", "export", "archivist"])?;
    assert_eq!(out["bundle"]["history"]["turns"], full["history"]["turns"]);
    assert_eq!(
        out["omitted"],
        json!({"older": 0, "oversized": 0, "erased": 0, "unreadable": 0})
    );
    Ok(())
}

/// Protects: history past a bundle's room is left behind newest-first, and
/// every turn of it is counted.
#[test]
fn history_that_does_not_fit_is_counted_not_dropped() -> Check {
    let home = Home::new("long")?;
    let mut first = bundle("talker");
    first["history"] = conversation(1999, "short");
    home.json(&["agent", "import", &save(&home, "first.json", &first)?])?;
    let row = home.agent("talker")?;
    for turn in ["late-1", "late-2", "late-3"] {
        home.publish(
            &row,
            turn,
            json!({
                "occurred_at_us": 1_795_000_000_000_000_i64, "body_text": turn,
                "content_sha256": se_types::hex_lower(&Sha256::digest(turn)),
            }),
        )?;
    }
    home.up()?;
    home.publish_hosted(
        &row,
        "huge",
        json!({
            "occurred_at_us": 1_795_000_000_000_000_i64, "body_text": "x".repeat(60_000),
            "content_sha256": "0".repeat(64), "body_omitted_bytes": 9,
        }),
    )?;
    home.down()?;
    let out = home.json(&["agent", "export", "talker"])?;
    assert_eq!(
        (&out["turns"], &out["omitted"]["older"]),
        (&json!(2000), &json!(3)),
        "{}",
        out["omitted"]
    );
    let turns = out["bundle"]["history"]["turns"]
        .as_array()
        .ok_or("turns")?;
    assert_eq!(turns[0]["text"], "3 short");
    assert_eq!(turns[1999]["published"]["omitted_bytes"], 9);
    assert!(
        out["warnings"]
            .to_string()
            .contains("3 turns are not in this bundle"),
        "{}",
        out["warnings"]
    );
    Ok(())
}
