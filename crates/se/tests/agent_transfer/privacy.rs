//! What a bundle leaves out: credentials wherever they were kept, and turns
//! that do not fit; and what was erased since it was written.
use crate::home::*;
use serde_json::{Value, json};
use std::fs;

/// Grows when its credential is removed: the mark is longer than the value.
const GROWS: &str = "token=a ";
const MARK: &str = "token=[redacted] ";

/// Protects: removing credentials can lengthen a text already at its limit;
/// the bundle still imports, and says what it had to cut or leave out.
#[test]
fn a_redacted_bundle_always_imports() -> Check {
    let home = Home::new("limit-home")?;
    let role = GROWS.repeat(64);
    let role = role.trim_end();
    let mut seed = bundle("limits");
    seed["agent"]["role"] = json!(role);
    seed["history"] = conversation(2, "words");
    home.json(&["agent", "import", &save(&home, "seed.json", &seed)?])?;
    let note = GROWS.repeat(2048);
    home.json(&[
        "working-state",
        "set",
        &note,
        "--agent",
        "limits",
        "--expect",
        "absent",
    ])?;
    let row = home.agent("limits")?;
    let mut wordy = published("wordy", 1);
    wordy["decision"] = json!({
        "title": GROWS.repeat(32), "rationale": GROWS.repeat(1024), "scope": GROWS.repeat(32),
    });
    home.publish(&row, "wordy", wordy)?;
    // Within the limit as published, past it once every mark is in.
    let mut wide = published("wide", 2);
    wide["diff_summary"] = json!({
        "files_changed": 60, "insertions": 1, "deletions": 1,
        "paths": vec!["Basic a ".repeat(50); 60],
    });
    home.publish(&row, "wide", wide)?;

    let file = home.file("limits.json");
    let out = home.json(&["agent", "export", "limits", "--output", &file])?;
    assert_eq!(
        (&out["turns"], &out["omitted"]["oversized"]),
        (&json!(3), &json!(1)),
        "{out}"
    );
    assert!(out["warnings"].to_string().contains("cut to fit"), "{out}");
    // The role, the note, and the decision's three texts; none of `wide`.
    assert_eq!(out["redacted"], 5, "{out}");
    let written: Value = serde_json::from_slice(&fs::read(&file)?)?;
    let decision = &written["history"]["turns"][2]["published"]["prose"]["decision"];
    for (value, limit) in [
        (&written["agent"]["role"], 512),
        (&written["working_note"]["text"], 16 * 1024),
        (&decision["title"], 256),
        (&decision["rationale"], 16 * 1024),
        (&decision["scope"], 256),
    ] {
        let value = text(value);
        assert!(value.starts_with(MARK) && value.len() <= limit, "{value}");
        assert!(!value.contains("token=a"), "{value}");
    }

    let new = Home::new("limit-copy")?;
    let imported = new.json(&["agent", "import", &file])?;
    assert_eq!(
        (&imported["turns"], &imported["unsupported"]),
        (&json!(3), &json!([])),
        "{imported}"
    );
    Ok(())
}

/// Protects: no field of a bundle carries a credential, and two turns whose
/// IDs both held one stay two turns.
#[test]
fn no_field_carries_a_credential() -> Check {
    let home = Home::new("secret-home")?;
    let secret = |at: &str| format!("sk-synthetic{at}NotReal0000");
    let mut seed = bundle("keeper");
    seed["agent"]["model"] = json!(secret("model"));
    seed["agent"]["effort"] = json!(secret("effort"));
    seed["history"] = conversation(2, "words");
    home.json(&["agent", "import", &save(&home, "seed.json", &seed)?])?;
    let row = home.agent("keeper")?;
    for turn in ["one", "two"] {
        let mut fields = published(turn, 1);
        fields["conversation_id"] = json!(secret("conversation"));
        fields["harness"] = json!(secret("harness"));
        fields["model"] = json!({"provider": secret("maker"), "model": secret("model")});
        fields["vendor_turn_id"] = json!(secret(turn));
        fields["nesting"] = json!({
            "parent_session_id": row["session"]["session_id"],
            "nested_agent_id": secret("helper"), "depth": 1,
        });
        home.publish(&row, turn, fields)?;
    }
    let file = home.file("keeper.json");
    let out = home.json(&["agent", "export", "keeper", "--output", &file])?;
    let written = fs::read_to_string(&file)?;
    assert!(!written.contains("sk-synthetic"), "{written}");
    let warnings = out["warnings"].to_string();
    assert!(
        warnings.contains("saved model") && warnings.contains("saved effort"),
        "{warnings}"
    );
    let new = Home::new("secret-copy")?;
    let imported = new.json(&["agent", "import", &file])?;
    assert_eq!(imported["turns"], 4, "{imported}");
    Ok(())
}

/// Protects: when a turn does not fit, neither does a conversation taken in
/// only for it: every conversation in a bundle has a turn.
#[test]
fn no_conversation_comes_without_its_turn() -> Check {
    const LIMIT: usize = 960 * 1024;
    /// What an export keeps free for its omission counts.
    const COUNTS: usize = 128;
    let home = Home::new("edge-home")?;
    let mut seed = bundle("edge");
    seed["history"] = conversation(5, &"w".repeat(240_000));
    let history = &mut seed["history"];
    history["turns"][0]["text"] = json!("o".repeat(1000));
    let mut later = history["sessions"][0].clone();
    later["id"] = json!("ses_later");
    history["sessions"]
        .as_array_mut()
        .ok_or("sessions")?
        .push(later);
    for turn in history["turns"]
        .as_array_mut()
        .ok_or("turns")?
        .iter_mut()
        .skip(1)
    {
        turn["session"] = json!(1);
    }
    home.json(&["agent", "import", &save(&home, "seed.json", &seed)?])?;
    let row = home.agent("edge")?;
    home.publish(&row, "a", published("x", 1))?;
    let all = home.json(&["agent", "export", "edge"])?;
    assert_eq!((&all["sessions"], &all["turns"]), (&json!(2), &json!(6)));

    // Everything the export counts against its room, and what is still free.
    let mut empty = all["bundle"].clone();
    let history = empty["history"].take();
    empty["history"] = json!({
        "sessions": [], "turns": [],
        "omitted": {"older": 0, "oversized": 0, "erased": 0, "unreadable": 0},
    });
    let line = |value: &Value| value.to_string().len() + 1;
    let sessions = history["sessions"].as_array().ok_or("sessions")?;
    let turns = history["turns"].as_array().ok_or("turns")?;
    // A turn is measured with the widest place its conversation could have.
    let taken: usize = sessions.iter().map(line).sum::<usize>()
        + turns.iter().map(|turn| line(turn) + 2).sum::<usize>();
    let free = LIMIT - COUNTS - line(&empty) - taken;
    let probe = turns
        .iter()
        .find(|turn| turn["published"]["turn"] == "a")
        .ok_or("probe")?;
    // One more turn that leaves room for the oldest turn's words, but not for
    // the conversation it alone belongs to as well.
    let short = line(&sessions[0]) / 2;
    let words = free + short - (line(probe) + 2) + 1;
    home.publish(&row, "b", published(&"y".repeat(words), 2))?;

    let out = home.json(&["agent", "export", "edge"])?;
    let bytes = usize::try_from(out["bytes"].as_u64().ok_or("bytes")?)?;
    assert!(LIMIT - bytes > line(&turns[0]), "{bytes}");
    assert_eq!(
        (&out["turns"], &out["omitted"]["older"]),
        (&json!(6), &json!(1)),
        "{}",
        out["omitted"]
    );
    assert_eq!(out["sessions"], 1, "a conversation came without a turn");
    Ok(())
}

/// Protects: a copy made before `se forget` still holds what was forgotten,
/// so a move based on it refuses.
#[cfg(unix)]
#[test]
fn a_move_refuses_a_copy_made_before_an_erasure() -> Check {
    let home = Home::new("forget-home")?;
    let mut seed = bundle("speaker");
    seed["history"] = conversation(2, "words");
    home.json(&["agent", "import", &save(&home, "seed.json", &seed)?])?;
    home.publish(&home.agent("speaker")?, "said", published("regretted", 1))?;
    home.up()?;
    for kind in ["session.turn", "session.turn_published"] {
        let before = home.json(&["agent", "export", "speaker"])?;
        let page = home.json(&["history", "--agent", "speaker", "--kind", kind])?;
        forget(&home, &text(&page["items"][0]["event_id"]))?;
        let ask = |through: &Value, key: &str| {
            let arguments = json!({
                "agent": "speaker", "to": "laptop", "through": through, "idempotency_key": key,
            });
            crate::owner_ipc::ipc_owner_op(
                &home.home,
                Some(&home.project),
                "agent.move",
                arguments,
                Some(key),
            )
        };
        let Err(refused) = ask(&before["through"], kind) else {
            return Err("a copy holding forgotten words closed the agent".into());
        };
        assert_eq!(
            (refused.code(), refused.body.committed()),
            (se_types::Code::StateConflict, se_types::ErrorCommitted::No),
            "{refused}"
        );
        assert!(home.agent("speaker")?["moved"].is_null());
    }
    let after = home.json(&["agent", "export", "speaker"])?;
    assert_eq!(after["omitted"]["erased"], 2, "{after}");
    let file = home.file("speaker.json");
    home.json(&[
        "agent",
        "export",
        "speaker",
        "--output",
        &file,
        "--move-to",
        "laptop",
    ])?;
    assert_eq!(home.agent("speaker")?["moved"]["to"], "laptop");
    Ok(())
}

/// Forget one event the way its Owner does: read the plan, then confirm it at
/// a terminal.
#[cfg(unix)]
fn forget(home: &Home, event: &str) -> Check {
    let plan = home.json(&["forget", "--event", event])?;
    let mut confirm = std::process::Command::new("python3");
    confirm
        .current_dir(&home.repo)
        .args([
            "-c",
            "import os,pty,sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))",
        ])
        .arg(crate::owner_ipc::image(home.root.path()))
        .arg("--home")
        .arg(&home.home)
        .args(["forget", "--event", event, "--yes", "--plan"])
        .arg(text(&plan["plan"]))
        .stdin(std::process::Stdio::null());
    crate::owner_ipc::isolate(&mut confirm, home.root.path());
    let done = confirm.output()?;
    if !done.status.success() {
        return Err(format!("forget: {}", String::from_utf8_lossy(&done.stdout)).into());
    }
    Ok(())
}

/// Distinct harness names can redact to one label in the same session.
#[test]
fn redacted_harnesses_keep_both_published_turns() -> Check {
    let home = Home::new("harness-home")?;
    let mut seed = bundle("writer");
    seed["history"] = conversation(1, "start");
    home.json(&["agent", "import", &save(&home, "seed.json", &seed)?])?;
    let row = home.agent("writer")?;
    for (key, second) in [("first", 1), ("second", 2)] {
        let mut fields = published(key, second);
        fields["harness"] = json!(format!("sk-synthetic{key}NotReal0000"));
        fields["vendor_turn_id"] = json!("shared");
        home.publish(&row, key, fields)?;
    }
    let file = home.file("writer.json");
    home.json(&[
        "agent",
        "export",
        "writer",
        "--output",
        &file,
        "--move-to",
        "other",
    ])?;
    let written = fs::read_to_string(&file)?;
    assert!(!written.contains("sk-synthetic"));
    let bundle: Value = serde_json::from_str(&written)?;
    let turns = &bundle["history"]["turns"];
    let first = &turns[1]["published"];
    let second = &turns[2]["published"];
    assert_eq!(first["harness"], second["harness"]);
    assert_ne!(first["turn"], second["turn"]);
    let other = Home::new("harness-copy")?;
    let imported = other.json(&["agent", "import", &file])?;
    assert_eq!(imported["turns"], 3);
    assert_eq!(other.said("writer")?, home.said("writer")?);
    Ok(())
}
