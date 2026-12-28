//! `--move-to` leaves exactly one home where the agent can run.
use crate::{home::*, owner_ipc::*};
use serde_json::{Value, json};
use std::{fs, path::Path};

/// Protects: a moved agent refuses everything that would run or change it and
/// says where it went, while its history and settings stay readable.
#[test]
fn a_moved_agent_only_keeps_its_history_here() -> Check {
    let home = Home::new("left-home")?;
    home.add_harness("mover-acp")?;
    home.json(&["agent", "add", "mover", "--harness", "mover-acp"])?;
    home.json(&["up"])?;
    home.json(&["launch", "mover", "--detach", "--task", "say something"])?;
    let file = home.file("mover.json");
    let relocate = [
        "agent",
        "export",
        "mover",
        "--output",
        &file,
        "--move-to",
        "laptop",
        "--key",
        "move-1",
    ];

    let live = blocked(&home, &relocate, &file)?;
    assert!(
        live["remedy"].to_string().contains("se stop mover"),
        "{live}"
    );
    assert!(home.agent("mover")?["moved"].is_null());

    home.json(&["stop", "mover"])?;
    let said = home.said("mover")?;
    assert!(!said.is_empty());
    let moved = home.json(&relocate)?;
    assert_eq!(
        (&moved["to"], &moved["export"]["path"]),
        (&json!("laptop"), &json!(file))
    );
    assert_eq!(moved["export"]["turns"], said.len());
    let written = fs::read(&file)?;

    // The same request again reports the same move and writes nothing.
    let again = home.json(&relocate)?;
    assert_eq!(again["commit"]["event_id"], moved["commit"]["event_id"]);
    assert_eq!(
        (&again["commit"]["state"], &again["export"]),
        (&json!("replayed"), &json!(null))
    );
    assert_eq!(fs::read(&file)?, written);

    let row = home.agent("mover")?;
    assert_eq!(row["moved"]["to"], "laptop", "{row}");
    assert_eq!(
        (&row["resume"]["mode"], &row["resume"]["command"]),
        (&json!("moved"), &json!(null))
    );
    assert!(home.plain(&["agent", "list"])?.contains("[moved]"));
    assert!(home.plain(&["status"])?.contains("[moved]"));
    assert_eq!(home.said("mover")?, said);

    refuses_everything(&home)?;
    home.json(&["down"])?;
    refuses_everything(&home)?;
    // Another copy may still be taken, and it says the agent has moved.
    assert_eq!(
        home.json(&["agent", "export", "mover"])?["moved"]["to"],
        "laptop"
    );
    let events = home.events()?;
    assert_eq!(
        events
            .iter()
            .filter(|event| event["kind"] == "agent.moved")
            .count(),
        1
    );
    Ok(())
}

/// Refused because the agent is live: nothing written, no file left.
fn blocked(home: &Home, relocate: &[&str], file: &str) -> Fallible<Value> {
    let live = home.refused(relocate)?;
    assert_eq!(
        (&live["code"], &live["committed"]),
        (&json!("state-conflict"), &json!("no")),
        "{live}"
    );
    assert!(!Path::new(file).exists());
    Ok(live)
}

/// Whatever would run or change the moved agent names its new home instead.
fn refuses_everything(home: &Home) -> Check {
    let other = home.file("other.json");
    for refused in [
        &["launch", "mover", "--detach"][..],
        &["launch", "mover", "--detach", "--resume"],
        &["agent", "rename", "mover", "other"],
        &["agent", "configure", "mover", "--model", "other"],
        &["config", "set", "agent.mover.role", "other"],
        &["msg", "send", "mover", "hello"],
        &["captain", "set", "mover"],
        &[
            "agent",
            "export",
            "mover",
            "--output",
            &other,
            "--move-to",
            "elsewhere",
        ],
    ] {
        let error = home.refused(refused)?;
        assert_eq!(error["code"], "state-conflict", "{refused:?}: {error}");
        assert_eq!(error["committed"], "no", "{refused:?}: {error}");
        assert!(
            error["message"].to_string().contains("laptop"),
            "{refused:?}: {error}"
        );
    }
    let note = [
        "working-state",
        "set",
        "new",
        "--agent",
        "mover",
        "--expect",
        "absent",
    ];
    assert_eq!(home.refused(&note)?["code"], "state-conflict");
    assert!(!Path::new(&other).exists());
    Ok(())
}

/// Protects: a live external seat blocks the move; once moved, the seat can
/// never be claimed again.
#[test]
fn a_moved_external_seat_cannot_be_claimed() -> Check {
    let home = Home::new("seat-home")?;
    home.json(&[
        "agent",
        "add",
        "visitor",
        "--provider",
        "claude",
        "--external",
    ])?;
    home.json(&["up"])?;
    let project = home.project.parse()?;
    let file = home.file("visitor.json");
    let relocate = [
        "agent",
        "export",
        "visitor",
        "--output",
        &file,
        "--move-to",
        "laptop",
    ];
    let seat = open_external_seat_on_home(&home.home, &project, "visitor")?;
    blocked(&home, &relocate, &file)?;

    home.json(&["external", "revoke", "visitor"])?;
    drop(seat);
    home.json(&relocate)?;
    let Err(refused) = open_external_seat_on_home(&home.home, &project, "visitor") else {
        return Err("a moved seat was claimed".into());
    };
    assert!(refused.to_string().contains("laptop"), "{refused}");
    Ok(())
}

/// Protects: a move is only as good as its copy. One based on an export the
/// agent has since outgrown refuses, and so does one without an export.
#[test]
fn a_move_refuses_a_copy_that_is_out_of_date() -> Check {
    let home = Home::new("stale-home")?;
    home.json(&["agent", "add", "writer", "--provider", "claude"])?;
    home.json(&["up"])?;
    let through = home.json(&["agent", "export", "writer"])?["through"].clone();
    home.json(&[
        "working-state",
        "set",
        "newer",
        "--agent",
        "writer",
        "--expect",
        "absent",
    ])?;
    let ask = |key: &str, through: &Value| {
        let mut arguments = json!({"agent": "writer", "to": "laptop", "idempotency_key": key});
        if !through.is_null() {
            arguments["through"] = through.clone();
        }
        ipc_owner_op(
            &home.home,
            Some(&home.project),
            "agent.move",
            arguments,
            Some(key),
        )
    };
    let Err(refused) = ask("stale", &through) else {
        return Err("a stale copy closed the agent".into());
    };
    assert_eq!(refused.code(), se_types::Code::StateConflict, "{refused}");
    let Err(refused) = ask("bare", &Value::Null) else {
        return Err("a move without a copy closed the agent".into());
    };
    assert_eq!(
        refused.code(),
        se_types::Code::UsageInvalidValue,
        "{refused}"
    );
    assert!(refused.to_string().contains("through"), "{refused}");
    assert!(home.agent("writer")?["moved"].is_null());

    let through = home.json(&["agent", "export", "writer"])?["through"].clone();
    ask("fresh", &through)?;
    assert_eq!(home.agent("writer")?["moved"]["to"], "laptop");
    Ok(())
}

/// Protects: an export never replaces a file, a move that could not write its
/// file closes nothing, and temporary agents stay where they work.
#[test]
fn an_export_never_replaces_a_file() -> Check {
    let home = Home::new("file-home")?;
    home.json(&["agent", "add", "keeper", "--provider", "claude"])?;
    let taken = home.file("taken.json");
    fs::write(&taken, "mine")?;
    let link = home.file("link.json");
    std::os::unix::fs::symlink(home.file("nowhere"), &link)?;
    let missing = home.file("no-folder/keeper.json");
    for path in [&taken, &link, &missing] {
        for extra in [&[][..], &["--move-to", "laptop"]] {
            let mut args = vec!["agent", "export", "keeper", "--output", path];
            args.extend(extra);
            let refused = home.refused(&args)?;
            assert_eq!(refused["committed"], "no", "{refused}");
        }
    }
    assert_eq!(fs::read(&taken)?, b"mine");
    assert!(
        fs::symlink_metadata(&link)?.is_symlink() && !Path::new(&home.file("nowhere")).exists()
    );
    assert!(home.agent("keeper")?["moved"].is_null());
    let missing = home.refused(&["agent", "export", "keeper", "--move-to", "laptop"])?;
    assert_eq!(missing["code"], "usage-missing-argument", "{missing}");

    let file = home.file("keeper.json");
    home.json(&["agent", "export", "keeper", "--output", &file])?;
    let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&file)?.permissions());
    assert_eq!(mode & 0o777, 0o600);

    home.json(&[
        "agent",
        "add",
        "guest",
        "--provider",
        "claude",
        "--external",
        "--temporary",
    ])?;
    let refused = home.refused(&["agent", "export", "guest"])?;
    assert_eq!(refused["code"], "state-conflict", "{refused}");
    Ok(())
}
