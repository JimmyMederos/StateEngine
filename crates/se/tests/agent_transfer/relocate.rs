//! `--move-to` leaves exactly one home where the agent can run.
use crate::{home::*, owner_ipc::*};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// Protects: a moved agent refuses everything that would run or change it and
/// says where it went, while its history and settings stay readable.
#[test]
fn a_moved_agent_only_keeps_its_history_here() -> Check {
    let home = Home::new("left-home")?;
    home.add_harness("mover-acp")?;
    home.json(&["agent", "add", "mover", "--harness", "mover-acp"])?;
    home.up()?;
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
    // Both the initial agent from `se init` and the live mover count.
    assert_counts(&home, 1, 2)?;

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
    // Only the initial agent still counts here.
    assert_counts(&home, 0, 1)?;

    // The same request again reports the same move and writes nothing.
    let again = home.json(&relocate)?;
    assert_eq!(again["commit"]["event_id"], moved["commit"]["event_id"]);
    assert_eq!(
        (&again["commit"]["state"], &again["export"]),
        (&json!("replayed"), &json!(null))
    );
    assert_eq!(fs::read(&file)?, written);

    let row = home.agent("mover")?;
    assert_eq!(row["session"]["process_state"]["value"], "exited", "{row}");
    assert_eq!(row["moved"]["to"], "laptop", "{row}");
    assert_eq!(
        (&row["resume"]["mode"], &row["resume"]["command"]),
        (&json!("moved"), &json!(null))
    );
    assert!(home.plain(&["agent", "list"])?.contains("[moved]"));
    assert!(home.plain(&["status"])?.contains("[moved]"));
    assert_eq!(home.said("mover")?, said);

    refuses_everything(&home)?;
    home.down()?;
    assert_counts(&home, 0, 1)?;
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

/// Running and lasting counts must both be known in `se status --all`.
fn assert_counts(home: &Home, running: u64, lasting: u64) -> Check {
    let status = home.json(&["status", "--all"])?;
    let project = &status["projects"]["items"][0];
    assert_eq!(project["agents_total"], lasting, "{project}");
    assert_eq!(project["agents_running"], running, "{project}");
    assert_eq!(project["errors"], json!([]), "{project}");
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
            "assignment",
            "write",
            "--action",
            "open",
            "--assignee",
            "mover",
            "--body",
            "more work",
        ],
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
    let error = home.refused(&note)?;
    assert_eq!(
        (&error["code"], &error["committed"]),
        (&json!("state-conflict"), &json!("no")),
        "{error}"
    );
    assert!(error["message"].to_string().contains("laptop"), "{error}");
    assert!(!Path::new(&other).exists());
    Ok(())
}

/// Keep the real stdio bridge connected until revocation. On macOS only
/// the host's own executable can prove its image for an external claim.
struct Bridge(Child);

impl Drop for Bridge {
    fn drop(&mut self) {
        // Child::wait closes the piped stdin first, letting the bridge exit.
        if let Err(error) = self.0.wait() {
            eprintln!("could not reap the external bridge: {error}");
        }
    }
}

const VISITOR_BRIDGE: &[&str] = &["mcp", "--stdio", "--as", "visitor"];

fn claim_visitor(home: &Home) -> Fallible<Bridge> {
    let mut command = Command::new(image(home.root.path()));
    isolate(&mut command, home.root.path());
    let mut bridge = Bridge(
        command
            .current_dir(&home.repo)
            .arg("--home")
            .arg(&home.home)
            .args(VISITOR_BRIDGE)
            .stdin(Stdio::piped())
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while home.agent("visitor")?["external_seat"]["state"] != "active" {
        if let Some(status) = bridge.0.try_wait()? {
            return Err(
                format!("external bridge exited before claiming the seat: {status}").into(),
            );
        }
        if Instant::now() >= deadline {
            return Err("external bridge did not claim the seat".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(bridge)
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
    home.up()?;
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
    let seat = claim_visitor(&home)?;
    blocked(&home, &relocate, &file)?;

    home.json(&["external", "revoke", "visitor"])?;
    drop(seat);
    home.json(&relocate)?;
    let (ok, out, err) = run_se_with_path(
        home.root.path(),
        &home.home,
        &home.repo,
        None,
        VISITOR_BRIDGE,
    )?;
    assert!(!ok && err.contains("laptop"), "{out}{err}");

    // Also check a non-se client where mapped-image pinning is supported.
    #[cfg(not(target_os = "macos"))]
    {
        let project = home.project.parse()?;
        let Err(refused) = open_external_seat_on_home(&home.home, &project, "visitor") else {
            return Err("a moved seat was claimed".into());
        };
        assert!(refused.to_string().contains("laptop"), "{refused}");
    }
    Ok(())
}

/// Protects: a move is only as good as its copy. One based on an export the
/// agent has since outgrown refuses, and so does one without an export.
#[test]
fn a_move_refuses_a_copy_that_is_out_of_date() -> Check {
    let home = Home::new("stale-home")?;
    home.json(&["agent", "add", "writer", "--provider", "claude"])?;
    home.up()?;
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
    assert_eq!(
        refused.body.committed(),
        se_types::ErrorCommitted::No,
        "{refused}"
    );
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
    let row = home.agent("writer")?;
    assert_eq!(row["moved"]["to"], "laptop");

    // Raw requests about the moved agent say as plainly that nothing changed.
    let note = json!({
        "text": "late", "expect": 1, "idempotency_key": "late-note",
    });
    let mut turn = published("late", 1);
    for (name, value) in [
        ("target_agent_id", row["id"].clone()),
        (
            "session_id",
            json!("ses_00000000-0000-7000-8000-000000000001"),
        ),
        ("conversation_id", json!("conversation")),
        ("harness", json!("fixture")),
        (
            "model",
            json!({"provider": "fixture", "model": "fixture-1"}),
        ),
        ("vendor_turn_id", json!("late")),
        ("role", json!("assistant")),
        ("idempotency_key", json!("late-turn")),
    ] {
        turn[name] = value;
    }
    let whose = json!({"project": home.project, "agent": "writer"});
    let project = json!({"project": home.project});
    for (operation, selections, arguments, key) in [
        ("working_state.set", whose, note, "late-note"),
        ("session.publish_turn", project, turn, "late-turn"),
    ] {
        let asked = ipc_owner_exchange(
            &home.home,
            false,
            Some(selections),
            se_host::IpcRequest::Operation(se_host::RawOperation {
                name: operation.into(),
                arguments,
                key: Some(key.parse()?),
            }),
        );
        let Err(refused) = asked else {
            return Err(format!("{operation} changed a moved agent").into());
        };
        assert_eq!(
            (refused.code(), refused.body.committed()),
            (se_types::Code::StateConflict, se_types::ErrorCommitted::No),
            "{operation}: {refused}"
        );
        assert!(refused.to_string().contains("laptop"), "{refused}");
    }
    Ok(())
}

/// Protects: a request key belongs to one agent's move. Using it for another
/// closes neither and writes no file, through a host and without one.
#[test]
fn a_move_key_never_answers_for_another_agent() -> Check {
    let home = Home::new("key-home")?;
    for name in ["first", "second"] {
        home.json(&["agent", "add", name, "--provider", "claude"])?;
    }
    let file = home.file("first.json");
    let relocate = |name: &str, file: &str, to: &str| {
        [
            "agent",
            "export",
            name,
            "--output",
            file,
            "--move-to",
            to,
            "--key",
            "shared",
        ]
        .map(str::to_owned)
    };
    let asked = relocate("first", &file, "laptop");
    let asked: Vec<_> = asked.iter().map(String::as_str).collect();
    let moved = home.json(&asked)?;
    let other = home.file("second.json");
    for hosted in [false, true] {
        if hosted {
            home.up()?;
        }
        for (name, to) in [("second", "laptop"), ("first", "elsewhere")] {
            let wrong = relocate(name, &other, to);
            let wrong: Vec<_> = wrong.iter().map(String::as_str).collect();
            let refused = home.refused(&wrong)?;
            assert_eq!(
                (&refused["code"], &refused["committed"]),
                (&json!("idempotency-key-reused"), &json!("no")),
                "{refused}"
            );
        }
        assert!(!Path::new(&other).exists());
        assert!(home.agent("second")?["moved"].is_null());
        assert_eq!(
            home.json(&asked)?["commit"]["event_id"],
            moved["commit"]["event_id"]
        );
    }
    let through = home.json(&["agent", "export", "second"])?["through"].clone();
    let arguments = json!({
        "agent": "second", "to": "laptop", "through": through, "idempotency_key": "shared",
    });
    let asked = ipc_owner_op(
        &home.home,
        Some(&home.project),
        "agent.move",
        arguments,
        Some("shared"),
    );
    let Err(refused) = asked else {
        return Err("another agent's receipt answered for this one".into());
    };
    assert_eq!(
        refused.code(),
        se_types::Code::IdempotencyKeyReused,
        "{refused}"
    );
    Ok(())
}

/// Protects: assignments stay behind, so none may be left with an agent that
/// can no longer settle it.
#[test]
fn a_move_waits_for_open_assignments() -> Check {
    let home = Home::new("work-home")?;
    home.json(&["agent", "add", "holder", "--provider", "claude"])?;
    let write = |rest: &[&str]| {
        let mut args = vec!["assignment", "write", "--body", "words"];
        args.extend(rest);
        home.json(&args)
    };
    let opened = write(&["--action", "open", "--assignee", "holder"])?;
    let file = home.file("holder.json");
    let relocate = [
        "agent",
        "export",
        "holder",
        "--output",
        &file,
        "--move-to",
        "laptop",
    ];
    let held = blocked(&home, &relocate, &file)?;
    assert!(
        held["remedy"].to_string().contains("se assignment"),
        "{held}"
    );
    write(&[
        "--action",
        "done",
        "--assignment",
        &text(&opened["assignment"]),
    ])?;
    home.json(&relocate)?;
    assert_eq!(home.agent("holder")?["moved"]["to"], "laptop");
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
    let missing = home.file("no-folder/keeper.json");
    let mut unusable = vec![taken.clone()];
    unusable.extend([missing]);
    #[cfg(unix)]
    {
        let link = home.file("link.json");
        std::os::unix::fs::symlink(home.file("nowhere"), &link)?;
        unusable.push(link);
    }
    for path in &unusable {
        for extra in [&[][..], &["--move-to", "laptop"]] {
            let mut args = vec!["agent", "export", "keeper", "--output", path];
            args.extend(extra);
            let refused = home.refused(&args)?;
            assert_eq!(refused["committed"], "no", "{refused}");
        }
    }
    assert_eq!(fs::read(&taken)?, b"mine");
    #[cfg(unix)]
    assert!(fs::symlink_metadata(home.file("link.json"))?.is_symlink());
    assert!(!Path::new(&home.file("nowhere")).exists());
    assert!(home.agent("keeper")?["moved"].is_null());
    let missing = home.refused(&["agent", "export", "keeper", "--move-to", "laptop"])?;
    assert_eq!(missing["code"], "usage-missing-argument", "{missing}");

    let file = home.file("keeper.json");
    home.json(&["agent", "export", "keeper", "--output", &file])?;
    only_the_owner_reads(&file)?;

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

#[cfg(unix)]
fn only_the_owner_reads(file: &str) -> Check {
    let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(file)?.permissions());
    assert_eq!(mode & 0o777, 0o600);
    Ok(())
}

/// One entry, for the file's own owner, and nothing inherited from its folder.
#[cfg(windows)]
fn only_the_owner_reads(file: &str) -> Check {
    let script = format!("(Get-Acl -LiteralPath '{}').Sddl", file.replace('\'', "''"));
    let asked = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()?;
    let sddl = String::from_utf8(asked.stdout)?;
    let sddl = sddl.trim();
    let owner = sddl
        .strip_prefix("O:")
        .and_then(|rest| rest.split_once("G:"))
        .ok_or_else(|| format!("no owner in {sddl}"))?
        .0;
    let (_, access) = sddl.split_once("D:P").ok_or("an inherited DACL")?;
    assert_eq!(access.matches("(").count(), 1, "{sddl}");
    assert!(access.ends_with(&format!("(A;;FA;;;{owner})")), "{sddl}");
    Ok(())
}
