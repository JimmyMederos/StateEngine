//! Plain output is a human summary; JSON retains the exact public receipt.
#![allow(
    dead_code,
    reason = "Imports the production renderer and shared native fixture."
)]
#[path = "../../se-store/tests/support/capture_fixture.rs"]
mod capture;
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;
#[path = "../../se-render/src/lib.rs"]
mod render;
use fixture::*;
use se_store::*;
use serde_json::{Value, json};
use std::process::Command;

fn stop_row(
    f: &Fixture,
) -> Result<se_core::ops::agent_stop::AgentStopResult, Box<dyn std::error::Error>> {
    Ok(serde_json::from_value(json!({
        "target": {"project":{"id":f.project,"name":"Repo"}, "agent":{"id":f.a,"name":"Sable"},
            "session_id":null,"launch_id":null,"provider":"claude","process":null},
        "result":"stopped", "event_id":null,"method":"native-stop",
        "witness":{"state":"witnessed","method":"start-identity-exit+pgid-empty",
            "observed_at":"2026-11-04T23:00:00Z", "detail":"scope=ProcessIdentity { boot_id: [1, 2, 3] }"},
        "population":"empty", "population_reason":null,"ownership_release":null,
        "remaining":[],"enumeration":"complete", "capture":{"flushed":true,"last_event_id":null},
        "resume":{"state":"ready","reason":null,"conversation_id":"native-conversation", "provider":"claude",
            "model":null,"command":"se --home '/selected home' --project repo launch sable --detach", "argv":[]}
    }))?)
}

fn stop_output(
    row: se_core::ops::agent_stop::AgentStopResult,
    all: bool,
) -> Result<se_core::ops::AnyOutput, Box<dyn std::error::Error>> {
    use se_core::ops::StopResult;
    let mut value = StopResult {
        idempotency_key: se_types::IdempotencyKey::new("plain-stop")?,
        receipt: "seat-stop/v1".into(),
        scope: if all { "all" } else { "agent" }.into(),
        result: row.result.clone(),
        complete: row.result == "stopped",
        event_id: None,
        target: None,
        method: None,
        witness: None,
        population: None,
        population_reason: None,
        ownership_release: None,
        remaining: None,
        enumeration: None,
        remaining_descendants: Vec::new(),
        capture: None,
        resume: None,
        stops: None,
    };
    if all {
        value.stops = Some(vec![row]);
    } else {
        value.target = Some(row.target);
        value.witness = Some(row.witness);
        value.population = Some(row.population);
        value.population_reason = row.population_reason;
        value.ownership_release = row.ownership_release;
        value.remaining = Some(row.remaining);
        value.enumeration = Some(row.enumeration);
        value.capture = Some(row.capture);
        value.resume = Some(row.resume);
    }
    Ok(value.into())
}

#[test]
fn single_and_all_stop_summarize_native_witness_but_json_keeps_it() -> Check {
    let f = Fixture::new()?;
    for all in [false, true] {
        let output = stop_output(stop_row(&f)?, all)?;
        let mut plain = Vec::new();
        assert_eq!(render::output(&output, false, false, &mut plain)?, 0);
        let plain = String::from_utf8(plain)?;
        for fact in [
            "Sable",
            "Repo",
            "Exit check complete.",
            "No processes remain in the checked scope.",
            "The process list is complete.",
            "Saved conversation: up to date.",
            "Resume: se --home '/selected home'",
            "Use --json",
        ] {
            assert!(plain.contains(fact), "missing {fact}: {plain}");
        }
        for raw in [
            "ProcessIdentity",
            "boot_id",
            "[1, 2, 3]",
            "Request key:",
            "native-conversation",
            "; enumeration:",
        ] {
            assert!(!plain.contains(raw), "diagnostic leaked: {plain}");
        }
        let mut full = Vec::new();
        render::output(&output, true, false, &mut full)?;
        let full: Value = serde_json::from_slice(&full)?;
        let receipt = if all { &full["stops"][0] } else { &full };
        assert_eq!(
            receipt["witness"]["detail"],
            "scope=ProcessIdentity { boot_id: [1, 2, 3] }"
        );
        assert_eq!(receipt["resume"]["conversation_id"], "native-conversation");
    }
    Ok(())
}

#[test]
fn incomplete_stop_never_claims_an_empty_diagnostic_list_proves_exit() -> Check {
    let f = Fixture::new()?;
    for all in [false, true] {
        let mut row = stop_row(&f)?;
        row.result = "unwitnessed".into();
        row.witness.state = "unwitnessed".into();
        row.population = "unknown".into();
        row.population_reason = Some("Native closure is incomplete.".into());
        row.enumeration = "unavailable".into();
        row.capture.flushed = false;
        row.resume.state = "unavailable".into();
        row.resume.reason = Some("No original conversation has been proven.".into());
        row.resume.command.clear();
        let output = stop_output(row, all)?;
        let mut plain = Vec::new();
        assert_ne!(render::output(&output, false, false, &mut plain)?, 0);
        let plain = String::from_utf8(plain)?;
        for fact in [
            "Stop incomplete.",
            "Process exit was not observed.",
            "Remaining processes could not be determined.",
            "The process list is incomplete or unavailable.",
            "Saved conversation: may be incomplete.",
            "Native closure is incomplete.",
            "No original conversation has been proven.",
            "Stop remains incomplete",
        ] {
            assert!(plain.contains(fact), "missing obligation {fact}: {plain}");
        }
    }
    Ok(())
}

fn history(
    f: &Fixture,
    json: bool,
    extra: &[&str],
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").ok_or("PATH")?)
        .arg("--home")
        .arg(&f.options.state_directory)
        .args(["--project", f.project.as_str()]);
    if json {
        cmd.arg("--json");
    }
    Ok(cmd
        .arg("history")
        .args(extra)
        .current_dir(&f.home)
        .output()?)
}

#[test]
fn public_history_page_and_exact_event_show_chat_text_without_payload_envelope() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let session = capture::session()?;
    let source = capture::record()?;
    capture::active(&f, &mut store, &lease, &session, source)?;
    for n in 0..2 {
        let mut batch = capture::capture(
            &f,
            &session,
            source,
            b"first",
            n * 10,
            n + 1,
            &format!("plain-turn-{n}"),
        )?;
        for event in &mut batch.events {
            event.header.door = Door::Hook;
            if let EventBody::SessionTurn { text, .. } = &mut event.body {
                *text = InputText::Inline("Complete answer 🦀\nsecond line".into());
            }
        }
        store.append(batch, &*lease)?;
    }
    let head = store.info()?.head;
    let args = [
        "--agent",
        f.a.as_str(),
        "--kind",
        "session.turn",
        "--limit",
        "1",
    ];
    let full = history(&f, true, &args)?;
    assert!(
        full.status.success(),
        "{}",
        String::from_utf8_lossy(&full.stdout)
    );
    let full: Value = serde_json::from_slice(&full.stdout)?;
    let event = full["items"][0]["event_id"].as_str().ok_or("event")?;
    let cursor = full["next"].as_str().ok_or("continuation")?;
    for args in [args.to_vec(), vec!["--event", event]] {
        let plain = history(&f, false, &args)?;
        assert!(plain.status.success());
        let plain = String::from_utf8(plain.stdout)?;
        assert!(
            plain.contains("Complete answer 🦀\n    second line"),
            "{plain}"
        );
        assert!(plain.contains("Role: assistant"), "{plain}");
        assert!(plain.contains("Conversation message"), "{plain}");
        assert!(plain.contains(&format!("Event: {event}")), "{plain}");
        assert!(plain.contains("By: Sable"), "{plain}");
        assert!(plain.contains("Use --json"), "{plain}");
        for raw in [
            "Payload:",
            "sha256:",
            "bytes:",
            "Committed by",
            "provider session:",
            "turn id:",
        ] {
            assert!(!plain.contains(raw), "raw envelope: {plain}");
        }
    }
    let first = history(&f, false, &args)?;
    assert!(String::from_utf8(first.stdout)?.contains(cursor));
    assert!(
        history(
            &f,
            false,
            &[
                "--agent",
                f.a.as_str(),
                "--kind",
                "session.turn",
                "--limit",
                "1",
                "--cursor",
                cursor
            ]
        )?
        .status
        .success()
    );
    let payload = &full["items"][0]["payload"];
    assert_eq!(payload["body"]["text"], "Complete answer 🦀\nsecond line");
    assert_eq!(payload["body"]["complete"], true);
    assert!(payload["body"]["sha256"].is_string());
    assert!(payload["provider_session"].is_string());
    assert!(full["items"][0]["writer"].is_object());
    assert_eq!(store.info()?.head, head);
    store.close()?;
    drop(lease);
    Ok(())
}

#[test]
fn public_tool_history_and_exact_events_show_actions_and_keep_unknowns_honest() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let session = capture::session()?;
    let source = capture::record()?;
    capture::active(&f, &mut store, &lease, &session, source)?;
    std::fs::write(
        f.home.join("transcript.jsonl"),
        b"ten bytes!ten bytes!ten bytes!ten bytes!",
    )?;
    capture_tool_actions(&f, &mut store, &lease, &session, source)?;
    let args = [
        "--agent",
        f.a.as_str(),
        "--kind",
        "transcript.event",
        "--limit",
        "100",
    ];
    let machine = history(&f, true, &args)?;
    assert!(
        machine.status.success(),
        "{}",
        String::from_utf8_lossy(&machine.stderr)
    );
    let full: Value = serde_json::from_slice(&machine.stdout)?;
    assert_eq!(full["items"].as_array().ok_or("history rows")?.len(), 4);
    let page = history(&f, false, &args)?;
    assert!(page.status.success());
    let page = String::from_utf8(page.stdout)?;
    for expected in [
        "Tool action",
        "edited: src/main.rs",
        "ran: Bash (arguments not captured)",
        "edit: failed.txt",
        "Result: failed",
        "edit: requested.txt",
        "requested; completion not captured",
    ] {
        assert!(page.contains(expected), "missing {expected}: {page}");
    }
    assert!(!page.contains("edited: failed.txt") && !page.contains("edited: requested.txt"));
    assert!(!page.contains("Provider event: captured-tool"));
    for item in full["items"].as_array().ok_or("history rows")? {
        let exact = history(
            &f,
            false,
            &["--event", item["event_id"].as_str().ok_or("event ID")?],
        )?;
        assert!(exact.status.success());
        let text = String::from_utf8(exact.stdout)?;
        assert!(text.contains("Tool action") && !text.contains("Provider event: captured-tool"));
        assert!(
            item.pointer("/payload/metadata/captured_tool/native")
                .is_some()
        );
    }
    Ok(())
}

fn capture_tool_actions(
    f: &Fixture,
    store: &mut SqliteDirect,
    lease: &Lease,
    session: &se_types::SessionId,
    source: RecordId,
) -> Check {
    use se_core::ops::transcript::{Position, Record, tool::*};
    for (n, name, target, phase, outcome) in [
        (
            0,
            "Edit",
            Target::Paths(vec![ObservedPath {
                spelling: "src/main.rs".into(),
                cwd: None,
                content_revision: None,
            }]),
            Phase::Completed,
            Outcome::Succeeded,
        ),
        (
            1,
            "Bash",
            Target::Unknown(UnknownReason::NoNativeTarget),
            Phase::Completed,
            Outcome::Succeeded,
        ),
        (
            2,
            "Write",
            Target::Paths(vec![ObservedPath {
                spelling: "failed.txt".into(),
                cwd: None,
                content_revision: None,
            }]),
            Phase::Completed,
            Outcome::Failed,
        ),
        (
            3,
            "Edit",
            Target::Paths(vec![ObservedPath {
                spelling: "requested.txt".into(),
                cwd: None,
                content_revision: None,
            }]),
            Phase::Called,
            Outcome::Unknown(UnknownReason::Pending),
        ),
    ] {
        let mut batch = capture::capture(
            f,
            session,
            source,
            b"first",
            n * 10,
            n + 1,
            &format!("{}tool-history-{n}", TRANSCRIPT_EVENT_PREFIX),
        )?;
        let position = Position {
            offset: n * 10,
            length: 10,
        };
        let mut record = Record::new("captured-tool", None);
        record.position = position.clone();
        record.captured_tool = Some(Observation {
            schema: SCHEMA.into(),
            session: session.clone(),
            agent: f.a.clone(),
            provider: Provider::Claude,
            source,
            position,
            native: NativeIdentity::ClaudeCall {
                tool_use_id: format!("native-{n}"),
            },
            phase,
            tool: ToolName::Known(name.into()),
            target,
            outcome,
            completed_unix_ms: None,
        });
        for event in &mut batch.events {
            event.header.door = Door::Hook;
            if let EventBody::SessionTurn { role, text, .. } = &mut event.body {
                *role = Role::System;
                *text = InputText::Inline(record.body()?.as_str().into());
            }
        }
        store.append(batch, lease)?;
    }
    Ok(())
}

/// Bug: 7734bbdc H8-01 — fresh-agent status and show explain resume and keep the usable launch in plain output.
#[test]
fn plain_status_and_show_explain_the_actual_resume_state() -> Check {
    let f = Fixture::new()?;
    for provider in ["claude", "codex"] {
        // One provider config directory registers one home's stateengine
        // entry, so each iteration owns its provider home.
        let root = f.home.join(format!("plain-resume-{provider}"));
        std::fs::create_dir(&root)?;
        let home = root.join("home");
        let repo = root.join("repo");
        std::fs::create_dir(&repo)?;
        let call = |args: &[&str]| -> Result<std::process::Output, Box<dyn std::error::Error>> {
            let mut command = Command::new(env!("CARGO_BIN_EXE_se"));
            command
                .arg("--home")
                .arg(&home)
                .args(args)
                .current_dir(&repo)
                .env_clear()
                .env("PATH", std::env::var_os("PATH").ok_or("PATH")?);
            provider_home::isolate(&mut command, &root);
            #[cfg(windows)]
            if let Some(root) = std::env::var_os("SystemRoot") {
                command.env("SystemRoot", root);
            }
            let output = command.output()?;
            assert!(
                output.status.success(),
                "{args:?}: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(output)
        };
        let initialized = call(&["--json", "init", "--provider", provider])?;
        let init: Value = serde_json::from_slice(&initialized.stdout)?;
        let project = init["project"]["id"].as_str().ok_or("project")?;
        let agent = init["agent"]["id"].as_str().ok_or("agent")?;
        for surface in [vec!["status"], vec!["agent", "show", agent]] {
            let mut args = vec!["--project", project, "--json"];
            args.extend(surface.iter().copied());
            let before: Value = serde_json::from_slice(&call(&args)?.stdout)?;
            let row = if surface[0] == "status" {
                &before["agents"]["items"][0]
            } else {
                &before["agent"]["value"]
            };
            let resume = &row["resume"];
            assert_eq!(resume["mode"], "new");
            let reason = resume["reason"].as_str().ok_or("fresh resume reason")?;
            let launch = resume["command"].as_str().ok_or("fresh launch command")?;
            // Plain status names the agent and unambiguous project; JSON and agent show keep exact IDs.
            let launch = if surface[0] == "status" {
                let agent_name = init["agent"]["name"].as_str().ok_or("agent name")?;
                let project_name = init["project"]["name"].as_str().ok_or("project name")?;
                launch
                    .replace(agent, agent_name)
                    .replace(project, project_name)
            } else {
                launch.to_owned()
            };
            let mut words = vec!["--project", project];
            words.extend(surface.iter().copied());
            let plain = String::from_utf8(call(&words)?.stdout)?;
            let normalize = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(
                normalize(&plain).contains(&normalize(reason)),
                "plain {surface:?} hides the actual resume reason {reason:?}: {plain}"
            );
            assert!(
                plain.contains(&launch),
                "plain {surface:?} hides the scoped next step {launch:?}: {plain}"
            );
            assert!(
                !plain.contains("--json"),
                "normal {surface:?} sends the user to JSON: {plain}"
            );
            let after: Value = serde_json::from_slice(&call(&args)?.stdout)?;
            let after_resume = if surface[0] == "status" {
                &after["agents"]["items"][0]["resume"]
            } else {
                &after["agent"]["value"]["resume"]
            };
            assert_eq!(
                resume, after_resume,
                "presentation changed resume semantics"
            );
        }
    }
    Ok(())
}

#[test]
fn exited_capture_incomplete_stop_explains_processes_exited() -> Check {
    let f = Fixture::new()?;
    for all in [false, true] {
        let mut row = stop_row(&f)?;
        row.result = "capture-incomplete".into();
        row.capture.flushed = false;
        row.resume.state = "capture-incomplete".into();
        row.resume.command.clear();
        row.resume.reason = Some(
            "Native exit is witnessed; capture failed: closed. Use se launch sable for a separate conversation."
                .into(),
        );
        let output = stop_output(row, all)?;
        let mut plain = Vec::new();
        assert_ne!(render::output(&output, false, false, &mut plain)?, 0);
        let plain = String::from_utf8(plain)?;
        assert!(
            plain.contains("Stopped; saved conversation capture is incomplete.")
                && plain.contains("All checked processes have exited")
                && !plain.contains("Stop incomplete.")
                && !plain.contains("possible remaining processes"),
            "all={all}: unexpected render:\n{plain}"
        );
    }
    Ok(())
}

fn all_stop_output(
    rows: Vec<se_core::ops::agent_stop::AgentStopResult>,
    pop_reason: Option<&str>,
) -> Result<se_core::ops::AnyOutput, Box<dyn std::error::Error>> {
    Ok(se_core::ops::StopResult {
        idempotency_key: se_types::IdempotencyKey::new("plain-stop-mixed")?,
        receipt: "seat-stop/v1".into(),
        scope: "all".into(),
        result: "capture-incomplete".into(),
        complete: false,
        event_id: None,
        target: None,
        method: None,
        witness: None,
        population: None,
        population_reason: pop_reason.map(str::to_owned),
        ownership_release: None,
        remaining: None,
        enumeration: None,
        capture: None,
        resume: None,
        remaining_descendants: Vec::new(),
        stops: Some(rows),
    }
    .into())
}

#[test]
fn codex_unconfirmed_cleanup_is_surfaced_and_blocks_capture_only_wording() -> Check {
    let f = Fixture::new()?;
    let mut codex = stop_row(&f)?;
    codex.result = "capture-incomplete".into();
    codex.capture.flushed = false;
    codex.witness.detail = Some(
        "scope=ProcessIdentity { boot_id: [1] }; graceful stop failed before the native fallback: timeout; native exit is witnessed, but turn interrupt could not be confirmed"
            .into(),
    );
    let mut plain = Vec::new();
    assert_ne!(
        render::output(&stop_output(codex, false)?, false, false, &mut plain)?,
        0
    );
    let plain = String::from_utf8(plain)?;
    assert!(
        plain.contains("Stop incomplete.")
            && plain.contains("Graceful stop failed before fallback: timeout")
            && plain
                .contains("Native exit is witnessed, but turn interrupt could not be confirmed")
            && !plain.contains("All checked processes have exited"),
        "codex unconfirmed cleanup must be printed and not use capture-only reassurance:\n{plain}"
    );
    Ok(())
}

#[test]
fn mixed_all_stop_rows_enforce_capture_only_reassurance_invariants() -> Check {
    let f = Fixture::new()?;
    let clean = stop_row(&f)?;
    let mut cap_row = stop_row(&f)?;
    cap_row.result = "capture-incomplete".into();
    cap_row.capture.flushed = false;

    let render_all = |rows, reason| -> Result<String, Box<dyn std::error::Error>> {
        let mut buf = Vec::new();
        render::output(&all_stop_output(rows, reason)?, false, false, &mut buf)?;
        Ok(String::from_utf8(buf)?)
    };

    // Clean stopped + exited capture-incomplete -> capture-only wording is accurate.
    let ok_mix = render_all(vec![clean.clone(), cap_row.clone()], None)?;
    assert!(
        ok_mix.contains("Stopped; saved conversation capture is incomplete.")
            && ok_mix.contains("All checked processes have exited"),
        "stopped + capture-incomplete should use capture-only wording:\n{ok_mix}"
    );

    // External binding (population=unknown, binding-retired) + capture-incomplete -> must not reassure.
    let mut external = stop_row(&f)?;
    external.result = "stopped".into();
    external.witness.method = Some("binding-retired".into());
    external.population = "unknown".into();
    external.population_reason =
        Some("Engine binding ses_ext retired; jobs in grapt were not stopped".into());
    let ext_mix = render_all(vec![external, cap_row.clone()], None)?;
    assert!(
        ext_mix.contains("Stop incomplete.")
            && !ext_mix.contains("All checked processes have exited"),
        "external binding row must prevent capture-only reassurance:\n{ext_mix}"
    );

    // Unwitnessed row + capture-incomplete -> must not reassure.
    let mut unwit = stop_row(&f)?;
    unwit.result = "unwitnessed".into();
    unwit.witness.state = "unwitnessed".into();
    unwit.population = "unknown".into();
    let unwit_mix = render_all(vec![unwit, cap_row], None)?;
    assert!(
        unwit_mix.contains("Stop incomplete.")
            && !unwit_mix.contains("All checked processes have exited"),
        "unwitnessed row must prevent capture-only reassurance:\n{unwit_mix}"
    );

    // complete=false with zero capture-incomplete rows -> must not reassure.
    let no_cap = render_all(vec![clean], Some("one target failed selection"))?;
    assert!(
        no_cap.contains("Stop incomplete.")
            && !no_cap.contains("All checked processes have exited"),
        "zero capture-incomplete rows must not use capture-only wording:\n{no_cap}"
    );
    Ok(())
}
