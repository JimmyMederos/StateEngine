//! Execute resume's recovery argv verbatim with a different ambient data home.
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;
use se_store::*;
#[path = "../../se-store/tests/support/capture_fixture.rs"]
mod capture;
use serde_json::Value;
use std::{collections::BTreeSet, fs, process::Command};

fn run(f: &Fixture, args: &[String]) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_se"))
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").ok_or("PATH absent")?)
        .env("HOME", f.home.join("unrelated default"))
        .env("USERPROFILE", f.home.join("unrelated default"))
        .current_dir(&f.home)
        .output()?)
}
fn commands(value: &Value, out: &mut Vec<(Vec<String>, String)>) -> Check {
    match value {
        Value::Object(map) => {
            if map
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(|v| v.starts_with("se "))
            {
                assert!(
                    map.get("argv")
                        .and_then(Value::as_array)
                        .is_some_and(|v| !v.is_empty()),
                    "printed recovery command lost its runnable argv: {value}"
                );
            }
            if let Some(Value::Array(words)) = map.get("argv")
                && !words.is_empty()
            {
                let argv = words
                    .iter()
                    .map(|v| v.as_str().map(str::to_owned).ok_or("non-string argv"))
                    .collect::<Result<Vec<_>, _>>()?;
                if argv.first().is_some_and(|v| v == "se") {
                    out.push((
                        argv,
                        map.get("command")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .into(),
                    ));
                }
            }
            for child in map.values() {
                commands(child, out)?;
            }
        }
        Value::Array(items) => {
            for child in items {
                commands(child, out)?;
            }
        }
        _ => (),
    }
    Ok(())
}
#[test]
fn default_preview_reports_the_bounded_turn_tail() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let session = seed_preview_fixture(&f, &mut store, &lease)?;
    let head = store.info()?.head;
    // The same budget omission still blocks an actual bound agent resume.
    bound_resume_still_blocks(&f, &mut store, session)?;
    store.close()?;
    drop(lease);
    let args = [
        "--home",
        f.options.state_directory.to_str().ok_or("home")?,
        "--project",
        f.project.as_str(),
        "resume",
        "--preview",
        f.a.as_str(),
    ];
    preview_modes_show_partial_context(&f, args)?;
    // A source-page limit is distinct from intentionally fitting the packet.
    let mut limited = args.map(str::to_owned).to_vec();
    limited.extend(["--limit", "1", "--budget", "32768", "--json"].map(str::to_owned));
    let output = run(&f, &limited)?;
    assert_eq!(output.status.code(), Some(2));
    let value: Value = serde_json::from_slice(&output.stdout)?;
    assert!(
        value["omissions"]
            .as_array()
            .ok_or("limit omissions")?
            .iter()
            .any(|item| item["reason"] != "packet byte budget")
    );
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    assert_eq!(reader.info()?.head, head, "preview wrote state");
    Ok(())
}

fn seed_preview_fixture(
    f: &Fixture,
    store: &mut SqliteDirect,
    lease: &Lease,
) -> Result<se_types::SessionId, Box<dyn std::error::Error>> {
    let session = capture::session()?;
    let source = capture::record()?;
    capture::active(f, store, lease, &session, source)?;
    store.append(
        f.batch(
            f.owner_project(),
            Some(request("preview-budget-profile")?),
            vec![EventBody::ProfileSaved {
                agent: f.a.clone(),
                profile: Profile {
                    provider_settings: Default::default(),
                    provider: Provider::Claude,
                    model: None,
                    permission: PermissionProfile::WorkspaceWrite,
                    harness: None,
                    named_profile: "default".into(),
                    effort: None,
                    external: false,
                },
                expected: Expected::Absent,
            }],
        )?,
        lease,
    )?;
    for n in 0..6 {
        let mut captured = capture::capture(
            f,
            &session,
            source,
            b"first",
            n * 10,
            n + 1,
            &format!("preview budget turn {n}: {}", "context ".repeat(60)),
        )?;
        for event in &mut captured.events {
            event.header.door = Door::Hook;
        }
        store.append(captured, lease)?;
    }
    store.append(
        f.send(
            Actor::Agent(f.b.clone()),
            Actor::Agent(f.a.clone()),
            message()?,
            "A fully visible unread message remains unacknowledged.",
            "preview-visible-unread",
        )?,
        lease,
    )?;
    Ok(session)
}

fn bound_resume_still_blocks(
    f: &Fixture,
    store: &mut SqliteDirect,
    session: se_types::SessionId,
) -> Check {
    let mut scope = f.self_scope(&f.a);
    scope.admission.session = Some(session);
    let admission = scope.admission.clone();
    let mut read = store.snapshot(scope)?;
    let bound = se_core::ops::continuity::resume(
        se_core::ops::continuity::Resume {
            source_failure: None,
            limit: 20,
            since: None,
            byte_budget: 4096,
            preview_agent: None,
        },
        se_types::UnixMicros::new(1_800_000_000_000_000)?,
        &mut se_core::commit::Cx {
            read: &mut read,
            admission: &admission,
        },
    )?;
    assert!(!bound.complete && !bound.omissions.is_empty());
    assert_eq!(se_core::ops::AnyOutput::from(bound).exit_code(), 2);
    read.close()?;
    Ok(())
}

fn preview_modes_show_partial_context(f: &Fixture, args: [&str; 7]) -> Check {
    for mode in ["--json", "--no-color", "--quiet"] {
        let mut words = args.map(str::to_owned).to_vec();
        words.push(mode.into());
        let output = run(f, &words)?;
        assert_eq!(
            output.status.code(),
            Some(0),
            "{mode}: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if mode == "--json" {
            let value: Value = serde_json::from_slice(&output.stdout)?;
            assert_eq!(value["complete"], false);
            assert_eq!(value["resume_status"], "needs_read");
            assert_eq!(value["required_reads"].as_array().ok_or("reads")?.len(), 1);
            let omissions = value["omissions"].as_array().ok_or("omissions")?;
            assert!(
                omissions
                    .iter()
                    .any(|item| item["section"] == "recent_turns"
                        && item["reason"] == "default turn preview limit")
            );
            assert!(serde_json::to_vec(&value)?.len() <= 8192);
        } else if mode == "--no-color" {
            let text = String::from_utf8(output.stdout)?;
            assert!(
                text.contains("Omitted recent_turns")
                    && text.contains("default turn preview limit")
            );
            assert!(text.contains("complete: false"));
        }
    }
    Ok(())
}
#[test]
fn every_resume_recovery_argv_reaches_the_selected_home_without_writing() -> Check {
    let mut f = Fixture::new()?;
    let renamed = f.home.with_extension("selected home ' 日本語");
    f.move_home(renamed)?;
    fs::create_dir(f.home.join("unrelated default"))?;
    let (mut store, lease) = f.direct()?;
    seed_scoped_fixture(&f, &mut store, &lease)?;
    let head = store.info()?.head;
    store.close()?;
    drop(lease);
    let home = f.options.state_directory.to_str().ok_or("home encoding")?;
    let mut seen = BTreeSet::new();
    let mut executed = 0;
    for budget in [4096, 8192, 32768] {
        let args = [
            "--json",
            "--home",
            home,
            "--project",
            f.project.as_str(),
            "resume",
            "--preview",
            f.a.as_str(),
            "--limit",
            "1",
            "--budget",
            &budget.to_string(),
        ]
        .map(str::to_owned);
        let output = run(&f, &args)?;
        assert!(
            output.status.code() == Some(2),
            "resume failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value = serde_json::from_slice(&output.stdout)?;
        assert!(serde_json::to_vec(&value)?.len() <= budget);
        assert_eq!(
            value["budget"]["used_bytes"],
            serde_json::to_vec(&value)?.len()
        );
        printed_commands_recover(&f, home, &value, &mut seen, &mut executed)?;
        #[cfg(unix)]
        plain_commands_recover(&f, home, &args, &mut executed)?;
    }
    assert!(
        seen.contains("history") && seen.contains("msg") && seen.contains("working-state"),
        "unexercised recovery paths: {seen:?}"
    );
    small_budget_retry_recovers(&f, home)?;
    executed += 2;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    assert_eq!(reader.info()?.head, head, "context or recovery wrote state");
    println!("literal recovery commands executed: {executed}; store writes: 0");
    Ok(())
}

fn seed_scoped_fixture(f: &Fixture, store: &mut SqliteDirect, lease: &Lease) -> Check {
    let session = capture::session()?;
    let source = capture::record()?;
    capture::active(f, store, lease, &session, source)?;
    for n in 0..3 {
        let mut captured = capture::capture(
            f,
            &session,
            source,
            b"first",
            n * 10,
            n + 1,
            &format!("scope turn {n} {}", "long captured content ".repeat(100)),
        )?;
        // Public history requires the capture producer's real provenance door.
        for event in &mut captured.events {
            event.header.door = Door::Hook;
        }
        store.append(captured, lease)?;
    }
    store.append(
        f.batch(
            f.owner_project(),
            Some(request("scope-profile")?),
            vec![EventBody::ProfileSaved {
                agent: f.a.clone(),
                profile: Profile {
                    provider_settings: Default::default(),
                    provider: Provider::Claude,
                    model: None,
                    permission: PermissionProfile::WorkspaceWrite,
                    harness: None,
                    named_profile: "default".into(),
                    effort: None,
                    external: false,
                },
                expected: Expected::Absent,
            }],
        )?,
        lease,
    )?;
    store.append(
        f.working(
            &"saved working note 🦊 ".repeat(600),
            Expected::Absent,
            "scope-working",
        )?,
        lease,
    )?;
    store.append(
        f.send(
            Actor::Agent(f.b.clone()),
            Actor::Agent(f.a.clone()),
            message()?,
            &"scope unread body ".repeat(80),
            "scope-unread",
        )?,
        lease,
    )?;
    Ok(())
}

fn printed_commands_recover(
    f: &Fixture,
    home: &str,
    value: &Value,
    seen: &mut BTreeSet<String>,
    executed: &mut i32,
) -> Check {
    let mut printed = Vec::new();
    commands(value, &mut printed)?;
    assert!(!printed.is_empty(), "fixture produced no recovery commands");
    for (argv, command) in printed {
        assert_eq!(
            &argv[..5],
            ["se", "--home", home, "--project", f.project.as_str()]
        );
        seen.insert(argv[5].clone());
        let rendered =
            se_core::ops::AgentCommand::from_argv(argv.clone()).ok_or("unrenderable command")?;
        assert_eq!(command, rendered.command);
        let recovered = run(f, &argv[1..])?;
        *executed += 1;
        assert!(
            matches!(recovered.status.code(), Some(0 | 2)),
            "literal argv {argv:?} failed: {} {}",
            String::from_utf8_lossy(&recovered.stdout),
            String::from_utf8_lossy(&recovered.stderr)
        );
        let text = String::from_utf8(recovered.stdout)?;
        let marker = match argv[5].as_str() {
            "history" => "scope turn",
            "msg" => "scope unread body",
            "working-state" => "saved working note",
            "resume" => "Sable",
            _ => return Err("unexpected recovery operation".into()),
        };
        assert!(
            text.contains(marker),
            "recovery missed selected content: {text}"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn plain_commands_recover(f: &Fixture, home: &str, args: &[String], executed: &mut i32) -> Check {
    let plain_args = args[1..].to_vec();
    let plain = run(f, &plain_args)?;
    assert_eq!(plain.status.code(), Some(2));
    let plain = String::from_utf8(plain.stdout)?;
    for line in plain.lines() {
        let command = line
            .split_once(": ")
            .map(|(_, text)| text)
            .filter(|v| v.starts_with("se "));
        if let Some(command) = command {
            // The shell only decodes the emitted quoting into literal words.
            let decoded = Command::new("sh")
                .args(["-c", &format!("set -- {command}; printf '%s\\0' \"$@\"")])
                .output()?;
            assert!(decoded.status.success());
            let words = decoded
                .stdout
                .split(|v| *v == 0)
                .filter(|v| !v.is_empty())
                .map(|v| String::from_utf8(v.to_vec()))
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(
                &words[..5],
                ["se", "--home", home, "--project", f.project.as_str()]
            );
            let recovered = run(f, &words[1..])?;
            *executed += 1;
            assert!(
                matches!(recovered.status.code(), Some(0 | 2)),
                "plain command failed: {command}"
            );
        }
    }
    Ok(())
}

fn small_budget_retry_recovers(f: &Fixture, home: &str) -> Check {
    let refusal = run(
        f,
        &[
            "--json",
            "--home",
            home,
            "--project",
            f.project.as_str(),
            "resume",
            "--preview",
            f.a.as_str(),
            "--budget",
            "1024",
        ]
        .map(str::to_owned),
    )?;
    let refusal: Value = serde_json::from_slice(&refusal.stdout)?;
    let retry = refusal["remedy"]["command"]["argv"]
        .as_array()
        .ok_or("small-budget refusal lost its literal recovery")?
        .iter()
        .map(|word| word.as_str().map(str::to_owned).ok_or("non-string retry"))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        &retry[..5],
        ["se", "--home", home, "--project", f.project.as_str()]
    );
    let recovered = run(f, &retry[1..])?;
    assert!(
        matches!(recovered.status.code(), Some(0 | 2)),
        "budget retry failed: {}",
        String::from_utf8_lossy(&recovered.stdout)
    );
    let recovered: Value = serde_json::from_slice(
        &run(f, &[vec!["--json".into()], retry[1..].to_vec()].concat())?.stdout,
    )?;
    assert_eq!(recovered["schema"], "se.resume/v1");
    assert_eq!(
        recovered["budget"]["used_bytes"],
        serde_json::to_vec(&recovered)?.len()
    );
    assert!(
        recovered["budget"]["used_bytes"]
            .as_u64()
            .ok_or("missing size")?
            <= recovered["budget"]["limit_bytes"]
                .as_u64()
                .ok_or("missing limit")?
    );
    Ok(())
}

#[test]
fn bound_resume_and_session_context_share_scoped_commands_and_exact_budgets() -> Check {
    use se_core::{
        admission::HumanTerminal,
        commit::{Cx, OpStep},
        dispatch::Kernel,
        ops::{
            AnyOp,
            continuity::{Resume, SessionContextRequest},
        },
    };
    use se_types::UnixMicros;
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let session = capture::session()?;
    let source = capture::record()?;
    capture::active(&f, &mut store, &lease, &session, source)?;
    store.append(
        capture::capture(&f, &session, source, b"first", 0, 1, "bound scope marker")?,
        &*lease,
    )?;
    let mut scope = f.self_scope(&f.a);
    scope.admission.session = Some(session);
    let admission = scope.admission.clone();
    let mut read = store.snapshot(scope)?;
    let home = f.options.state_directory.to_str().ok_or("home encoding")?;
    let kernel = Kernel::read_only_at(UnixMicros::new(1_800_000_000_000_000)?)
        .with_command_home(&f.options.state_directory);
    for op in [
        AnyOp::Resume(Resume {
            source_failure: None,
            limit: 20,
            since: None,
            byte_budget: 32768,
            preview_agent: None,
        }),
        AnyOp::SessionContext(SessionContextRequest {
            source_failure: None,
            limit: 20,
            since: None,
            byte_budget: 32768,
        }),
    ] {
        let output = kernel.plan(
            op,
            &mut Cx {
                read: &mut read,
                admission: &admission,
            },
            &HumanTerminal::Refused {
                reason: "bound agent read".into(),
            },
        )?;
        let OpStep::Complete(output) = output else {
            return Err("read produced effects".into());
        };
        let value = serde_json::to_value(output)?;
        assert!(serde_json::to_vec(&value)?.len() <= 32768);
        let value = if let Some(input) = value.get("assembled_model_input").and_then(Value::as_str)
        {
            serde_json::from_str(input)?
        } else {
            value
        };
        let mut printed = Vec::new();
        commands(&value, &mut printed)?;
        assert!(
            !printed.is_empty(),
            "bound context lost captured turn recovery"
        );
        for (argv, _) in printed {
            assert_eq!(
                &argv[..5],
                ["se", "--home", home, "--project", f.project.as_str()]
            );
        }
    }
    read.close()?;
    store.close()?;
    drop(lease);
    Ok(())
}

/// One saved-work profile so resume has a real agent to report on.
fn working_cursor_profile(f: &Fixture, store: &mut SqliteDirect, lease: &Lease) -> Check {
    store.append(
        f.batch(
            f.owner_project(),
            Some(request("working-cursor-baseline-profile")?),
            vec![EventBody::ProfileSaved {
                agent: f.a.clone(),
                profile: Profile {
                    provider_settings: Default::default(),
                    provider: Provider::Claude,
                    model: None,
                    permission: PermissionProfile::WorkspaceWrite,
                    harness: None,
                    named_profile: "default".into(),
                    effort: None,
                    external: false,
                },
                expected: Expected::Absent,
            }],
        )?,
        lease,
    )?;
    Ok(())
}
/// Resume once through the real kernel, preserving the caller's own cursor.
fn resume_json(
    f: &Fixture,
    read: &mut SqliteSnapshot,
    admission: &se_store::Admission,
    since: Option<se_types::Cursor>,
) -> Result<Value, Box<dyn std::error::Error>> {
    use se_core::{
        admission::HumanTerminal,
        commit::{Cx, OpStep},
        dispatch::Kernel,
        ops::{AnyOp, continuity::Resume},
    };
    let kernel = Kernel::read_only_at(se_types::UnixMicros::new(1_800_000_000_000_000)?)
        .with_command_home(&f.options.state_directory);
    let step = kernel.plan(
        AnyOp::Resume(Resume {
            source_failure: None,
            limit: 20,
            since,
            byte_budget: 32768,
            preview_agent: None,
        }),
        &mut Cx { read, admission },
        &HumanTerminal::Refused {
            reason: "bound agent read".into(),
        },
    )?;
    let OpStep::Complete(output) = step else {
        return Err("resume produced effects".into());
    };
    Ok(serde_json::to_value(output)?)
}
/// Protects: a resume holding only its cursor can tell new saved work from an
/// unchanged note. Three answers stay distinct: changed, unchanged, and null
/// when the caller supplied no cursor, never rounded to "unchanged".
#[test]
fn resume_reports_working_state_change_since_the_cursor() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    working_cursor_profile(&f, &mut store, &lease)?;
    let session = capture::session()?;
    let source = capture::record()?;
    capture::active(&f, &mut store, &lease, &session, source)?;
    let mut scope = f.self_scope(&f.a);
    scope.admission.session = Some(session);
    let admission = scope.admission.clone();
    let mut read = store.snapshot(scope.clone())?;
    let before = resume_json(&f, &mut read, &admission, None)?;
    assert!(
        before["working_state"]["value"].is_null(),
        "fixture already had saved work: {before}"
    );
    let cursor = serde_json::from_value::<se_types::Cursor>(before["cursor"].clone())?;
    read.close()?;
    // Save work after that cursor.
    store.append(
        f.working(
            "state saved after the cursor λ",
            Expected::Absent,
            "working-cursor-write",
        )?,
        &*lease,
    )?;
    let mut read = store.snapshot(scope)?;
    let changed = resume_json(&f, &mut read, &admission, Some(cursor))?;
    assert_eq!(
        changed["working_state"]["value"]["text"], "state saved after the cursor λ",
        "resume did not return the new saved work: {changed}"
    );
    assert_eq!(
        changed["working_state"]["value"]["changed"], true,
        "a caller holding only its cursor cannot tell the note changed: {changed}"
    );
    // A cursor taken after that write sees the same note, so it is unchanged.
    let settled = serde_json::from_value::<se_types::Cursor>(changed["cursor"].clone())?;
    let unchanged = resume_json(&f, &mut read, &admission, Some(settled))?;
    assert_eq!(
        unchanged["working_state"]["value"]["text"],
        "state saved after the cursor λ"
    );
    assert_eq!(
        unchanged["working_state"]["value"]["changed"], false,
        "an unchanged note must say so rather than repeat the change: {unchanged}"
    );
    // No cursor asks no question: the comparison is null, never false.
    let without = resume_json(&f, &mut read, &admission, None)?;
    assert!(
        without["working_state"]["value"]["changed"].is_null(),
        "resume invented a comparison the caller never asked for: {without}"
    );
    read.close()?;
    store.close()?;
    drop(lease);
    Ok(())
}
