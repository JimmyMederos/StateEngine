//! Focused CLI diagnostics and UX polish tests:
//! single-project fallback outside repo, `assignment write --help`,
//! `resume --preview` exit 0, `doctor` configured harness checks,
//! friendly names in `resume` next-commands, and automated finished-notice sender labeling.
#![allow(
    dead_code,
    reason = "The shared real native fixture supports several public API consumers."
)]
use se_core::{
    commit::Cx,
    dispatch::{CallFacts, Kernel},
    ops::delegate::{CaptureOutcome, CompletionNoticeInput, completion_notice_batch},
};
use se_store::*;
use se_types::{AgentId, HumanId, Named, ProjectId};
use std::{
    path::Path,
    process::{Command, Output},
};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;

fn open_existing(
    f: &Fixture,
) -> Result<(SqliteDirect, std::sync::Arc<Lease>), Box<dyn std::error::Error>> {
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let store_id = reader.info()?.id;
    drop(reader);
    let lease = Lease::acquire(
        &f.options.state_directory,
        LeaseMode::DirectClient,
        Some(store_id),
    )?;
    let store = present(SqliteFactory::open_direct(&f.options, &*lease)?)?;
    Ok((store, lease))
}

fn se_cmd(home: &Path, cwd: &Path, args: &[&str]) -> std::io::Result<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_se"));
    command.arg("--home").arg(home).current_dir(cwd).args(args);
    for name in [
        "SE_HOME",
        "SE_PROJECT",
        "SE_CONFIG",
        "SE_LOG",
        "SE_SESSION",
        "CLAUDECODE",
        "CODEX_THREAD_ID",
        "CODEX_CI",
    ] {
        command.env_remove(name);
    }
    command.output()
}

#[test]
fn single_registered_project_defaults_when_run_outside_repo() -> Check {
    se_proc::initialize_file_creation_owner()?;
    let f = Fixture::new()?;
    let repo = f.home.join("solo-repo");
    let outside = f.home.join("outside-dir");
    std::fs::create_dir(&repo)?;
    std::fs::create_dir(&outside)?;

    let init = se_cmd(
        &f.options.state_directory,
        &repo,
        &["--json", "init", "--name", "solo"],
    )?;
    assert!(
        init.status.success(),
        "init refused: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Running a project-scoped command outside any repo with one project registered selects it.
    let history = se_cmd(&f.options.state_directory, &outside, &["--json", "history"])?;
    assert!(
        history.status.success(),
        "single-project fallback failed outside repo: stdout={} stderr={}",
        String::from_utf8_lossy(&history.stdout),
        String::from_utf8_lossy(&history.stderr)
    );
    Ok(())
}

#[test]
fn assignment_write_help_documents_all_options() -> Check {
    let output = Command::new(env!("CARGO_BIN_EXE_se"))
        .args(["assignment", "write", "--help"])
        .output()?;
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "Assignment action: open, accept, block, hand-back, or done",
        "Agent name or ID assigned to the work",
        "Existing assignment ID",
        "Assignment description or transition note",
    ] {
        assert!(
            stdout.contains(expected),
            "missing help copy `{expected}`:\n{stdout}"
        );
    }
    Ok(())
}

#[test]
fn doctor_checks_configured_harnesses_and_reports_pass_and_fail() -> Check {
    se_proc::initialize_file_creation_owner()?;
    let f = Fixture::new()?;
    let repo = f.home.join("doc-repo");
    std::fs::create_dir(&repo)?;
    let init = se_cmd(&f.options.state_directory, &repo, &["--json", "init"])?;
    assert!(init.status.success());

    #[cfg(windows)]
    let ok_bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_se"));
    #[cfg(not(windows))]
    let ok_bin = {
        let path = f.home.join("fake-harness");
        std::fs::write(&path, b"#!/bin/sh\nexit 0\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
        }
        path
    };
    let config_path = f.options.state_directory.join("config.toml");
    let mut config = std::fs::read_to_string(&config_path).unwrap_or_default();
    config.push_str(&format!(
        "\n[harnesses.good-acp]\ndriver = \"acp-stdio\"\ncommand = {:?}\narguments = [\"acp\"]\n\n[harnesses.good-acp.permissions.default]\nmode = \"\"\n\n[harnesses.broken-acp]\ndriver = \"acp-stdio\"\ncommand = \"definitely-nonexistent-harness-binary-xyz\"\narguments = [\"acp\"]\n\n[harnesses.broken-acp.permissions.default]\nmode = \"\"\n",
        ok_bin.display().to_string()
    ));
    std::fs::write(&config_path, config)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let out = se_cmd(&f.options.state_directory, &repo, &["--json", "doctor"])?;
    let body: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let checks = body["checks"].as_array().ok_or("doctor checks missing")?;
    let good = checks
        .iter()
        .find(|c| c["id"] == "harness.good-acp")
        .ok_or_else(|| format!("missing harness.good-acp check: {body}"))?;
    assert_eq!(good["state"], "ok", "{good}");
    let broken = checks
        .iter()
        .find(|c| c["id"] == "harness.broken-acp")
        .ok_or_else(|| format!("missing harness.broken-acp check: {body}"))?;
    assert_eq!(broken["state"], "failed", "{broken}");
    Ok(())
}

#[test]
fn resume_preview_exits_zero_and_uses_friendly_names_in_continue_command() -> Check {
    se_proc::initialize_file_creation_owner()?;
    let f = Fixture::new()?;
    let repo = f.home.join("preview-repo");
    std::fs::create_dir(&repo)?;
    let init = se_cmd(
        &f.options.state_directory,
        &repo,
        &["--json", "init", "--name", "demo"],
    )?;
    assert!(init.status.success());
    let init_json: serde_json::Value = serde_json::from_slice(&init.stdout)?;
    let project_id: ProjectId = init_json["project"]["id"]
        .as_str()
        .ok_or("project id")?
        .parse()?;
    let agent_id: AgentId = init_json["agent"]["id"]
        .as_str()
        .ok_or("agent id")?
        .parse()?;
    let owner_id: HumanId = init_json["owner"]["human_id"]
        .as_str()
        .ok_or("owner id")?
        .parse()?;

    let (mut store, lease) = open_existing(&f)?;
    let info = store.info()?;
    for index in 0..8u64 {
        let mut batch = f.send(
            Actor::Human(owner_id.clone()),
            Actor::Agent(agent_id.clone()),
            message()?,
            &format!("long unread message {index}: {}", "x".repeat(400)),
            &format!("preview-msg-{index}"),
        )?;
        batch.expected_incarnation = info.incarnation;
        batch.admission.actor = Actor::Human(owner_id.clone());
        batch.admission.scope = Scope::Project(project_id.clone());
        for ev in &mut batch.events {
            ev.header.actor = Actor::Human(owner_id.clone());
            ev.header.scope = Scope::Project(project_id.clone());
            ev.header.origin = info.id.clone();
        }
        store.append(batch, &*lease)?;
    }
    store.close()?;
    drop(lease);

    let out = se_cmd(
        &f.options.state_directory,
        &repo,
        &["resume", "--preview", "main", "--budget", "3200"],
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "resume --preview should exit 0 when healthy preview prints cleanly; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let continue_line = stdout
        .lines()
        .find(|line| line.starts_with("Continue:"))
        .ok_or("missing Continue line")?;
    assert!(
        !continue_line.contains(agent_id.as_str()),
        "Continue line printed opaque agent ID: {continue_line}"
    );
    assert!(
        !continue_line.contains(project_id.as_str()),
        "Continue line printed opaque project ID: {continue_line}"
    );
    assert!(
        continue_line.contains("--project demo") && continue_line.contains("--preview main"),
        "Continue line did not use friendly names: {continue_line}"
    );
    Ok(())
}

fn register_finished_worker(
    f: &Fixture,
    store: &mut SqliteDirect,
    lease: &Lease,
    admission: &Admission,
    owner_id: &HumanId,
) -> Result<(AgentId, se_types::SessionId), Box<dyn std::error::Error>> {
    let info = store.info()?;
    let worker_id = agent()?;
    let child_session = se_types::SessionId::from_parts(9, [9; 10])?;
    let mut reg_batch = f.batch(
        admission.clone(),
        Some(request("register-tmp-worker")?),
        vec![
            EventBody::PrincipalRegistered {
                principal: Actor::Agent(worker_id.clone()),
                kind: PrincipalKind::Agent,
                owner: owner_id.clone(),
                created_by: Some(Actor::Human(owner_id.clone())),
                name: "tmp-review-12345678".into(),
                role: "reviewer".into(),
                ephemeral: Some(EphemeralSpec {
                    one_shot: true,
                    ttl_seconds: 300,
                    idle_ttl: false,
                    worktree: None,
                }),
                expected: Expected::Absent,
            },
            EventBody::SessionPrepared {
                session: child_session.clone(),
                agent: worker_id.clone(),
                provider: Provider::Codex,
                harness: se_store::SessionHarness::Recorded(None),
                surface: None,
                native_ref: "thread-1".into(),
                consent: Consent::Suppressed,
                generation: 1,
                expected: Expected::Absent,
            },
            EventBody::SessionActivated {
                session: child_session.clone(),
                expected: revision(1)?,
                incumbent: None,
                process: None,
                containment: ContainmentFact::NotLaunched,
                witnesses: Vec::new(),
            },
            EventBody::SessionEnded {
                session: child_session.clone(),
                expected: revision(2)?,
                reason: InputText::Inline("completed".into()),
                final_turn: None,
                final_cursor: None,
            },
        ],
    )?;
    reg_batch.expected_incarnation = info.incarnation;
    for ev in &mut reg_batch.events {
        ev.header.origin = info.id.clone();
    }
    store.append(reg_batch, lease)?;
    Ok((worker_id, child_session))
}

fn seed_finished_worker_notice(f: &Fixture, project_id: &ProjectId, owner_id: &HumanId) -> Check {
    let (mut store, lease) = open_existing(f)?;
    let info = store.info()?;
    let admission = Admission {
        actor: Actor::Human(owner_id.clone()),
        scope: Scope::Project(project_id.clone()),
        session: None,
        generation: info.incarnation,
    };
    let (worker_id, child_session) =
        register_finished_worker(f, &mut store, &lease, &admission, owner_id)?;
    let read_scope = se_core::admission::read_scope(&admission);
    let kernel = Kernel::new(CallFacts {
        event: event()?,
        message: message()?,
        agent: agent()?,
        profile_event: event()?,
        notification_event: event()?,
        notification_message: message()?,
        occurred_at_us: 1_700_000_000_000_000,
        door: Door::Host,
    })?;
    let batch = {
        let mut snap = store.snapshot(read_scope)?;
        let mut cx = Cx {
            read: &mut snap,
            admission: &admission,
        };
        let (batch, _) = completion_notice_batch(
            &kernel,
            CompletionNoticeInput {
                agent: Named {
                    id: worker_id,
                    name: "tmp-review-12345678".into(),
                },
                owner: owner_id.clone(),
                created_by: Some(Actor::Human(owner_id.clone())),
                child_session,
                provider: Some(se_store::Provider::Codex),
                model: Some("gpt-5".into()),
                outcome: "completed".into(),
                capture: CaptureOutcome::Disabled,
                reason: RetirementReason::Completed,
                worktree: None,
            },
            &mut cx,
        )?;
        snap.close()?;
        batch
    };
    store.append(batch, &*lease)?;
    store.close()?;
    drop(lease);
    Ok(())
}

#[test]
fn automated_finished_notice_labels_finishing_agent_instead_of_owner_to_owner() -> Check {
    se_proc::initialize_file_creation_owner()?;
    let f = Fixture::new()?;
    let repo = f.home.join("notice-repo");
    std::fs::create_dir(&repo)?;
    let init = se_cmd(
        &f.options.state_directory,
        &repo,
        &["--json", "init", "--name", "notices"],
    )?;
    assert!(init.status.success());
    let init_json: serde_json::Value = serde_json::from_slice(&init.stdout)?;
    let project_id: ProjectId = init_json["project"]["id"]
        .as_str()
        .ok_or("project id")?
        .parse()?;
    let owner_id: HumanId = init_json["owner"]["human_id"]
        .as_str()
        .ok_or("owner id")?
        .parse()?;

    seed_finished_worker_notice(&f, &project_id, &owner_id)?;

    let out = se_cmd(
        &f.options.state_directory,
        &repo,
        &["--json", "--project", project_id.as_str(), "msg", "list"],
    )?;
    assert!(
        out.status.success(),
        "msg list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let page: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let items = page["items"].as_array().ok_or("items array")?;
    let notice = items
        .iter()
        .find(|row| {
            row["body"]["text"]
                .as_str()
                .is_some_and(|text| text.starts_with("[StateEngine automated notice]"))
        })
        .ok_or("automated notice missing from inbox")?;
    assert_eq!(notice["from"]["kind"], "system", "{notice}");
    assert_eq!(notice["from"]["name"], "tmp-review-12345678", "{notice}");
    assert_ne!(notice["from"]["name"], notice["to"]["name"], "{notice}");
    Ok(())
}

fn commit_assignment(
    store: &mut SqliteDirect,
    lease: &Lease,
    scope: &ReadScope,
    input: se_core::ops::AssignmentWrite,
) -> Result<(se_core::ops::AssignmentWriteOutput, CommitReceipt), Box<dyn std::error::Error>> {
    let kernel = Kernel::new(CallFacts {
        event: event()?,
        message: message()?,
        agent: agent()?,
        profile_event: event()?,
        notification_event: event()?,
        notification_message: message()?,
        occurred_at_us: 1_700_000_000_000_000,
        door: Door::Cli,
    })?;
    let mut read = store.snapshot(scope.clone())?;
    let step = se_core::ops::assignment::write(
        &kernel,
        input,
        &mut Cx {
            read: &mut read,
            admission: &scope.admission,
        },
    )?;
    read.close()?;
    let se_core::commit::OpStep::Commit { batch, then } = step else {
        return Err("expected assignment commit step".into());
    };
    let receipt = store.append(batch, lease)?;
    let se_core::ports::Then::Assignment(then) = then else {
        return Err("expected assignment continuation".into());
    };
    let mut read = store.snapshot(scope.clone())?;
    let out = se_core::ops::assignment::committed(
        then,
        receipt.clone(),
        &mut Cx {
            read: &mut read,
            admission: &scope.admission,
        },
    )?;
    read.close()?;
    let se_core::ops::AnyOutput::AssignmentWrite(out) = out else {
        return Err("expected AssignmentWrite output".into());
    };
    Ok((out.value, receipt))
}

fn write_input(
    action: se_core::ops::AssignmentAction,
    assignment: Option<se_types::EventId>,
    assignee: Option<String>,
    body: &str,
    key: &str,
) -> Result<se_core::ops::AssignmentWrite, Box<dyn std::error::Error>> {
    Ok(se_core::ops::AssignmentWrite {
        action,
        assignment,
        assignee,
        body: body.into(),
        idempotency_key: se_types::IdempotencyKey::new(key)?,
    })
}

fn activate_seat(
    f: &Fixture,
    store: &mut SqliteDirect,
    lease: &Lease,
    who: &AgentId,
    tag: &str,
) -> Result<ReadScope, Box<dyn std::error::Error>> {
    let ses = se_types::SessionId::from_parts(1_700_000_000_000 + serial(), [2; 10])?;
    store.append(
        f.batch(
            f.owner_project(),
            Some(request(tag)?),
            vec![
                EventBody::SessionPrepared {
                    session: ses.clone(),
                    agent: who.clone(),
                    provider: Provider::Claude,
                    harness: se_store::SessionHarness::Recorded(None),
                    surface: None,
                    native_ref: format!("thread-{tag}"),
                    consent: Consent::Suppressed,
                    generation: 1,
                    expected: Expected::Absent,
                },
                EventBody::SessionActivated {
                    session: ses.clone(),
                    expected: revision(1)?,
                    incumbent: None,
                    process: None,
                    containment: ContainmentFact::NotLaunched,
                    witnesses: Vec::new(),
                },
            ],
        )?,
        lease,
    )?;
    let mut scope = f.self_scope(who);
    scope.admission.session = Some(ses);
    Ok(scope)
}

fn agent_unread(
    f: &Fixture,
    store: &SqliteDirect,
    who: &AgentId,
) -> Result<u64, Box<dyn std::error::Error>> {
    let mut snap = store.snapshot(f.self_scope(who))?;
    let count = snap.message_count(query(Some(Actor::Agent(who.clone())), true))?;
    snap.close()?;
    Ok(count)
}

fn woke_agent(receipt: &CommitReceipt, who: &AgentId) -> bool {
    receipt
        .wakes
        .iter()
        .any(|w| w.principal == Actor::Agent(who.clone()))
}

#[test]
fn default_init_config_omits_providers_grapt() -> Check {
    se_proc::initialize_file_creation_owner()?;
    let f = Fixture::new()?;
    let repo = f.home.join("grapt-omit-repo");
    std::fs::create_dir(&repo)?;
    let init = se_cmd(
        &f.options.state_directory,
        &repo,
        &["--json", "init", "--name", "clean"],
    )?;
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let config = std::fs::read_to_string(f.options.state_directory.join("config.toml"))?;
    assert!(
        !config.contains("[providers.grapt]"),
        "unexpected [providers.grapt] in:\n{config}"
    );
    Ok(())
}

#[test]
fn assignment_self_transition_under_agent_captain_does_not_echo_sender() -> Check {
    use se_core::ops::AssignmentAction as Act;
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let scope_a = activate_seat(&f, &mut store, &lease, &f.a, "seat-a")?;
    let scope_b = activate_seat(&f, &mut store, &lease, &f.b, "seat-b")?;
    store.append(
        f.batch(
            f.owner_project(),
            Some(request("cap-agent")?),
            vec![EventBody::ProjectCaptainChanged {
                project: f.project.clone(),
                captain: Some(Actor::Agent(f.a.clone())),
                expected: Expected::Absent,
            }],
        )?,
        lease.as_ref(),
    )?;
    let (opened, r_open) = commit_assignment(
        &mut store,
        &lease,
        &scope_a,
        write_input(
            Act::Open,
            None,
            Some(f.b.to_string()),
            "Implement task",
            "open-1",
        )?,
    )?;
    assert!(woke_agent(&r_open, &f.b));
    let (_, r_acc) = commit_assignment(
        &mut store,
        &lease,
        &scope_b,
        write_input(
            Act::Accept,
            Some(opened.assignment.clone()),
            None,
            "Accepted",
            "accept-1",
        )?,
    )?;
    assert!(!woke_agent(&r_acc, &f.b) && woke_agent(&r_acc, &f.a));
    let (_, r_done) = commit_assignment(
        &mut store,
        &lease,
        &scope_b,
        write_input(
            Act::Done,
            Some(opened.assignment),
            None,
            "Finished task",
            "done-1",
        )?,
    )?;
    assert!(!woke_agent(&r_done, &f.b) && woke_agent(&r_done, &f.a));
    assert_eq!(agent_unread(&f, &store, &f.b)?, 1);
    assert_eq!(agent_unread(&f, &store, &f.a)?, 2);

    // Agent captain closes f.b's assignment: f.b gets notified, captain gets no self-echo.
    let (opened2, _) = commit_assignment(
        &mut store,
        &lease,
        &scope_a,
        write_input(
            Act::Open,
            None,
            Some(f.b.to_string()),
            "Second task",
            "open-2",
        )?,
    )?;
    let (_, r_cap) = commit_assignment(
        &mut store,
        &lease,
        &scope_a,
        write_input(
            Act::Done,
            Some(opened2.assignment),
            None,
            "Closed by captain",
            "done-2",
        )?,
    )?;
    assert!(!woke_agent(&r_cap, &f.a) && woke_agent(&r_cap, &f.b));
    store.close()?;
    Ok(())
}

#[test]
fn assignment_self_transition_under_human_captain_does_not_echo_sender() -> Check {
    use se_core::ops::AssignmentAction as Act;
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let scope_b = activate_seat(&f, &mut store, &lease, &f.b, "seat-b")?;
    store.append(
        f.batch(
            f.owner_project(),
            Some(request("cap-owner")?),
            vec![
                EventBody::PrincipalRegistered {
                    principal: Actor::Human(f.owner.clone()),
                    kind: PrincipalKind::Human,
                    owner: f.owner.clone(),
                    created_by: None,
                    name: "owner".into(),
                    role: "owner".into(),
                    ephemeral: None,
                    expected: Expected::Absent,
                },
                EventBody::ProjectCaptainChanged {
                    project: f.project.clone(),
                    captain: Some(Actor::Human(f.owner.clone())),
                    expected: Expected::Absent,
                },
            ],
        )?,
        lease.as_ref(),
    )?;
    let (opened, _) = commit_assignment(
        &mut store,
        &lease,
        &f.scoped(Visibility::Owner),
        write_input(
            Act::Open,
            None,
            Some(f.b.to_string()),
            "Owner task",
            "open-3",
        )?,
    )?;
    assert_eq!(agent_unread(&f, &store, &f.b)?, 1);
    let (_, r_done) = commit_assignment(
        &mut store,
        &lease,
        &scope_b,
        write_input(
            Act::Done,
            Some(opened.assignment),
            None,
            "Reported to owner",
            "done-3",
        )?,
    )?;
    assert!(!woke_agent(&r_done, &f.b));
    assert_eq!(agent_unread(&f, &store, &f.b)?, 1);
    let mut o_read = store.snapshot(f.scoped(Visibility::Owner))?;
    assert_eq!(
        o_read.message_count(query(Some(Actor::Human(f.owner.clone())), true))?,
        1
    );
    o_read.close()?;
    store.close()?;
    Ok(())
}

fn list_assignment_ids(
    home: &Path,
    repo: &Path,
    project: &ProjectId,
    extra: &[&str],
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let mut args = vec![
        "--json",
        "--project",
        project.as_str(),
        "assignment",
        "list",
    ];
    args.extend_from_slice(extra);
    let out = se_cmd(home, repo, &args)?;
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let page: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let items = page["items"].as_array().ok_or("items")?;
    Ok(items
        .iter()
        .filter_map(|row| {
            Some((
                row["id"].as_str()?.to_owned(),
                row["state"].as_str()?.to_owned(),
            ))
        })
        .collect())
}

fn closed_count_for_agent(
    store: &SqliteDirect,
    project: &ProjectId,
    who: &AgentId,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut snap = store.snapshot(ReadScope {
        admission: Admission {
            scope: Scope::Project(project.clone()),
            actor: Actor::Agent(who.clone()),
            session: None,
            generation: store.info()?.incarnation,
        },
        visibility: Visibility::SelfOnly(who.clone()),
    })?;
    let page = snap.assignments(
        se_store::assignment::AssignmentListFilter::Closed,
        budget(20, 65536, None)?,
    )?;
    snap.close()?;
    Ok(page.items().len())
}

fn seed_mixed_assignments(
    home: &Path,
    repo: &Path,
    project: &ProjectId,
) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    assert!(
        se_cmd(
            home,
            repo,
            &[
                "--json",
                "--project",
                project.as_str(),
                "captain",
                "set",
                "me"
            ]
        )?
        .status
        .success()
    );
    let open = |body: &str| -> Result<String, Box<dyn std::error::Error>> {
        let out = se_cmd(
            home,
            repo,
            &[
                "--json",
                "--project",
                project.as_str(),
                "assignment",
                "write",
                "--action",
                "open",
                "--assignee",
                "alpha",
                "--body",
                body,
            ],
        )?;
        assert!(out.status.success());
        Ok(
            serde_json::from_slice::<serde_json::Value>(&out.stdout)?["assignment"]
                .as_str()
                .ok_or("id")?
                .into(),
        )
    };
    let (done_id, hb_id, open_id) = (
        open("Task done")?,
        open("Task handed back")?,
        open("Task open")?,
    );
    for (action, id, body) in [
        ("done", &done_id, "Completed"),
        ("hand-back", &hb_id, "Returned"),
    ] {
        let out = se_cmd(
            home,
            repo,
            &[
                "--json",
                "--project",
                project.as_str(),
                "assignment",
                "write",
                "--action",
                action,
                "--assignment",
                id,
                "--body",
                body,
            ],
        )?;
        assert!(out.status.success());
    }
    Ok((done_id, hb_id, open_id))
}

#[test]
fn assignment_list_filters_closed_and_enforces_visibility() -> Check {
    se_proc::initialize_file_creation_owner()?;
    let help = Command::new(env!("CARGO_BIN_EXE_se"))
        .args(["assignment", "list", "--help"])
        .output()?;
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_text.contains("--all") && help_text.contains("--status"),
        "{help_text}"
    );

    let f = Fixture::new()?;
    let repo = f.home.join("assign-list-repo");
    std::fs::create_dir(&repo)?;
    let init = se_cmd(
        &f.options.state_directory,
        &repo,
        &["--json", "init", "--name", "alist"],
    )?;
    assert!(init.status.success());
    let project: ProjectId = serde_json::from_slice::<serde_json::Value>(&init.stdout)?["project"]
        ["id"]
        .as_str()
        .ok_or("project")?
        .parse()?;
    let add = |name: &str| -> Result<AgentId, Box<dyn std::error::Error>> {
        let out = se_cmd(
            &f.options.state_directory,
            &repo,
            &[
                "--json",
                "--project",
                project.as_str(),
                "agent",
                "add",
                name,
            ],
        )?;
        assert!(out.status.success());
        Ok(
            serde_json::from_slice::<serde_json::Value>(&out.stdout)?["agent"]["id"]
                .as_str()
                .ok_or(name)?
                .parse()?,
        )
    };
    let (alpha_id, beta_id) = (add("alpha")?, add("beta")?);

    for (extra, expected) in [
        (&[][..], "No open assignments."),
        (&["--status", "closed"][..], "No closed assignments."),
        (&["--all"][..], "No assignments."),
    ] {
        let mut args = vec!["--project", project.as_str(), "assignment", "list"];
        args.extend_from_slice(extra);
        let out = se_cmd(&f.options.state_directory, &repo, &args)?;
        assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(expected));
    }

    let (done_id, hb_id, open_id) =
        seed_mixed_assignments(&f.options.state_directory, &repo, &project)?;
    let home = &f.options.state_directory;
    assert_eq!(
        list_assignment_ids(home, &repo, &project, &[])?,
        vec![(open_id, "open".into())]
    );
    assert_eq!(
        list_assignment_ids(home, &repo, &project, &["--status", "closed"])?,
        vec![(done_id, "done".into()), (hb_id, "handed_back".into())]
    );
    assert_eq!(
        list_assignment_ids(home, &repo, &project, &["--all"])?.len(),
        3
    );
    assert_eq!(
        list_assignment_ids(home, &repo, &project, &["--status", "all"])?.len(),
        3
    );

    // Newly appointed captain beta must not see alpha's previously closed assignments.
    assert!(
        se_cmd(
            home,
            &repo,
            &[
                "--json",
                "--project",
                project.as_str(),
                "captain",
                "set",
                "beta"
            ]
        )?
        .status
        .success()
    );
    let (store, lease) = open_existing(&f)?;
    assert_eq!(closed_count_for_agent(&store, &project, &beta_id)?, 0);
    assert_eq!(closed_count_for_agent(&store, &project, &alpha_id)?, 2);
    store.close()?;
    drop(lease);
    Ok(())
}

#[test]
fn msg_inbox_and_list_preserve_home_in_full_read_hints() -> Check {
    se_proc::initialize_file_creation_owner()?;
    let f = Fixture::new()?;
    let repo = f.home.join("hint-repo");
    std::fs::create_dir(&repo)?;
    let init = se_cmd(
        &f.options.state_directory,
        &repo,
        &["--json", "init", "--name", "hints"],
    )?;
    assert!(init.status.success());
    let project_id: String = serde_json::from_slice::<serde_json::Value>(&init.stdout)?["project"]
        ["id"]
        .as_str()
        .ok_or("project id")?
        .into();
    let long_body = "x".repeat(800);
    let sent = se_cmd(
        &f.options.state_directory,
        &repo,
        &[
            "--json",
            "--project",
            &project_id,
            "msg",
            "send",
            "owner",
            &long_body,
            "--kind",
            "note",
        ],
    )?;
    assert!(
        sent.status.success(),
        "send: {}",
        String::from_utf8_lossy(&sent.stderr)
    );

    let home_str = f.options.state_directory.display().to_string();
    for sub in ["list", "inbox"] {
        let out = se_cmd(
            &f.options.state_directory,
            &repo,
            &["--project", &project_id, "msg", sub],
        )?;
        assert!(
            out.status.success(),
            "msg {sub}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        let hint = text
            .lines()
            .find(|line| line.contains("Body preview; read the full message:"))
            .ok_or_else(|| format!("missing full-read hint in msg {sub}:\n{text}"))?;
        assert!(
            hint.contains("--home") && hint.contains(&home_str),
            "msg {sub} hint dropped --home ({home_str}): {hint}"
        );
    }
    Ok(())
}
