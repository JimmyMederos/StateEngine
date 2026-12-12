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

    let ok_bin = f.home.join("fake-harness");
    std::fs::write(&ok_bin, b"#!/bin/sh\nexit 0\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ok_bin, std::fs::Permissions::from_mode(0o755))?;
    }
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
                }),
                expected: Expected::Absent,
            },
            EventBody::SessionPrepared {
                session: child_session.clone(),
                agent: worker_id.clone(),
                provider: Provider::Codex,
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
