//! Real-binary regression tests for assignments, custom `--home` hints, `working-state get`, and `resume --preview`:
//! - Opening and closing assignments with explicit `--assignee` when no captain is set
//! - Preserving custom `--home` in `se init` delegation hints and `se status` setup hints
//! - `se working-state get [agent]` / `--agent AGENT` subcommand parity
//! - `se resume --preview` unread headline vs unread section consistency
use se_core::{
    commit::Cx,
    dispatch::{CallFacts, Kernel},
    ops::{AssignmentAction, AssignmentWrite},
};
use se_store::{
    Actor, Admission, Door, ReadScope, ReadStore, Scope, Snapshot, SqliteFactory, StoreFactory,
    StoreOptions, Visibility,
};
use se_types::{AgentId, EventId, IdempotencyKey, MessageId, ProjectId};
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

type Check = Result<(), Box<dyn std::error::Error>>;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("se-cli-reg-{tag}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { root })
    }

    fn dir(&self, name: &str) -> Result<PathBuf, std::io::Error> {
        let path = self.root.join(name);
        std::fs::create_dir_all(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(path)
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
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

fn json_ok(out: &Output, label: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    if !out.status.success() {
        return Err(format!(
            "{label} failed ({:?}): stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn init_project(
    home: &Path,
    repo: &Path,
    name: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let init = se_cmd(home, repo, &["--json", "init", "--name", name])?;
    let body = json_ok(&init, "se init")?;
    let project_id = body["project"]["id"]
        .as_str()
        .ok_or("missing project id in init output")?
        .to_owned();
    let agent_id = body["agent"]["id"]
        .as_str()
        .ok_or("missing agent id in init output")?
        .to_owned();
    Ok((project_id, agent_id))
}

fn assert_non_owner_agent_open_refused(home: &Path, project_id: &str, agent_id: &str) -> Check {
    let options = StoreOptions {
        state_directory: home.to_path_buf(),
        busy_timeout: Duration::from_secs(2),
    };
    let se_types::Read::Present { value: reader } = SqliteFactory::open_reader(&options)? else {
        return Err("expected present store reader".into());
    };
    let agent = AgentId::try_from(agent_id.to_owned())?;
    let admission = Admission {
        scope: Scope::Project(ProjectId::try_from(project_id.to_owned())?),
        actor: Actor::Agent(agent.clone()),
        session: None,
        generation: 1,
    };
    let scope = ReadScope {
        admission: admission.clone(),
        visibility: Visibility::SelfOnly(agent),
    };
    let mut snap = reader.snapshot(scope)?;
    let mut cx = Cx {
        admission: &admission,
        read: &mut snap,
    };
    let kernel = Kernel::new(CallFacts {
        event: EventId::from_parts(1_700_000_000_001, [1; 10])?,
        message: MessageId::from_parts(1_700_000_000_002, [2; 10])?,
        agent: AgentId::from_parts(1_700_000_000_003, [3; 10])?,
        profile_event: EventId::from_parts(1_700_000_000_004, [4; 10])?,
        notification_event: EventId::from_parts(1_700_000_000_005, [5; 10])?,
        notification_message: MessageId::from_parts(1_700_000_000_006, [6; 10])?,
        occurred_at_us: 1_700_000_000_000_000,
        door: Door::Cli,
    })?;
    let denied = se_core::ops::assignment::write(
        &kernel,
        AssignmentWrite {
            action: AssignmentAction::Open,
            assignment: None,
            assignee: Some(agent_id.to_owned()),
            body: "Unauthorized agent open".into(),
            idempotency_key: IdempotencyKey::new("agent-open-without-captain-denied")?,
        },
        &mut cx,
    );
    assert!(
        denied.is_err(),
        "non-owner agent must still be refused when opening an assignment without a captain"
    );
    snap.close()?;
    Ok(())
}

fn send_msg(home: &Path, repo: &Path, project_id: &str, to: &str, body: &str, kind: &str) -> Check {
    json_ok(
        &se_cmd(
            home,
            repo,
            &[
                "--json",
                "--project",
                project_id,
                "msg",
                "send",
                to,
                body,
                "--kind",
                kind,
            ],
        )?,
        &format!("msg send {to}"),
    )?;
    Ok(())
}

#[test]
fn assignment_open_and_close_with_explicit_assignee_needs_no_captain() -> Check {
    let ws = TempWorkspace::new("assign-no-cap")?;
    let home = ws.dir("home")?;
    let repo = ws.dir("repo")?;
    let (project_id, agent_id) = init_project(&home, &repo, "no-captain")?;

    let captain = json_ok(
        &se_cmd(
            &home,
            &repo,
            &["--json", "--project", &project_id, "captain", "show"],
        )?,
        "captain show",
    )?;
    assert!(
        captain["captain"].is_null(),
        "fresh project unexpectedly has a captain: {captain}"
    );

    let opened = json_ok(
        &se_cmd(
            &home,
            &repo,
            &[
                "--json",
                "--project",
                &project_id,
                "assignment",
                "write",
                "--action",
                "open",
                "--assignee",
                "main",
                "--body",
                "Fix the issue without setting a captain",
            ],
        )?,
        "assignment open without captain",
    )?;
    assert_eq!(opened["state"].as_str(), Some("open"));
    let assignment_id = opened["assignment"]
        .as_str()
        .ok_or("missing assignment id")?
        .to_owned();

    let listed = json_ok(
        &se_cmd(
            &home,
            &repo,
            &["--json", "--project", &project_id, "assignment", "list"],
        )?,
        "assignment list",
    )?;
    let items = listed["items"].as_array().ok_or("assignment list items")?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"].as_str(), Some(assignment_id.as_str()));

    assert_non_owner_agent_open_refused(&home, &project_id, &agent_id)?;

    let closed = json_ok(
        &se_cmd(
            &home,
            &repo,
            &[
                "--json",
                "--project",
                &project_id,
                "assignment",
                "write",
                "--action",
                "done",
                "--assignment",
                &assignment_id,
                "--body",
                "Completed without captain",
            ],
        )?,
        "assignment done without captain",
    )?;
    assert_eq!(closed["state"].as_str(), Some("done"));
    Ok(())
}

#[test]
fn init_delegation_hint_and_status_setup_hints_include_custom_home() -> Check {
    let ws = TempWorkspace::new("custom-home-hints")?;
    let home = ws.root.join("custom home");
    let repo = ws.dir("repo")?;
    let expected_home_word = se_core::ops::AgentCommand::quoted_word(&home.display().to_string())
        .ok_or("home should be shell-quotable")?;
    let expected_flag = format!("--home {expected_home_word}");

    let status = se_cmd(&home, &repo, &["status"])?;
    assert!(
        status.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_text = String::from_utf8_lossy(&status.stdout);
    let start_line = status_text
        .lines()
        .find(|line| line.contains("Start:"))
        .ok_or_else(|| format!("missing Start line in status:\n{status_text}"))?;
    assert!(
        start_line.contains(&expected_flag) && start_line.contains("init"),
        "status Start hint dropped --home ({expected_flag}): {start_line}"
    );

    let init = se_cmd(&home, &repo, &["init", "--name", "hint-proj"])?;
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_text = String::from_utf8_lossy(&init.stdout);
    let delegation_line = init_text
        .lines()
        .find(|line| line.contains("delegate temporary agents"))
        .ok_or_else(|| format!("missing delegation hint in init output:\n{init_text}"))?;
    assert!(
        delegation_line.contains(&expected_flag)
            && delegation_line.contains("config set agent.main.can-create true"),
        "init delegation hint dropped --home ({expected_flag}): {delegation_line}"
    );
    Ok(())
}

#[test]
fn working_state_get_subcommand_reads_saved_notes() -> Check {
    let ws = TempWorkspace::new("working-state-get")?;
    let home = ws.dir("home")?;
    let repo = ws.dir("repo")?;
    let (project_id, _) = init_project(&home, &repo, "ws-get")?;

    let saved = se_cmd(
        &home,
        &repo,
        &[
            "--json",
            "--project",
            &project_id,
            "working-state",
            "set",
            "Saved working notes for regression test",
            "--expect",
            "absent",
            "--agent",
            "main",
        ],
    )?;
    json_ok(&saved, "working-state set")?;

    for args in [
        &[
            "--project",
            project_id.as_str(),
            "working-state",
            "get",
            "main",
        ][..],
        &[
            "--project",
            project_id.as_str(),
            "working-state",
            "get",
            "--agent",
            "main",
        ][..],
        &[
            "--project",
            project_id.as_str(),
            "working-state",
            "--agent",
            "main",
        ][..],
    ] {
        let out = se_cmd(&home, &repo, args)?;
        assert!(
            out.status.success(),
            "command {args:?} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("Saved working notes for regression test"),
            "command {args:?} missing saved working state:\n{text}"
        );
    }

    let get_help = se_cmd(&home, &repo, &["working-state", "get", "--help"])?;
    assert!(get_help.status.success());
    let help_text = String::from_utf8_lossy(&get_help.stdout);
    assert!(
        help_text.contains("[agent]") && help_text.contains("--agent"),
        "working-state get --help missing agent docs:\n{help_text}"
    );
    Ok(())
}

#[test]
fn resume_preview_unread_headline_and_section_always_agree() -> Check {
    let ws = TempWorkspace::new("resume-preview-unread")?;
    let home = ws.dir("home")?;
    let repo = ws.dir("repo")?;
    let (project_id, _) = init_project(&home, &repo, "resume-unread")?;

    // Owner has 1 unread message while `main` has 0 unread messages.
    send_msg(
        &home,
        &repo,
        &project_id,
        "owner",
        "Unread for owner only",
        "note",
    )?;

    let preview_plain = se_cmd(
        &home,
        &repo,
        &["--project", &project_id, "resume", "--preview", "main"],
    )?;
    assert!(
        preview_plain.status.success(),
        "resume --preview failed: {}",
        String::from_utf8_lossy(&preview_plain.stderr)
    );
    let text = String::from_utf8_lossy(&preview_plain.stdout);
    assert!(
        text.contains("0 unread messages.") && !text.contains("1 unread message"),
        "headline contradicted empty unread section:\n{text}"
    );
    assert!(
        text.contains("No unread messages in this snapshot."),
        "expected empty unread section:\n{text}"
    );

    let preview_json = json_ok(
        &se_cmd(
            &home,
            &repo,
            &[
                "--json",
                "--project",
                &project_id,
                "resume",
                "--preview",
                "main",
            ],
        )?,
        "resume --preview --json (0 unread for main)",
    )?;
    assert_eq!(preview_json["resume_status"].as_str(), Some("ready"));
    assert_eq!(
        preview_json["unread"]["items"].as_array().map(Vec::len),
        Some(0)
    );

    // Reverse asymmetry: `main` now has 2 unread messages while owner has 1.
    send_msg(
        &home,
        &repo,
        &project_id,
        "main",
        "First unread for main",
        "task",
    )?;
    send_msg(
        &home,
        &repo,
        &project_id,
        "main",
        "Second unread for main",
        "task",
    )?;

    let preview_two = se_cmd(
        &home,
        &repo,
        &["--project", &project_id, "resume", "--preview", "main"],
    )?;
    assert!(preview_two.status.success());
    let text_two = String::from_utf8_lossy(&preview_two.stdout);
    assert!(
        text_two.contains("2 unread messages.")
            && !text_two.contains("No unread messages in this snapshot.")
            && text_two.contains("Unread from owner"),
        "headline and section disagreed for 2 unread agent messages:\n{text_two}"
    );
    Ok(())
}
