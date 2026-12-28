//! Real-binary checks for `agents_total` on `se status --all` (live, stopped,
//! and `--read-only`, JSON and human-readable), verifying lasting-only counting
//! inside real Git repositories without invoking Git.
use se_host::state_files::Files;
use se_store::{
    Actor, AtomicBatch, CommitState, DirectStore, Door, EphemeralSpec, EventBody, EventHeader,
    Expected, IntentDigest, LeaseIdentity, NewEvent, PermissionProfile, PrincipalKind, Profile,
    Provider, ReadStore, RequestIdentity, RetirementReason, Root, RuntimeLease, Scope,
    SqliteFactory, StateFiles, StoreFactory, StoreOptions, StoreResult,
};
use se_types::{AgentId, EventId, HumanId, IdempotencyKey, NativePath, ProjectId, Read};
use serde_json::Value;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type Fault = Box<dyn std::error::Error>;
type Check = Result<(), Fault>;

struct TempHome {
    root: PathBuf,
    home: PathBuf,
    outside: PathBuf,
    host_started: bool,
    cleaned: bool,
}

impl TempHome {
    fn new(label: &str) -> Result<Self, Fault> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = env::temp_dir().join(format!("se-{label}-{}-{nonce}", std::process::id()));
        create_private_dir(&root)?;
        let home = root.join("home");
        let outside = root.join("outside");
        create_private_dir(&outside)?;
        Ok(Self {
            root,
            home,
            outside,
            host_started: false,
            cleaned: false,
        })
    }

    fn cmd(&self, cwd: &Path, args: &[&str], extra_path: Option<&Path>) -> Result<Command, Fault> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_se"));
        for var in [
            "SE_SESSION",
            "SE_HOME",
            "STATEENGINE_HOME",
            "CLAUDECODE",
            "CODEX_THREAD_ID",
            "CODEX_CI",
        ] {
            command.env_remove(var);
        }
        command
            .env("HOME", &self.root)
            .env("USERPROFILE", &self.root)
            .env("XDG_CONFIG_HOME", self.root.join("xdg-config"))
            .env("XDG_DATA_HOME", self.root.join("xdg-data"))
            .env("XDG_CACHE_HOME", self.root.join("xdg-cache"))
            .current_dir(cwd)
            .arg("--home")
            .arg(&self.home)
            .args(args);
        if let Some(prefix) = extra_path {
            let current = env::var_os("PATH").unwrap_or_default();
            let mut entries = vec![prefix.to_path_buf()];
            entries.extend(env::split_paths(&current));
            command.env("PATH", env::join_paths(entries)?);
        }
        Ok(command)
    }

    fn run(&self, cwd: &Path, args: &[&str], extra_path: Option<&Path>) -> Result<Output, Fault> {
        let output = self.cmd(cwd, args, extra_path)?.output()?;
        if !output.status.success() {
            return Err(format!(
                "se {args:?} failed ({:?}): stdout={} stderr={}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        Ok(output)
    }

    fn json(&self, cwd: &Path, args: &[&str], extra_path: Option<&Path>) -> Result<Value, Fault> {
        let mut full = args.to_vec();
        if !full.contains(&"--json") {
            full.push("--json");
        }
        let output = self.run(cwd, &full, extra_path)?;
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    fn finish(mut self) -> Check {
        if self.host_started {
            self.run(&self.outside, &["down"], None)?;
            self.host_started = false;
        }
        fs::remove_dir_all(&self.root)?;
        self.cleaned = true;
        Ok(())
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let mut errors = Vec::new();
        if self.host_started {
            match self.cmd(&self.outside, &["down"], None) {
                Ok(mut cmd) => match cmd.output() {
                    Ok(output) if output.status.success() => (),
                    Ok(output) => errors.push(format!(
                        "fallback `se down` failed ({:?}): {}",
                        output.status.code(),
                        String::from_utf8_lossy(&output.stderr)
                    )),
                    Err(error) => errors.push(format!("fallback `se down` failed: {error}")),
                },
                Err(error) => errors.push(format!("fallback `se down` setup failed: {error}")),
            }
        }
        if let Err(error) = fs::remove_dir_all(&self.root) {
            errors.push(format!(
                "fallback remove_dir_all({}) failed: {error}",
                self.root.display()
            ));
        }
        if !errors.is_empty() {
            let joined = errors.join("; ");
            eprintln!("TempHome fallback cleanup failed: {joined}");
            assert!(
                std::thread::panicking(),
                "TempHome fallback cleanup failed: {joined}"
            );
        }
    }
}

fn create_private_dir(path: &Path) -> Result<(), Fault> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)?;
    }
    Ok(())
}

fn init_git_repo(dir: &Path) -> Check {
    for args in [
        &["init", "-q", "."][..],
        &["config", "user.email", "test@example.invalid"],
        &["config", "user.name", "Test User"],
        &["commit", "--allow-empty", "-q", "-m", "init"],
    ] {
        let output = Command::new("git").current_dir(dir).args(args).output()?;
        if !output.status.success() {
            return Err(format!(
                "git {args:?} failed in {}: {}",
                dir.display(),
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
    }
    assert!(
        dir.join(".git").exists(),
        "real git repo missing .git in {}",
        dir.display()
    );
    Ok(())
}

fn install_poison_git(root: &Path) -> Result<(PathBuf, PathBuf), Fault> {
    let bin = root.join("poison-bin");
    create_private_dir(&bin)?;
    let marker = root.join("git-was-invoked");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let git = bin.join("git");
        fs::write(
            &git,
            format!(
                "#!/bin/sh\necho invoked >> \"{}\"\nexit 99\n",
                marker.display()
            ),
        )?;
        fs::set_permissions(&git, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        let source = root.join("poison_git.rs");
        fs::write(
            &source,
            format!(
                "use std::{{fs::OpenOptions, io::Write, process}};\n\
                 fn main() {{\n\
                     if let Ok(mut f) = OpenOptions::new().create(true).append(true).open({:?}) {{\n\
                         let _ = writeln!(f, \"invoked\");\n\
                     }}\n\
                     process::exit(99);\n\
                 }}\n",
                marker
            ),
        )?;
        let binary = bin.join("git.exe");
        let rustc = env::var_os("RUSTC").unwrap_or_else(|| std::ffi::OsString::from("rustc"));
        let output = Command::new(rustc)
            .args(["--edition=2024", "-C", "debuginfo=0"])
            .arg(&source)
            .arg("-o")
            .arg(&binary)
            .output()?;
        if !output.status.success() {
            return Err(format!(
                "failed to compile Windows poison git.exe: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
    }
    Ok((bin, marker))
}

fn clear_marker(marker: &Path) -> Check {
    match fs::remove_file(marker) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Positive control: prove the poisoned `git` shim intercepts real `se status`
/// inside a `.git` repository before asserting `status --all` never triggers it.
fn verify_poison_git_control(
    fx: &TempHome,
    repo: &Path,
    poison_bin: &Path,
    marker: &Path,
) -> Check {
    clear_marker(marker)?;
    let _output = fx
        .cmd(repo, &["status", "--json"], Some(poison_bin))?
        .output()?;
    assert!(
        marker.exists(),
        "positive control failed: single-project `se status` in {} did not trip poisoned git shim",
        repo.display()
    );
    clear_marker(marker)?;
    assert!(!marker.exists(), "marker remained after reset");
    Ok(())
}

struct TestLease {
    identity: LeaseIdentity,
    files: Files,
}

impl RuntimeLease for TestLease {
    fn identity(&self) -> StoreResult<LeaseIdentity> {
        Ok(self.identity.clone())
    }
    fn files(&self) -> &dyn StateFiles {
        &self.files
    }
}

struct DirectStoreHandle {
    direct: se_store::SqliteDirect,
    info: se_store::StoreInfo,
    lease: TestLease,
    base_tick: u64,
}

impl DirectStoreHandle {
    fn open(home: &Path, base_tick: u64) -> Result<Self, Fault> {
        se_proc::initialize_file_creation_owner()?;
        let options = StoreOptions {
            state_directory: home.to_path_buf(),
            busy_timeout: Duration::from_secs(5),
        };
        let Read::Present { value: reader } = SqliteFactory::open_reader(&options)? else {
            return Err("store reader was not present".into());
        };
        let info = reader.info()?;
        drop(reader);
        let lease = TestLease {
            identity: info.direct_lease_identity(1),
            files: Files::open(home)?,
        };
        let Read::Present { value: direct } = SqliteFactory::open_direct(&options, &lease)? else {
            return Err("direct store was not present".into());
        };
        Ok(Self {
            direct,
            info,
            lease,
            base_tick,
        })
    }

    fn append_events(
        &mut self,
        scope: Scope,
        owner: &HumanId,
        key: &str,
        operation: &'static str,
        bodies: Vec<EventBody<se_store::InputText>>,
    ) -> Check {
        let mut events = Vec::with_capacity(bodies.len());
        for (index, body) in bodies.into_iter().enumerate() {
            let tick = self.base_tick + index as u64;
            events.push(NewEvent {
                header: EventHeader {
                    event: EventId::from_parts(tick, [43 + index as u8; 10])?,
                    scope: scope.clone(),
                    actor: Actor::Human(owner.clone()),
                    session: None,
                    origin: self.info.id.clone(),
                    door: Door::Cli,
                    occurred_at_us: (tick as i64) * 1_000,
                    cause: None,
                    supersedes: None,
                },
                body,
            });
        }
        let receipt = self.direct.append(
            AtomicBatch {
                expected_incarnation: self.info.incarnation,
                admission: se_store::Admission {
                    scope,
                    actor: Actor::Human(owner.clone()),
                    session: None,
                    generation: 1,
                },
                request: Some(RequestIdentity {
                    key: IdempotencyKey::new(key)?,
                    intent: IntentDigest {
                        operation,
                        codec_version: 1,
                        sha256: [7; 32],
                    },
                }),
                events,
                import_checkpoint: None,
                delegated: None,
            },
            &self.lease,
        )?;
        assert_eq!(receipt.state, CommitState::Committed);
        Ok(())
    }

    fn close(self) -> Check {
        self.direct.close()?;
        Ok(())
    }
}

fn register_empty_project(home: &Path, owner: &HumanId, root: &Path) -> Check {
    let mut store = DirectStoreHandle::open(home, 1_700_000_000_500)?;
    let project = ProjectId::from_parts(1_700_000_000_500, [42; 10])?;
    let path = NativePath::from_local(se_proc::canonicalize_path(root)?)?;
    let canonical_key = serde_json::to_vec(&path)?;
    store.append_events(
        Scope::Project(project.clone()),
        owner,
        "register-empty-project",
        "project.register",
        vec![EventBody::ProjectRegistered {
            project,
            name: "empty".into(),
            roots: vec![Root {
                path,
                canonical_key,
            }],
            owner: owner.clone(),
            history_from: None,
            expected: Expected::Absent,
        }],
    )?;
    store.close()
}

fn seed_mixed_stopped_agents(home: &Path, project: &ProjectId, owner: &HumanId) -> Check {
    let mut store = DirectStoreHandle::open(home, 1_700_000_000_600)?;
    let saved_two = AgentId::from_parts(1_700_000_000_601, [1; 10])?;
    let temp_helper = AgentId::from_parts(1_700_000_000_602, [2; 10])?;
    let temp_external = AgentId::from_parts(1_700_000_000_603, [3; 10])?;
    let retired_helper = AgentId::from_parts(1_700_000_000_604, [4; 10])?;
    let one_shot = EphemeralSpec {
        one_shot: true,
        ttl_seconds: 300,
        idle_ttl: false,
        worktree: None,
    };
    let idle_ext = EphemeralSpec {
        one_shot: false,
        ttl_seconds: 300,
        idle_ttl: true,
        worktree: None,
    };
    let mut bodies = Vec::new();
    for (agent, name, ephemeral, external) in [
        (&saved_two, "saved-two", None, false),
        (&temp_helper, "temp-helper", Some(one_shot.clone()), false),
        (&temp_external, "temp-external", Some(idle_ext), true),
        (&retired_helper, "retired-helper", Some(one_shot), false),
    ] {
        bodies.push(EventBody::PrincipalRegistered {
            principal: Actor::Agent(agent.clone()),
            kind: PrincipalKind::Agent,
            owner: owner.clone(),
            created_by: Some(Actor::Human(owner.clone())),
            name: name.into(),
            role: "worker".into(),
            ephemeral,
            expected: Expected::Absent,
        });
        bodies.push(EventBody::ProfileSaved {
            agent: agent.clone(),
            profile: Profile {
                provider_settings: Default::default(),
                provider: Provider::Claude,
                model: None,
                permission: PermissionProfile::WorkspaceWrite,
                harness: None,
                named_profile: "default".into(),
                effort: None,
                external,
            },
            expected: Expected::Absent,
        });
    }
    bodies.push(EventBody::AgentRetired {
        agent: retired_helper,
        reason: RetirementReason::Cancelled,
        final_session: None,
    });
    store.append_events(
        Scope::Project(project.clone()),
        owner,
        "seed-mixed-stopped-agents",
        "agent.create",
        bodies,
    )?;
    store.close()
}

fn project_row<'a>(status: &'a Value, name: &str) -> Result<&'a Value, Fault> {
    status["projects"]["items"]
        .as_array()
        .ok_or_else(|| format!("missing projects.items in {status}"))?
        .iter()
        .find(|row| row["name"] == name)
        .ok_or_else(|| format!("project `{name}` missing from {status}").into())
}

fn assert_status_all_counts(
    fx: &TempHome,
    cwd: &Path,
    poison_bin: &Path,
    alpha_running: u64,
    alpha_total: u64,
) -> Check {
    for args in [
        &["status", "--all", "--json"][..],
        &["--read-only", "status", "--all", "--json"][..],
    ] {
        let status = fx.json(cwd, args, Some(poison_bin))?;
        let alpha_row = project_row(&status, "alpha")?;
        assert_eq!(
            alpha_row["agents_total"], alpha_total,
            "{args:?}: {alpha_row}"
        );
        assert_eq!(
            alpha_row["agents_running"], alpha_running,
            "{args:?}: {alpha_row}"
        );
        assert_eq!(
            alpha_row["errors"].as_array().map(Vec::len),
            Some(0),
            "{alpha_row}"
        );

        let empty_row = project_row(&status, "empty")?;
        assert_eq!(empty_row["agents_total"], 0, "{args:?}: {empty_row}");
        assert_eq!(empty_row["agents_running"], 0, "{args:?}: {empty_row}");
        assert_eq!(
            empty_row["errors"].as_array().map(Vec::len),
            Some(0),
            "{empty_row}"
        );
    }
    let expected_alpha = if alpha_running == 1 {
        format!("1 agent running, {alpha_total} lasting")
    } else {
        format!("{alpha_running} agents running, {alpha_total} lasting")
    };
    for args in [
        &["status", "--all"][..],
        &["--read-only", "status", "--all"][..],
    ] {
        let out = fx.run(cwd, args, Some(poison_bin))?;
        let text = String::from_utf8(out.stdout)?;
        assert!(text.contains(&expected_alpha), "{args:?}:\n{text}");
        assert!(
            text.contains("0 agents running, 0 lasting"),
            "{args:?}:\n{text}"
        );
    }
    Ok(())
}

#[test]
fn project_status_schema_includes_agents_total() -> Check {
    let output = Command::new(env!("CARGO_BIN_EXE_se"))
        .args(["schema", "project.status", "--json"])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "se schema failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let schema: Value = serde_json::from_slice(&output.stdout)?;
    let props = &schema["ops"][0]["output"]["$defs"]["ProjectSummary"]["properties"];
    assert!(
        props.get("agents_total").is_some(),
        "ProjectSummary schema missing agents_total: {props}"
    );
    assert!(
        props.get("agents_running").is_some(),
        "ProjectSummary schema missing agents_running: {props}"
    );
    Ok(())
}

#[test]
fn stopped_and_read_only_status_all_counts_lasting_agents_in_git_repos_without_invoking_git()
-> Check {
    let fx = TempHome::new("status-all-stopped")?;
    let alpha = fx.root.join("alpha");
    let empty = fx.root.join("empty");
    create_private_dir(&alpha)?;
    create_private_dir(&empty)?;
    init_git_repo(&alpha)?;
    init_git_repo(&empty)?;

    let initialized = fx.json(
        &alpha,
        &[
            "init",
            "--provider",
            "claude",
            "--no-provider-mcp",
            "--name",
            "alpha",
        ],
        None,
    )?;
    let owner: HumanId = initialized["owner"]["human_id"]
        .as_str()
        .ok_or("initialized owner missing")?
        .parse()?;
    let project_id: ProjectId = initialized["project"]["id"]
        .as_str()
        .ok_or("initialized project id missing")?
        .parse()?;
    register_empty_project(&fx.home, &owner, &empty)?;
    seed_mixed_stopped_agents(&fx.home, &project_id, &owner)?;

    let (poison_bin, git_marker) = install_poison_git(&fx.root)?;
    verify_poison_git_control(&fx, &alpha, &poison_bin, &git_marker)?;

    // Query both from outside any repo and from inside a real `.git` repo.
    assert_status_all_counts(&fx, &fx.outside, &poison_bin, 0, 2)?;
    assert_status_all_counts(&fx, &alpha, &poison_bin, 0, 2)?;
    assert!(
        !git_marker.exists(),
        "status --all invoked git despite needing only SQLite state"
    );
    fx.finish()
}

#[cfg(unix)]
mod unix_live {
    use super::*;

    const SCRIPTED_ACP: &str = r#"import json, sys

for raw in sys.stdin:
    message = json.loads(raw)
    mid, method = message.get("id"), message.get("method")
    if method == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "agentCapabilities": {}}}), flush=True)
    elif method == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "s1"}}), flush=True)
    elif method == "session/prompt":
        # Keep the turn open so the agent stays running until stopped.
        pass
    elif mid is not None:
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}), flush=True)
"#;

    fn setup_hold_harness(fx: &TempHome, alpha: &Path) -> Check {
        let script = fx.root.join("scripted_acp.py");
        fs::write(&script, SCRIPTED_ACP)?;
        let script_arg = format!("--arg={}", script.display());
        fx.json(
            alpha,
            &[
                "harness",
                "add",
                "hold",
                "--command",
                "python3",
                "--arg=-u",
                &script_arg,
            ],
            None,
        )?;
        let config_path = fx.home.join("config.toml");
        let mut config = fs::read_to_string(&config_path)?;
        config.push_str("\n[harnesses.hold.permissions.locked]\narguments = []\nmode = \"\"\n");
        fs::write(&config_path, config)?;
        Ok(())
    }

    #[test]
    fn live_status_all_counts_lasting_agents_with_running_helpers_without_invoking_git() -> Check {
        let mut fx = TempHome::new("status-all-live")?;
        let alpha = fx.root.join("alpha");
        let empty = fx.root.join("empty");
        create_private_dir(&alpha)?;
        create_private_dir(&empty)?;
        init_git_repo(&alpha)?;
        init_git_repo(&empty)?;

        let initialized = fx.json(
            &alpha,
            &[
                "init",
                "--provider",
                "claude",
                "--no-provider-mcp",
                "--name",
                "alpha",
            ],
            None,
        )?;
        let owner: HumanId = initialized["owner"]["human_id"]
            .as_str()
            .ok_or("initialized owner missing")?
            .parse()?;
        register_empty_project(&fx.home, &owner, &empty)?;
        setup_hold_harness(&fx, &alpha)?;

        // Project `alpha` gets 3 lasting agents: `main` (stopped),
        // `stopped-two` (stopped), and `runner` (running).
        for name in ["stopped-two", "runner"] {
            fx.json(
                &alpha,
                &[
                    "agent",
                    "add",
                    name,
                    "--harness",
                    "hold",
                    "--profile",
                    "locked",
                ],
                None,
            )?;
        }

        // Install the poisoned `git` shim before starting the live host so any
        // host-side repository probe during `status --all` is intercepted too.
        let (poison_bin, git_marker) = install_poison_git(&fx.root)?;
        fx.json(&alpha, &["up"], Some(&poison_bin))?;
        fx.host_started = true;
        fx.json(
            &alpha,
            &["launch", "runner", "--detach", "--task", "hold"],
            Some(&poison_bin),
        )?;
        // Add two temporary helpers: keep one running and retire the other.
        for role in ["active-helper", "retired-helper"] {
            let delegated = fx.json(
                &alpha,
                &[
                    "delegate",
                    "--harness",
                    "hold",
                    "--profile",
                    "locked",
                    "--role",
                    role,
                    "--task",
                    "hold",
                ],
                Some(&poison_bin),
            )?;
            if role == "retired-helper" {
                let name = delegated["name"].as_str().ok_or("helper name missing")?;
                fx.json(&alpha, &["delegate", "cancel", name], Some(&poison_bin))?;
            }
        }

        // Positive control proves the shim catches single-project `se status`,
        // then clears the marker before testing `se status --all`.
        verify_poison_git_control(&fx, &alpha, &poison_bin, &git_marker)?;

        // Live home: `alpha` has 3 lasting agents (2 running: `runner` + active helper).
        assert_status_all_counts(&fx, &fx.outside, &poison_bin, 2, 3)?;
        assert_status_all_counts(&fx, &alpha, &poison_bin, 2, 3)?;
        // Stopped home: lasting totals persist and running drops to 0.
        fx.json(&fx.outside, &["down"], Some(&poison_bin))?;
        fx.host_started = false;
        assert_status_all_counts(&fx, &fx.outside, &poison_bin, 0, 3)?;
        assert!(
            !git_marker.exists(),
            "status --all invoked git despite needing only SQLite state"
        );
        fx.finish()
    }
}
