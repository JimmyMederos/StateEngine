//! Real-binary checks for `agents_total` on `se status --all` (live, stopped,
//! and `--read-only`, JSON and human-readable), verifying lasting-only counting
//! and that Git is never invoked.
use serde_json::Value;
use std::process::Command;

type Fault = Box<dyn std::error::Error>;
type Check = Result<(), Fault>;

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

#[cfg(unix)]
mod unix_live {
    use super::*;
    use se_host::state_files::Files;
    use se_store::{
        Actor, AtomicBatch, CommitState, DirectStore, Door, EventBody, EventHeader, Expected,
        IntentDigest, LeaseIdentity, NewEvent, ReadStore, RequestIdentity, Root, RuntimeLease,
        Scope, SqliteFactory, StateFiles, StoreFactory, StoreOptions, StoreResult,
    };
    use se_types::{EventId, HumanId, IdempotencyKey, NativePath, ProjectId, Read};
    use std::{
        env, fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::{Path, PathBuf},
        process::Output,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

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

    struct TempHome {
        root: PathBuf,
        home: PathBuf,
        outside: PathBuf,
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
            })
        }

        fn cmd(&self, cwd: &Path, args: &[&str], extra_path: Option<&Path>) -> Command {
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
                if let Ok(joined) = env::join_paths(entries) {
                    command.env("PATH", joined);
                }
            }
            command
        }

        fn run(
            &self,
            cwd: &Path,
            args: &[&str],
            extra_path: Option<&Path>,
        ) -> Result<Output, Fault> {
            let output = self.cmd(cwd, args, extra_path).output()?;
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

        fn json(
            &self,
            cwd: &Path,
            args: &[&str],
            extra_path: Option<&Path>,
        ) -> Result<Value, Fault> {
            let mut full = args.to_vec();
            if !full.contains(&"--json") {
                full.push("--json");
            }
            let output = self.run(cwd, &full, extra_path)?;
            Ok(serde_json::from_slice(&output.stdout)?)
        }
    }

    impl Drop for TempHome {
        fn drop(&mut self) {
            let _ = self.cmd(&self.outside, &["down"], None).output();
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn create_private_dir(path: &Path) -> Result<(), Fault> {
        fs::DirBuilder::new().mode(0o700).create(path)?;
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

    fn register_empty_project(home: &Path, owner: &HumanId, root: &Path) -> Check {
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
        let Read::Present { value: mut direct } = SqliteFactory::open_direct(&options, &lease)?
        else {
            return Err("direct store was not present".into());
        };
        let project = ProjectId::from_parts(1_700_000_000_500, [42; 10])?;
        let path = NativePath::from_local(se_proc::canonicalize_path(root)?)?;
        let canonical_key = serde_json::to_vec(&path)?;
        let receipt = direct.append(
            AtomicBatch {
                expected_incarnation: info.incarnation,
                admission: se_store::Admission {
                    scope: Scope::Project(project.clone()),
                    actor: Actor::Human(owner.clone()),
                    session: None,
                    generation: 1,
                },
                request: Some(RequestIdentity {
                    key: IdempotencyKey::new("register-empty-project")?,
                    intent: IntentDigest {
                        operation: "project.register",
                        codec_version: 1,
                        sha256: [7; 32],
                    },
                }),
                events: vec![NewEvent {
                    header: EventHeader {
                        event: EventId::from_parts(1_700_000_000_501, [43; 10])?,
                        scope: Scope::Project(project.clone()),
                        actor: Actor::Human(owner.clone()),
                        session: None,
                        origin: info.id,
                        door: Door::Cli,
                        occurred_at_us: 1_700_000_000_501_000,
                        cause: None,
                        supersedes: None,
                    },
                    body: EventBody::ProjectRegistered {
                        project,
                        name: "empty".into(),
                        roots: vec![Root {
                            path,
                            canonical_key,
                        }],
                        owner: owner.clone(),
                        history_from: None,
                        expected: Expected::Absent,
                    },
                }],
                import_checkpoint: None,
                delegated: None,
            },
            &lease,
        )?;
        assert_eq!(receipt.state, CommitState::Committed);
        direct.close()?;
        Ok(())
    }

    fn project_row<'a>(status: &'a Value, name: &str) -> Result<&'a Value, Fault> {
        status["projects"]["items"]
            .as_array()
            .ok_or_else(|| format!("missing projects.items in {status}"))?
            .iter()
            .find(|row| row["name"] == name)
            .ok_or_else(|| format!("project `{name}` missing from {status}").into())
    }

    fn install_poison_git(root: &Path) -> Result<(PathBuf, PathBuf), Fault> {
        let bin = root.join("poison-bin");
        create_private_dir(&bin)?;
        let marker = root.join("git-was-invoked");
        let git = bin.join("git");
        fs::write(
            &git,
            format!(
                "#!/bin/sh\necho invoked >> \"{}\"\nexit 99\n",
                marker.display()
            ),
        )?;
        fs::set_permissions(&git, fs::Permissions::from_mode(0o700))?;
        Ok((bin, marker))
    }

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

    fn assert_status_all_counts(
        fx: &TempHome,
        poison_bin: &Path,
        alpha_running: u64,
        alpha_total: u64,
    ) -> Check {
        for args in [
            &["status", "--all", "--json"][..],
            &["--read-only", "status", "--all", "--json"][..],
        ] {
            let status = fx.json(&fx.outside, args, Some(poison_bin))?;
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
        let expected_alpha = format!("{alpha_running}/{alpha_total} agents running");
        for args in [
            &["status", "--all"][..],
            &["--read-only", "status", "--all"][..],
        ] {
            let out = fx.run(&fx.outside, args, Some(poison_bin))?;
            let text = String::from_utf8(out.stdout)?;
            assert!(
                text.contains(&expected_alpha),
                "{args:?}:
{text}"
            );
            assert!(
                text.contains("0/0 agents running"),
                "{args:?}:
{text}"
            );
        }
        Ok(())
    }

    #[test]
    fn status_all_counts_lasting_agents_without_invoking_git() -> Check {
        let fx = TempHome::new("status-all-total")?;
        let alpha = fx.root.join("alpha");
        let empty = fx.root.join("empty");
        create_private_dir(&alpha)?;
        create_private_dir(&empty)?;
        assert!(!alpha.join(".git").exists());
        assert!(!empty.join(".git").exists());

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

        fx.json(&alpha, &["up"], None)?;
        fx.json(
            &alpha,
            &["launch", "runner", "--detach", "--task", "hold"],
            None,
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
                None,
            )?;
            if role == "retired-helper" {
                let name = delegated["name"].as_str().ok_or("helper name missing")?;
                fx.json(&alpha, &["delegate", "cancel", name], None)?;
            }
        }

        let (poison_bin, git_marker) = install_poison_git(&fx.root)?;
        // Live home: `alpha` has 3 lasting agents (2 running: `runner` + active helper).
        assert_status_all_counts(&fx, &poison_bin, 2, 3)?;
        // Stopped home: lasting totals persist and running drops to 0.
        fx.json(&fx.outside, &["down"], None)?;
        assert_status_all_counts(&fx, &poison_bin, 0, 3)?;

        assert!(
            !git_marker.exists(),
            "status --all invoked git despite needing only SQLite state"
        );
        Ok(())
    }
}
