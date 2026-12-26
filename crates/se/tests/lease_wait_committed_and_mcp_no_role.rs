//! Real-binary CLI, live IPC, and stdio MCP integration checks for:
//! - deterministic bounded wait on transient stopped-home `runtime.lock`
//!   contention across `se config set`, `se down`, `se up`, `se up --foreground`,
//!   and concurrent `se status --all`,
//! - `committed: "no"` on pre-write `state-conflict` refusals over direct CLI
//!   and live IPC, and `committed: "yes"` (never `"no"`) on post-commit
//!   `delegate.start` failures and replays, and
//! - `se mcp --stdio --as <agent> --no-role` plus `"mcp.no_role"` capability.
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use se_host::{
    CAPABILITY_ERRORS_COMMITTED, CAPABILITY_IPC_CAPABILITIES, CAPABILITY_MCP_NO_ROLE, IpcEnvelope,
    IpcRequest, RawOperation,
    client::{
        BlockingIpcClient, ClientOptions, endpoint::decode_endpoint, lease::ClientCredential,
    },
};
use se_types::{Code, ErrorCommitted, IdempotencyKey, Secret};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Check = Result<(), Box<dyn std::error::Error>>;

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> Result<&mut Child, Box<dyn std::error::Error>> {
        self.0
            .as_mut()
            .ok_or_else(|| "child already consumed".into())
    }

    fn wait_with_output(mut self) -> std::io::Result<Output> {
        let Some(child) = self.0.take() else {
            return Err(std::io::Error::other("child already consumed"));
        };
        child.wait_with_output()
    }

    fn wait_bounded(
        mut self,
        timeout: Duration,
    ) -> Result<std::process::ExitStatus, Box<dyn std::error::Error>> {
        let Some(mut child) = self.0.take() else {
            return Err("child already consumed".into());
        };
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("child did not exit within {timeout:?}").into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn read_line_timeout(
    stdout: ChildStdout,
    timeout: Duration,
) -> Result<String, Box<dyn std::error::Error>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let res = reader.read_line(&mut line).map(|_| line);
        let _ = tx.send(res);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(line)) => Ok(line),
        Ok(Err(err)) => Err(err.into()),
        Err(err) => Err(format!("timed out reading child stdout line ({timeout:?}): {err}").into()),
    }
}

struct Fixture {
    root: PathBuf,
    home: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!(
            "se-lease-mcp-{label}-{}-{nonce}",
            std::process::id()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&root)?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&root)?;
        Ok(Self {
            home: root.join("home"),
            root,
        })
    }

    fn make_repo(&self, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let repo = self.root.join(name);
        fs::create_dir_all(&repo)?;
        Ok(repo)
    }

    fn command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
        cmd.current_dir(cwd)
            .env_remove("SE_SESSION")
            .env_remove("SE_HOME")
            .env_remove("SE_CONFIG")
            .env_remove("SE_PROJECT")
            .arg("--home")
            .arg(&self.home)
            .args(args);
        provider_home::isolate(&mut cmd, &self.root);
        cmd
    }

    fn run(
        &self,
        cwd: &Path,
        args: &[&str],
    ) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
        let out = self.command(cwd, args).output()?;
        Ok((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }

    fn json(&self, cwd: &Path, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        let mut full = args.to_vec();
        full.push("--json");
        let (ok, stdout, stderr) = self.run(cwd, &full)?;
        if !ok {
            return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
        }
        Ok(serde_json::from_str(&stdout)?)
    }

    fn refused(&self, cwd: &Path, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        let mut full = args.to_vec();
        full.push("--json");
        let (ok, stdout, stderr) = self.run(cwd, &full)?;
        if ok {
            return Err(format!(
                "se {args:?} unexpectedly succeeded:\nstdout={stdout}\nstderr={stderr}"
            )
            .into());
        }
        let body = if stdout.trim().is_empty() {
            stderr
        } else {
            stdout
        };
        Ok(serde_json::from_str(&body)?)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.run(&self.root, &["down", "--json"]);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn connect_owner(
    home: &Path,
) -> Result<se_host::client::BlockingConnection, Box<dyn std::error::Error>> {
    let endpoint = decode_endpoint(&fs::read(home.join("endpoint.json"))?)?;
    let credential = Secret::new(fs::read(home.join("credential"))?)?;
    let options = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout: Duration::from_secs(10),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let reply_budget = NonZeroU32::new(se_host::client::wire::DEFAULT_REPLY_BYTES)
        .ok_or("non-zero reply budget")?;
    Ok(BlockingIpcClient::connect_authenticated_with_capabilities(
        &endpoint,
        ClientCredential::Machine(credential),
        reply_budget,
        &options,
        vec![CAPABILITY_IPC_CAPABILITIES.into()],
    )?)
}

fn send_op(
    conn: &mut se_host::client::BlockingConnection,
    project_id: &str,
    request_id: u64,
    name: &str,
    key: &str,
    arguments: Value,
) -> Result<se_host::OperationOutput, se_types::SeError> {
    let options = ClientOptions {
        expected_generation: Some(conn.negotiated().generation),
        timeout: Duration::from_secs(10),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let selections = se_core::ops::CliSelections {
        project: Some(project_id.parse()?),
        ..Default::default()
    };
    let cli_selections = serde_json::to_value(selections).ok();
    let env = IpcEnvelope {
        version: se_types::API_VERSION,
        request_id,
        generation: conn.negotiated().generation,
        authority: None,
        presence: None,
        cli_selections,
        request: IpcRequest::Operation(RawOperation {
            name: name.into(),
            arguments,
            key: Some(IdempotencyKey::new(key.to_owned())?),
        }),
    };
    conn.exchange(env, &options)
}

fn lock_runtime_exclusive(home: &Path) -> Result<fs::File, Box<dyn std::error::Error>> {
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(home.join("runtime.lock"))?;
    lock.try_lock()?;
    Ok(lock)
}

/// Deterministically prove `se` waits on a held stopped-home `runtime.lock`:
/// hold the exclusive lock, spawn `se`, sleep 280 ms while verifying the child
/// is still waiting (not exited/failed), then release the lock and assert success.
fn run_while_lock_held(
    fx: &Fixture,
    cwd: &Path,
    args: &[&str],
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut full = args.to_vec();
    full.push("--json");
    let lock = lock_runtime_exclusive(&fx.home)?;
    let mut child = ChildGuard::new(
        fx.command(cwd, &full)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    std::thread::sleep(Duration::from_millis(280));
    if let Some(status) = child.as_mut()?.try_wait()? {
        drop(lock);
        let mut out = String::new();
        let mut err = String::new();
        if let Some(mut s) = child.as_mut()?.stdout.take() {
            let _ = s.read_to_string(&mut out);
        }
        if let Some(mut s) = child.as_mut()?.stderr.take() {
            let _ = s.read_to_string(&mut err);
        }
        return Err(format!(
            "se {args:?} exited early while runtime.lock was still held (status={status}): stdout={out} stderr={err}"
        )
        .into());
    }
    drop(lock);
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(format!(
            "se {args:?} failed after lock release (status={}): stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

#[test]
fn stopped_home_transient_lock_waits_for_config_down_up_and_foreground() -> Check {
    let fx = Fixture::new("transient-lock")?;
    let repo = fx.make_repo("repo")?;
    fx.json(&repo, &["init", "--no-provider-mcp"])?;

    // 1. `se config set` (`DirectLease::acquire_setup`) waits past 280 ms while locked.
    let cfg = run_while_lock_held(&fx, &repo, &["config", "set", "delegation.allow", "none"])?;
    assert_eq!(cfg["key"], "delegation.allow", "{cfg}");

    // 2. `se down` on a stopped home (`route_endpoint` + `already_down`) waits cleanly.
    let down = run_while_lock_held(&fx, &repo, &["down"])?;
    assert_eq!(down["already_down"], true, "{down}");

    // 3. `se up` waits through a held stopped-home lock and starts.
    let up = run_while_lock_held(&fx, &repo, &["up"])?;
    assert_eq!(up["state"], "running", "{up}");
    fx.json(&repo, &["down"])?;

    // 4. `se up --foreground` waits while lock is held, then emits ready JSON.
    let lock = lock_runtime_exclusive(&fx.home)?;
    let mut fg = ChildGuard::new(
        fx.command(&repo, &["up", "--foreground", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    std::thread::sleep(Duration::from_millis(280));
    assert!(
        fg.as_mut()?.try_wait()?.is_none(),
        "se up --foreground exited early while runtime.lock was held"
    );
    drop(lock);
    let stdout = fg
        .as_mut()?
        .stdout
        .take()
        .ok_or("foreground stdout missing")?;
    let line = read_line_timeout(stdout, Duration::from_secs(15))?;
    let ready: Value = serde_json::from_str(&line)
        .map_err(|e| format!("foreground did not emit ready JSON ({e}): line={line:?}"))?;
    assert_eq!(ready["state"], "running", "{ready}");

    fx.json(&repo, &["down"])?;
    let status = fg.wait_bounded(Duration::from_secs(15))?;
    assert!(status.success(), "foreground host exited with {status}");
    Ok(())
}

#[test]
fn concurrent_stopped_status_all_does_not_fail_config_set_or_up() -> Check {
    let fx = Fixture::new("status-vs-up")?;
    let repo = fx.make_repo("repo")?;
    fx.json(&repo, &["init", "--no-provider-mcp"])?;

    let stop = Arc::new(AtomicBool::new(false));
    let starting = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let starting_bg = Arc::clone(&starting);
    let root = fx.root.clone();
    let home = fx.home.clone();
    let cwd = repo.clone();
    let poller = std::thread::spawn(move || -> Result<(), String> {
        while !stop_bg.load(Ordering::Acquire) {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
            cmd.current_dir(&cwd)
                .env_remove("SE_SESSION")
                .env_remove("SE_HOME")
                .env_remove("SE_CONFIG")
                .env_remove("SE_PROJECT")
                .arg("--home")
                .arg(&home)
                .args(["status", "--all", "--json"]);
            provider_home::isolate(&mut cmd, &root);
            let out = cmd.output().map_err(|e| e.to_string())?;
            if !out.status.success() {
                // During `se up` / `se down`, a status snapshot opened just before
                // endpoint publication may honestly refuse a snapshot/endpoint
                // skew; while the home stays stopped, every status must succeed.
                if !starting_bg.load(Ordering::Acquire) {
                    return Err(format!(
                        "stopped-home se status --all failed: stdout={} stderr={}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    ));
                }
            }
        }
        Ok(())
    });

    for value in ["none", "claude", "none"] {
        let out = fx.json(&repo, &["config", "set", "delegation.allow", value])?;
        assert_eq!(out["key"], "delegation.allow", "{out}");
    }
    starting.store(true, Ordering::Release);
    let up = fx.json(&repo, &["up"])?;
    assert_eq!(up["state"], "running", "{up}");
    fx.json(&repo, &["down"])?;

    stop.store(true, Ordering::Release);
    poller.join().map_err(|_| "status poller panicked")??;
    Ok(())
}

#[test]
fn pre_write_state_conflicts_report_committed_no_on_cli_and_ipc() -> Check {
    let fx = Fixture::new("committed-no")?;
    let repo = fx.make_repo("repo")?;
    let init = fx.json(&repo, &["init", "--no-provider-mcp"])?;
    let project_id = init["project"]["id"]
        .as_str()
        .ok_or("missing project.id")?
        .to_owned();

    let alpha = fx.json(&repo, &["agent", "add", "alpha", "--provider", "claude"])?;
    let alpha_id = alpha["agent"]["id"]
        .as_str()
        .ok_or("missing alpha id")?
        .to_owned();
    let temp = fx.json(
        &repo,
        &[
            "agent",
            "add",
            "temp-ext",
            "--provider",
            "claude",
            "--external",
            "--temporary",
            "--idle-ttl",
            "300",
        ],
    )?;
    let temp_id = temp["agent"]["id"]
        .as_str()
        .ok_or("missing temp-ext id")?
        .to_owned();

    let bogus_session = se_types::SessionId::from_parts(1_700_000_000_000, [7; 10])?;
    let bogus_session = bogus_session.as_str();
    let cfg_mismatch = fx.refused(
        &repo,
        &[
            "agent",
            "configure",
            "alpha",
            "--expected-harness",
            "codex",
            "--role",
            "should not commit",
        ],
    )?;
    assert_eq!(cfg_mismatch["code"], "state-conflict", "{cfg_mismatch}");
    assert_eq!(cfg_mismatch["committed"], "no", "{cfg_mismatch}");

    let cancel_mismatch = fx.refused(
        &repo,
        &[
            "delegate",
            "cancel",
            "temp-ext",
            "--expected-creator-session",
            bogus_session,
        ],
    )?;
    assert_eq!(
        cancel_mismatch["code"], "state-conflict",
        "{cancel_mismatch}"
    );
    assert_eq!(cancel_mismatch["committed"], "no", "{cancel_mismatch}");

    fx.json(&repo, &["delegate", "cancel", "temp-ext"])?;
    let retired_cfg = fx.refused(
        &repo,
        &["agent", "configure", "temp-ext", "--role", "after retire"],
    )?;
    assert_eq!(retired_cfg["code"], "state-conflict", "{retired_cfg}");
    assert_eq!(retired_cfg["committed"], "no", "{retired_cfg}");

    let temp_live = fx.json(
        &repo,
        &[
            "agent",
            "add",
            "temp-live",
            "--provider",
            "claude",
            "--external",
            "--temporary",
            "--idle-ttl",
            "300",
        ],
    )?;
    let temp_live_id = temp_live["agent"]["id"]
        .as_str()
        .ok_or("missing temp-live id")?
        .to_owned();

    fx.json(&repo, &["up"])?;
    verify_live_ipc_conflicts(
        &fx.home,
        &project_id,
        &alpha_id,
        &temp_id,
        &temp_live_id,
        bogus_session,
    )?;

    let down_mismatch = fx.refused(&repo, &["down", "--expected-generation", "999"])?;
    assert_eq!(down_mismatch["code"], "state-conflict", "{down_mismatch}");
    assert_eq!(down_mismatch["committed"], "no", "{down_mismatch}");

    fx.json(&repo, &["down"])?;
    Ok(())
}

fn verify_live_ipc_conflicts(
    home: &Path,
    project_id: &str,
    alpha_id: &str,
    retired_id: &str,
    temp_live_id: &str,
    bogus_session: &str,
) -> Check {
    let mut conn = connect_owner(home)?;
    let caps = conn
        .negotiated()
        .capabilities
        .as_deref()
        .ok_or("ServerHello omitted capabilities")?;
    assert!(
        caps.iter().any(|c| c == CAPABILITY_ERRORS_COMMITTED),
        "missing errors.committed in {caps:?}"
    );
    assert!(
        caps.iter().any(|c| c == CAPABILITY_MCP_NO_ROLE),
        "missing mcp.no_role in {caps:?}"
    );

    let checks = [
        (
            1,
            "agent.configure",
            "ipc-cfg-mismatch",
            json!({
                "agent": alpha_id,
                "expected_harness": "codex",
                "role": "should not apply",
                "idempotency_key": "ipc-cfg-mismatch",
            }),
        ),
        (
            2,
            "agent.configure",
            "ipc-cfg-retired",
            json!({
                "agent": retired_id,
                "role": "retired write",
                "idempotency_key": "ipc-cfg-retired",
            }),
        ),
        (
            3,
            "agent.launch",
            "ipc-launch-mismatch",
            json!({
                "target_agent_id": alpha_id,
                "expected_harness": "codex",
                "idempotency_key": "ipc-launch-mismatch",
            }),
        ),
        (
            4,
            "agent.stop",
            "ipc-stop-mismatch",
            json!({
                "target_agent_id": alpha_id,
                "expected_session_id": bogus_session,
                "idempotency_key": "ipc-stop-mismatch",
            }),
        ),
        (
            5,
            "delegate.cancel",
            "ipc-cancel-mismatch",
            json!({
                "agent": temp_live_id,
                "expected_creator_session_id": bogus_session,
                "idempotency_key": "ipc-cancel-mismatch",
            }),
        ),
    ];

    for (req_id, op, key, args) in checks {
        let err = send_op(&mut conn, project_id, req_id, op, key, args)
            .err()
            .ok_or_else(|| format!("expected StateConflict for {op} ({key})"))?;
        assert_eq!(err.code(), Code::StateConflict, "{op} ({key}): {err}");
        assert_eq!(
            err.committed(),
            ErrorCommitted::No,
            "{op} ({key}) must report committed=no: {err}"
        );
    }
    Ok(())
}

/// Proves that once `delegate.start` commits its temporary worker in
/// `create_delegate`, neither an initial post-create launch failure nor a
/// same-key replay hitting `retired_agent_refusal` emits `committed: "no"`.
#[cfg(unix)]
#[test]
fn post_commit_delegate_failure_and_replay_never_report_committed_no() -> Check {
    use std::os::unix::fs::PermissionsExt;

    let fx = Fixture::new("post-commit-delegate")?;
    let repo = fx.make_repo("repo")?;
    fx.json(&repo, &["init", "--no-provider-mcp"])?;

    let stub = fx.root.join("fail-session-acp.py");
    fs::write(
        &stub,
        r#"#!/usr/bin/env python3
import json, sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method", "")
    if method == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "agentCapabilities": {}}}) + "\n")
        sys.stdout.flush()
    elif method == "session/new":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "synthetic post-create launch failure"}}) + "\n")
        sys.stdout.flush()
"#,
    )?;
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755))?;

    fx.json(
        &repo,
        &[
            "harness",
            "add",
            "fail-acp",
            "--command",
            &stub.display().to_string(),
        ],
    )?;
    fx.json(&repo, &["config", "set", "delegation.allow", "fail-acp"])?;
    fx.json(&repo, &["up"])?;

    // 1. Initial call: `create_delegate` commits the temporary worker, then
    //    `session/new` fails and `settle_delegate` retires it.
    let first = fx.refused(
        &repo,
        &[
            "delegate",
            "--task",
            "post-commit check",
            "--harness",
            "fail-acp",
            "--key",
            "post-commit-delegate-key",
        ],
    )?;
    assert_eq!(
        first["committed"], "yes",
        "initial post-create failure: {first}"
    );

    // 2. Restart host so the in-memory request cache is cold; same-key replay
    //    re-enters `delegate_start` -> `settle_delegate` and must report
    //    `committed: "yes"` (never `"no"`).
    fx.json(&repo, &["down"])?;
    fx.json(&repo, &["up"])?;
    let replay = fx.refused(
        &repo,
        &[
            "delegate",
            "--task",
            "post-commit check",
            "--harness",
            "fail-acp",
            "--key",
            "post-commit-delegate-key",
        ],
    )?;
    assert_eq!(replay["committed"], "yes", "post-commit replay: {replay}");

    fx.json(&repo, &["down"])?;
    Ok(())
}

fn mcp_initialize_instructions(
    fx: &Fixture,
    repo: &Path,
    args: &[&str],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut child = ChildGuard::new(
        fx.command(repo, args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut stdin = child.as_mut()?.stdin.take().ok_or("mcp stdin missing")?;
    let stdout = child.as_mut()?.stdout.take().ok_or("mcp stdout missing")?;
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0" }
        }
    });
    writeln!(stdin, "{init_req}")?;
    stdin.flush()?;

    let line = read_line_timeout(stdout, Duration::from_secs(15))?;
    drop(stdin);
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(format!(
            "se {args:?} failed (status={}): stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let reply: Value = serde_json::from_str(&line)
        .map_err(|e| format!("invalid MCP initialize reply ({e}): {line:?}"))?;
    let instructions = reply["result"]["instructions"]
        .as_str()
        .ok_or_else(|| format!("missing result.instructions in {reply}"))?;
    Ok(instructions.to_owned())
}

#[test]
fn mcp_as_no_role_omits_saved_role_preserving_identity_and_project_instructions() -> Check {
    let fx = Fixture::new("mcp-no-role")?;
    let repo = fx.make_repo("repo")?;
    let init = fx.json(&repo, &["init", "--no-provider-mcp"])?;
    let project_id = init["project"]["id"]
        .as_str()
        .ok_or("missing project.id")?
        .to_owned();

    let instructions_file = fx.root.join("project-instructions.md");
    let project_note = "Always verify lock ordering before merge.";
    fs::write(&instructions_file, format!("{project_note}\n"))?;
    #[cfg(unix)]
    let instructions_file = fs::canonicalize(&instructions_file)?;
    let config_path = fx.home.join("config.toml");
    let mut cfg = fs::read_to_string(&config_path)?;
    let escaped = instructions_file
        .display()
        .to_string()
        .replace('\\', "\\\\");
    cfg.push_str(&format!(
        "\n[projects.\"{project_id}\"]\ninstructions_file = \"{escaped}\"\n"
    ));
    fs::write(&config_path, cfg)?;

    let saved_role = "Principal safety auditor";
    fx.json(
        &repo,
        &[
            "agent",
            "add",
            "ext-reviewer",
            "--provider",
            "claude",
            "--external",
            "--role",
            saved_role,
        ],
    )?;

    let (ok, stdout, stderr) = fx.run(&repo, &["mcp", "--stdio", "--no-role"])?;
    assert!(!ok, "expected --no-role without --as to fail: {stdout}");
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("--no-role") && combined.contains("--as"),
        "expected usage refusal naming --no-role and --as, got: {combined}"
    );

    fx.json(&repo, &["up"])?;

    let with_role =
        mcp_initialize_instructions(&fx, &repo, &["mcp", "--stdio", "--as", "ext-reviewer"])?;
    assert!(
        with_role.contains(saved_role),
        "default initialize must include saved role: {with_role}"
    );
    assert!(
        with_role.contains("ext-reviewer"),
        "default initialize must include seat identity: {with_role}"
    );
    assert!(
        with_role.contains(project_note),
        "default initialize must include project instructions: {with_role}"
    );

    let without_role = mcp_initialize_instructions(
        &fx,
        &repo,
        &["mcp", "--stdio", "--as", "ext-reviewer", "--no-role"],
    )?;
    assert!(
        !without_role.contains(saved_role) && !without_role.contains("## Agent role"),
        "--no-role initialize must omit saved role: {without_role}"
    );
    assert!(
        without_role.contains("ext-reviewer"),
        "--no-role initialize must keep seat identity: {without_role}"
    );
    assert!(
        without_role.contains(project_note),
        "--no-role initialize must keep project instructions: {without_role}"
    );

    fx.json(&repo, &["down"])?;
    Ok(())
}
