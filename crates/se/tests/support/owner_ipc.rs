//! The real `se` binary in a private home, with a scripted ACP agent and the
//! Owner's native IPC client beside it.
#[path = "../../../test-support/provider_home.rs"]
mod provider_home;

#[cfg(not(target_os = "macos"))]
use se_host::external::{
    ExternalClaimApproved, ExternalClaimBootstrap, ExternalClaimOpenOutput, ExternalRequest,
};
use se_host::{
    EndpointRecord, IpcEnvelope, IpcRequest, RawOperation,
    client::{
        BlockingConnection, BlockingIpcClient, ClientOptions, endpoint::decode_endpoint,
        lease::ClientCredential, presence::OwnerPresence, wire::DEFAULT_REPLY_BYTES,
    },
};
use se_types::{IdempotencyKey, Secret};
#[cfg(not(target_os = "macos"))]
use se_types::{NativePath, ProjectId};
use serde_json::{Value, json};
use std::{
    fs,
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) struct TempRoot(PathBuf);
impl TempRoot {
    pub(crate) fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        // Short and free of links, so a runtime's socket path below it fits.
        let parent = if cfg!(target_os = "macos") {
            PathBuf::from("/private/tmp")
        } else {
            std::env::temp_dir()
        };
        let path = parent.join(format!("se-{label}-{}-{nonce}", std::process::id()));
        #[cfg(windows)]
        se_proc::initialize_file_creation_owner()?;
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(&path)?;
        #[cfg(windows)]
        fs::create_dir(&path)?;
        // Cargo hard-links its binary; on Windows a runtime needs a
        // single-link image, as an installed archive provides.
        #[cfg(windows)]
        fs::copy(env!("CARGO_BIN_EXE_se"), path.join("se.exe"))?;
        Ok(Self(path))
    }
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let mut cmd = Command::new(image(&self.0));
        cmd.args(["--home", &self.0.join("home").display().to_string(), "down"]);
        provider_home::isolate(&mut cmd, &self.0);
        let _ = cmd.output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The program this fixture's commands run.
pub(crate) fn image(root: &Path) -> PathBuf {
    if cfg!(windows) {
        root.join("se.exe")
    } else {
        env!("CARGO_BIN_EXE_se").into()
    }
}

/// The Owner's own shell in this fixture: its private home, and nothing that
/// marks a coding agent.
pub(crate) fn isolate(command: &mut Command, root: &Path) {
    for name in [
        "SE_SESSION",
        "SE_HOME",
        "STATEENGINE_HOME",
        "CLAUDECODE",
        "CODEX_THREAD_ID",
        "CODEX_CI",
    ] {
        command.env_remove(name);
    }
    provider_home::isolate(command, root);
}

pub(crate) fn run_se_with_path(
    root: &Path,
    home: &Path,
    cwd: &Path,
    extra_bin: Option<&Path>,
    args: &[&str],
) -> Result<(bool, String, String), Box<dyn std::error::Error>> {
    let mut cmd = Command::new(image(root));
    cmd.current_dir(cwd).arg("--home").arg(home).args(args);
    isolate(&mut cmd, root);
    if let Some(dir) = extra_bin {
        let current = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![dir.to_path_buf()];
        paths.extend(std::env::split_paths(&current));
        cmd.env("PATH", std::env::join_paths(paths)?);
    }
    let out = cmd.output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

pub(crate) fn run_se_json(
    root: &Path,
    home: &Path,
    cwd: &Path,
    extra_bin: Option<&Path>,
    args: &[&str],
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut full = args.to_vec();
    full.push("--json");
    let (ok, stdout, stderr) = run_se_with_path(root, home, cwd, extra_bin, &full)?;
    if !ok {
        return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
    }
    Ok(serde_json::from_str(&stdout)?)
}

#[allow(dead_code, reason = "shared test helper used by ACP integration tests")]
pub(crate) fn write_acp_stub(
    dir: &Path,
    name: &str,
    probes: &Value,
    results: Option<&Path>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let script = dir.join(name);
    let results_str = results.map(|p| p.display().to_string()).unwrap_or_default();
    let body = format!(
        r#"#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path

SE_BIN = {se_bin:?}
RESULTS = {results_str:?}
COMMANDS = json.loads({commands:?})

def reply(mid, result):
    print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": result}}), flush=True)

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid, method = msg.get("id"), msg.get("method")
    if method == "initialize":
        reply(mid, {{"protocolVersion": 1, "agentCapabilities": {{"loadSession": False}},
                     "agentInfo": {{"name": "stub-acp", "version": "0.1.0"}}}})
    elif method == "session/new":
        reply(mid, {{"sessionId": "stub-sess-1"}})
    elif method == "session/prompt":
        if COMMANDS and RESULTS:
            out = []
            for probe in COMMANDS:
                env = dict(os.environ)
                if probe["drop_session"]:
                    env.pop("SE_SESSION", None)
                proc = subprocess.run([SE_BIN, "--home", os.environ["SE_HOME"], *probe["args"], "--json"],
                                      capture_output=True, text=True, timeout=30, env=env)
                out.append({{"args": probe["args"], "session": "SE_SESSION" in env,
                             "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}})
            Path(RESULTS).write_text(json.dumps(out))
        print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": "stub-sess-1",
            "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": "ready"}}}}}}}}), flush=True)
        reply(mid, {{"stopReason": "end_turn"}})
    elif mid is not None:
        reply(mid, {{}})
"#,
        se_bin = env!("CARGO_BIN_EXE_se"),
        results_str = results_str,
        commands = probes.to_string(),
    );
    fs::write(&script, body)?;
    #[cfg(unix)]
    fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    Ok(script)
}

/// An authenticated connection of the Owner's own, to the host that runs now.
/// Like every connection here it is a cold one: a fresh home's host reads this
/// whole test executable before it answers the first greeting.
pub(crate) fn owner_connection(
    home: &Path,
) -> se_types::Result<(BlockingConnection, EndpointRecord, ClientOptions)> {
    let credential = Secret::new(
        fs::read(home.join("credential"))
            .map_err(|e| se_core::scope::unreadable("credential", &e.to_string()))?,
    )?;
    connect(home, ClientCredential::Machine(credential))
}

pub(crate) fn connect(
    home: &Path,
    credential: ClientCredential,
) -> se_types::Result<(BlockingConnection, EndpointRecord, ClientOptions)> {
    let endpoint = decode_endpoint(
        &fs::read(home.join("endpoint.json"))
            .map_err(|e| se_core::scope::unreadable("endpoint.json", &e.to_string()))?,
    )?;
    let opts = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout: Duration::from_secs(20),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let reply_limit = NonZeroU32::new(DEFAULT_REPLY_BYTES)
        .ok_or_else(|| se_types::SeError::invalid("reply_limit", "non-zero"))?;
    let conn =
        BlockingIpcClient::connect_cold_authenticated(&endpoint, credential, reply_limit, &opts)?;
    Ok((conn, endpoint, opts))
}

pub(crate) fn ipc_owner_exchange(
    home: &Path,
    stdin_console: bool,
    cli_selections: Option<Value>,
    request: IpcRequest,
) -> se_types::Result<se_host::OperationOutput> {
    let (mut conn, endpoint, opts) = owner_connection(home)?;
    let peer = se_proc::native_ipc::observe_ipc_self()
        .map_err(|e| se_core::scope::unreadable("native peer", &e.to_string()))?;
    let owner = match peer.principal() {
        se_proc::native_ipc::IpcPrincipal::Unix { uid } => uid.to_string(),
        se_proc::native_ipc::IpcPrincipal::Windows { sid } => sid.clone(),
    };
    let presence: OwnerPresence = serde_json::from_value(json!({
        "os_owner": owner,
        "stdin_console": stdin_console,
        "stdout_console": stdin_console,
        "session_present": false,
        "provider_marker_present": false,
        "outside_agent_tree": true,
    }))
    .map_err(|e| se_core::scope::unreadable("presence", &e.to_string()))?;
    conn.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: endpoint.generation,
            authority: None,
            presence: Some(presence),
            cli_selections,
            request,
        },
        &opts,
    )
}

pub(crate) fn ipc_owner_op(
    home: &Path,
    project_id: Option<&str>,
    name: &str,
    arguments: Value,
    key: Option<&str>,
) -> se_types::Result<se_host::OperationOutput> {
    ipc_owner_exchange(
        home,
        false,
        project_id.map(|id| json!({ "project": id })),
        IpcRequest::Operation(RawOperation {
            name: name.into(),
            arguments,
            key: key.map(IdempotencyKey::new).transpose()?,
        }),
    )
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn ipc_owner_external(
    home: &Path,
    request: ExternalRequest,
) -> se_types::Result<se_host::OperationOutput> {
    ipc_owner_exchange(home, true, None, IpcRequest::External(Box::new(request)))
}

/// Claim a seat and approve it as the Owner. The seat lives as long as the
/// returned connection.
#[cfg(not(target_os = "macos"))]
pub(crate) fn open_external_seat_on_home(
    home: &Path,
    project: &ProjectId,
    agent_name: &str,
) -> Result<(BlockingConnection, ExternalClaimApproved), Box<dyn std::error::Error>> {
    let endpoint = decode_endpoint(&fs::read(home.join("endpoint.json"))?)?;
    let opts = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout: Duration::from_secs(20),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let reply_limit = NonZeroU32::new(DEFAULT_REPLY_BYTES).ok_or("reply limit")?;
    let mut witness = BlockingIpcClient::connect_cold_authenticated(
        &endpoint,
        ClientCredential::ExternalClaim(Box::new(ExternalClaimBootstrap {
            project: Some(project.clone()),
            cwd: NativePath::from_local(home.to_path_buf())?,
            agent: agent_name.into(),
            connection_nonce: [0x5a; 32],
        })),
        reply_limit,
        &opts,
    )?;
    let opened: ExternalClaimOpenOutput = serde_json::from_value(
        witness
            .exchange(
                IpcEnvelope {
                    version: se_types::API_VERSION,
                    request_id: 1,
                    generation: endpoint.generation,
                    authority: None,
                    presence: None,
                    cli_selections: None,
                    request: IpcRequest::External(Box::new(ExternalRequest::ClaimOpen)),
                },
                &opts,
            )?
            .value,
    )?;
    let claim_id = opened.claim_id.clone();
    let home_bg = home.to_path_buf();
    let approve_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        ipc_owner_external(&home_bg, ExternalRequest::Approve { claim_id })
    });
    let granted = witness.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 2,
            generation: endpoint.generation,
            authority: None,
            presence: None,
            cli_selections: None,
            request: IpcRequest::External(Box::new(ExternalRequest::ClaimWait {
                claim_id: opened.claim_id,
            })),
        },
        &opts,
    )?;
    approve_thread
        .join()
        .map_err(|_| "approve thread panicked")??;
    Ok((witness, serde_json::from_value(granted.value)?))
}
