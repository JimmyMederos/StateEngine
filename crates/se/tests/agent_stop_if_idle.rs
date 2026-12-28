//! End-to-end real-binary + native IPC verification for conditional `agent.stop` (`if_idle`):
//! - `ServerHello` advertises `"agent.stop_if_idle"`
//! - `agent.stop` with `if_idle: true` (IPC & CLI `--if-idle`) succeeds on an idle managed session
//! - Active turn and pending tool approval each refuse with `state-conflict`, `committed: "no"`,
//!   and structured `detail.stop_conflict` (`reason: "at_work"` + current `session_id`), leaving
//!   the session running untouched; retrying once idle succeeds (including same-key retry)
//! - `expected_session_id` mismatch refuses with `state-conflict`, `committed: "no"`, and
//!   `detail.stop_conflict` (`reason: "another_session"` + current `session_id`)
//! - External seat reporting `busy` refuses with `at_work` + current `session_id`, leaving the
//!   seat active; reporting `idle` passes the `if_idle` guard
#![cfg(target_os = "linux")]

#[path = "support/owner_ipc.rs"]
mod owner_ipc;

use owner_ipc::*;
use se_host::{
    CAPABILITY_AGENT_STOP_IF_IDLE, CAPABILITY_IPC_CAPABILITIES,
    client::{
        BlockingIpcClient, ClientOptions, endpoint::decode_endpoint, lease::ClientCredential,
        wire::DEFAULT_REPLY_BYTES,
    },
    external::{ActivityState, ExternalRequest, ToolApprovalListOutput},
};
use se_types::{Code, Detail, ErrorCommitted, ProjectId, SessionId, StopConflictReason};
use serde_json::{Value, json};
use std::{
    fs,
    num::NonZeroU32,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

type Check = Result<(), Box<dyn std::error::Error>>;

struct ManagedFixture {
    root: TempRoot,
    home: PathBuf,
    repo: PathBuf,
    gate: PathBuf,
    project_id: String,
    worker_id: String,
}

fn write_gated_acp_stub(
    dir: &Path,
    name: &str,
    gate_dir: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let script = dir.join(name);
    let gate_str = gate_dir.display().to_string();
    let body = format!(
        r#"#!/usr/bin/env python3
import json, os, sys, threading, time
from pathlib import Path

GATE = Path({gate_str:?})
LOCK = threading.Lock()
pending_prompt_id = None

def send(obj):
    with LOCK:
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", **obj}}) + "\n")
        sys.stdout.flush()

def finish_turn(req_id, text):
    send({{
        "method": "session/update",
        "params": {{
            "sessionId": "acp-if-idle-conv",
            "update": {{
                "sessionUpdate": "agent_message_chunk",
                "content": {{"type": "text", "text": text}},
            }},
        }},
    }})
    send({{"id": req_id, "result": {{"stopReason": "end_turn"}}}})

def hold_worker(req_id):
    (GATE / "turn_started").write_text("1")
    while not (GATE / "release_turn").exists():
        time.sleep(0.02)
    finish_turn(req_id, "held turn complete")

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        send({{
            "id": mid,
            "result": {{
                "protocolVersion": 1,
                "agentCapabilities": {{}},
                "agentInfo": {{"name": "gated-acp", "version": "1.0.0"}},
            }},
        }})
    elif method == "session/new":
        send({{"id": mid, "result": {{"sessionId": "acp-if-idle-conv"}}}})
    elif method == "session/prompt":
        mode_file = GATE / "mode"
        mode = mode_file.read_text().strip() if mode_file.exists() else "fast"
        if mode == "hold":
            threading.Thread(target=hold_worker, args=(mid,), daemon=True).start()
        elif mode == "approve":
            pending_prompt_id = mid
            (GATE / "turn_started").write_text("1")
            send({{
                "id": 9001,
                "method": "session/request_permission",
                "params": {{
                    "sessionId": "acp-if-idle-conv",
                    "toolCall": {{
                        "toolCallId": "call-if-idle-1",
                        "title": "Run shell command",
                        "kind": "execute",
                        "rawInput": {{"command": "echo check-idle"}},
                    }},
                    "options": [
                        {{"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"}},
                        {{"optionId": "reject-once", "name": "Reject", "kind": "reject_once"}},
                    ],
                }},
            }})
        else:
            finish_turn(mid, "fast turn complete")
    elif method is None and mid == 9001 and pending_prompt_id is not None:
        pid = pending_prompt_id
        pending_prompt_id = None
        finish_turn(pid, "approval resolved")
    elif mid is not None:
        send({{"id": mid, "result": {{}}}})
"#
    );
    fs::write(&script, body)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    Ok(script)
}

fn remove_if_present(path: &Path) -> Check {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn ipc_stop_if_idle(
    home: &Path,
    project_id: &str,
    agent_id: &str,
    expected_session: Option<&str>,
    key: &str,
) -> se_types::Result<se_host::OperationOutput> {
    let mut args = json!({
        "target_agent_id": agent_id,
        "if_idle": true,
        "idempotency_key": key,
    });
    if let Some(session) = expected_session {
        args["expected_session_id"] = json!(session);
    }
    ipc_owner_op(home, Some(project_id), "agent.stop", args, Some(key))
}

fn wait_for_file(path: &Path, timeout: Duration) -> Check {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {}", path.display()).into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn assert_stop_conflict(
    err: &se_types::SeError,
    expected_reason: StopConflictReason,
    expected_session: Option<&str>,
) -> Check {
    assert_eq!(err.code(), Code::StateConflict, "unexpected error: {err}");
    assert_eq!(
        err.committed(),
        ErrorCommitted::No,
        "conditional stop refusal must report committed=no: {err}"
    );
    let Detail::StateConflict(detail) = err.body.detail() else {
        return Err(format!("expected StateConflict detail, got {:?}", err.body.detail()).into());
    };
    let conflict = detail
        .stop_conflict
        .as_deref()
        .ok_or_else(|| format!("missing structured stop_conflict detail: {detail:?}"))?;
    assert_eq!(conflict.reason, expected_reason, "detail={detail:?}");
    assert_eq!(
        conflict.session_id.as_ref().map(SessionId::as_str),
        expected_session,
        "detail={detail:?}"
    );
    Ok(())
}

fn verify_host_advertises_stop_if_idle(home: &Path) -> Check {
    let endpoint = decode_endpoint(&fs::read(home.join("endpoint.json"))?)?;
    let key_bytes = fs::read(home.join("credential"))?;
    let secret = se_types::Secret::new(key_bytes)?;
    let opts = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout: Duration::from_secs(10),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let limit = NonZeroU32::new(DEFAULT_REPLY_BYTES).ok_or("reply limit")?;
    let conn = BlockingIpcClient::connect_authenticated_preferring_capabilities(
        &endpoint,
        ClientCredential::Machine(secret),
        limit,
        &opts,
        vec![CAPABILITY_IPC_CAPABILITIES.into()],
    )?;
    let caps = conn
        .negotiated()
        .capabilities
        .as_deref()
        .ok_or("missing negotiated capabilities")?;
    assert!(
        caps.iter().any(|c| c == CAPABILITY_AGENT_STOP_IF_IDLE),
        "ServerHello missing {CAPABILITY_AGENT_STOP_IF_IDLE}: {caps:?}"
    );
    Ok(())
}

fn wait_for_stop_if_idle_success(
    f: &ManagedFixture,
    expected_session: Option<&str>,
    key: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match ipc_stop_if_idle(&f.home, &f.project_id, &f.worker_id, expected_session, key) {
            Ok(out) => return Ok(out.value),
            Err(err) if err.code() == Code::StateConflict && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(err) => return Err(format!("agent.stop if_idle did not settle: {err}").into()),
        }
    }
}

fn setup_managed_fixture() -> Result<ManagedFixture, Box<dyn std::error::Error>> {
    let root = TempRoot::new("stop-if-idle")?;
    let (home, bin, repo, gate) = (
        root.path().join("home"),
        root.path().join("bin"),
        root.path().join("repo"),
        root.path().join("gate"),
    );
    for dir in [&bin, &repo, &gate] {
        fs::create_dir_all(dir)?;
    }
    let stub = write_gated_acp_stub(&bin, "gated-acp", &gate)?;
    let plain_stub = write_acp_stub(&bin, "plain-acp", &json!([]), None)?;
    let init = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &["init", "--provider", "claude", "--no-provider-mcp"],
    )?;
    let project_id = init["project"]["id"]
        .as_str()
        .ok_or("missing project id")?
        .to_owned();
    let _ = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &[
            "harness",
            "add",
            "gated-acp",
            "--command",
            &stub.display().to_string(),
        ],
    )?;
    let _ = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &[
            "harness",
            "add",
            "plain-acp",
            "--command",
            &plain_stub.display().to_string(),
        ],
    )?;
    let config = home.join("config.toml");
    let mut cfg_text = fs::read_to_string(&config)?;
    cfg_text.push_str("\n[harnesses.gated-acp.permissions.locked]\narguments = []\nmode = \"\"\n");
    fs::write(&config, cfg_text)?;
    let worker_id = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &[
            "agent",
            "add",
            "worker",
            "--harness",
            "gated-acp",
            "--profile",
            "locked",
        ],
    )?["agent"]["id"]
        .as_str()
        .ok_or("missing worker id")?
        .to_owned();
    let _ = run_se_json(root.path(), &home, &repo, None, &["up"])?;
    verify_host_advertises_stop_if_idle(&home)?;
    Ok(ManagedFixture {
        root,
        home,
        repo,
        gate,
        project_id,
        worker_id,
    })
}

fn launch_worker(
    f: &ManagedFixture,
    task: Option<&str>,
    key: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut args = json!({
        "target_agent_id": f.worker_id,
        "detach": true,
        "idempotency_key": key,
    });
    if let Some(task) = task {
        args["task"] = json!(task);
    }
    Ok(ipc_owner_op(
        &f.home,
        Some(&f.project_id),
        "agent.launch",
        args,
        Some(key),
    )?
    .value["session_id"]
        .as_str()
        .ok_or("missing session_id")?
        .to_owned())
}

fn verify_idle_stop_and_already_stopped(f: &ManagedFixture, wrong_session: &str) -> Check {
    let s1 = launch_worker(f, None, "l-idle-1")?;
    let mismatch = ipc_owner_op(
        &f.home,
        Some(&f.project_id),
        "agent.stop",
        json!({
            "target_agent_id": f.worker_id,
            "expected_session_id": wrong_session,
            "if_idle": true,
            "idempotency_key": "s-mismatch-idle",
        }),
        Some("s-mismatch-idle"),
    )
    .err()
    .ok_or("mismatched expected_session_id + if_idle must refuse")?;
    assert_stop_conflict(&mismatch, StopConflictReason::AnotherSession, Some(&s1))?;

    // A freshly launched job starts with mail_pending=true until the monitor's first
    // inbox check completes; retry only on that initial mail-sweep message.
    let cli_deadline = Instant::now() + Duration::from_secs(5);
    let cli_stopped = loop {
        match run_se_json(
            f.root.path(),
            &f.home,
            &f.repo,
            None,
            &["stop", "worker", "--if-idle", "--expected-session", &s1],
        ) {
            Ok(out) => break out,
            Err(err)
                if err
                    .to_string()
                    .contains("pending mail delivery awaits processing")
                    && Instant::now() < cli_deadline =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err),
        }
    };
    assert_eq!(cli_stopped["result"], "stopped", "{cli_stopped}");

    let already = ipc_owner_op(
        &f.home,
        Some(&f.project_id),
        "agent.stop",
        json!({
            "target_agent_id": f.worker_id,
            "expected_session_id": s1,
            "if_idle": true,
            "idempotency_key": "s-already-idle",
        }),
        Some("s-already-idle"),
    )?;
    assert_eq!(already.value["result"], "already-stopped");

    let already_wrong = ipc_owner_op(
        &f.home,
        Some(&f.project_id),
        "agent.stop",
        json!({
            "target_agent_id": f.worker_id,
            "expected_session_id": wrong_session,
            "if_idle": true,
            "idempotency_key": "s-already-wrong",
        }),
        Some("s-already-wrong"),
    )
    .err()
    .ok_or("already-stopped with wrong expected_session_id must refuse")?;
    assert_stop_conflict(
        &already_wrong,
        StopConflictReason::AnotherSession,
        Some(&s1),
    )
}

fn verify_active_turn_refusal(
    f: &ManagedFixture,
    wrong_session: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    fs::write(f.gate.join("mode"), "hold")?;
    remove_if_present(&f.gate.join("turn_started"))?;
    remove_if_present(&f.gate.join("release_turn"))?;
    let s2 = launch_worker(f, Some("hold this turn"), "l-busy-2")?;
    wait_for_file(&f.gate.join("turn_started"), Duration::from_secs(10))?;

    let busy_err = ipc_owner_op(
        &f.home,
        Some(&f.project_id),
        "agent.stop",
        json!({
            "target_agent_id": f.worker_id,
            "if_idle": true,
            "idempotency_key": "s-retry-same-key",
        }),
        Some("s-retry-same-key"),
    )
    .err()
    .ok_or("agent.stop if_idle during active turn must refuse")?;
    assert_stop_conflict(&busy_err, StopConflictReason::AtWork, Some(&s2))?;

    let (ok, stdout, stderr) = run_se_with_path(
        f.root.path(),
        &f.home,
        &f.repo,
        None,
        &["stop", "worker", "--if-idle", "--json"],
    )?;
    assert!(
        !ok,
        "CLI stop --if-idle must fail while busy: stdout={stdout} stderr={stderr}"
    );
    let cli_err: Value =
        serde_json::from_str(&stdout).or_else(|_| serde_json::from_str(&stderr))?;
    assert_eq!(cli_err["code"], "state-conflict", "{cli_err}");
    assert_eq!(cli_err["committed"], "no", "{cli_err}");
    assert_eq!(
        cli_err["detail"]["stop_conflict"]["reason"], "at_work",
        "{cli_err}"
    );
    assert_eq!(
        cli_err["detail"]["stop_conflict"]["session_id"], s2,
        "{cli_err}"
    );

    let busy_mismatch = ipc_owner_op(
        &f.home,
        Some(&f.project_id),
        "agent.stop",
        json!({
            "target_agent_id": f.worker_id,
            "expected_session_id": wrong_session,
            "if_idle": true,
            "idempotency_key": "s-busy-wrong-sess",
        }),
        Some("s-busy-wrong-sess"),
    )
    .err()
    .ok_or("wrong expected_session_id while busy must refuse")?;
    assert_stop_conflict(
        &busy_mismatch,
        StopConflictReason::AnotherSession,
        Some(&s2),
    )?;

    let still_s2 = run_se_json(
        f.root.path(),
        &f.home,
        &f.repo,
        None,
        &["agent", "show", "worker"],
    )?;
    assert_eq!(still_s2["agent"]["value"]["session"]["session_id"], s2);
    assert_ne!(still_s2["agent"]["value"]["session"]["state"], "ended");

    fs::write(f.gate.join("release_turn"), "1")?;
    let stopped_s2 = wait_for_stop_if_idle_success(f, None, "s-retry-same-key")?;
    assert_eq!(stopped_s2["result"], "stopped", "{stopped_s2}");
    assert_eq!(stopped_s2["target"]["session_id"], s2, "{stopped_s2}");
    Ok(s2)
}

fn verify_same_key_replay_and_reuse(f: &ManagedFixture, prior_session: &str) -> Check {
    remove_if_present(&f.gate.join("turn_started"))?;
    remove_if_present(&f.gate.join("release_turn"))?;
    let s3 = launch_worker(f, Some("second held turn"), "l-busy-3")?;
    wait_for_file(&f.gate.join("turn_started"), Duration::from_secs(10))?;

    let replayed = ipc_owner_op(
        &f.home,
        Some(&f.project_id),
        "agent.stop",
        json!({
            "target_agent_id": f.worker_id,
            "if_idle": true,
            "idempotency_key": "s-retry-same-key",
        }),
        Some("s-retry-same-key"),
    )?;
    assert_eq!(replayed.value["result"], "stopped");
    assert_eq!(replayed.value["target"]["session_id"], prior_session);

    let reused = ipc_owner_op(
        &f.home,
        Some(&f.project_id),
        "agent.stop",
        json!({
            "target_agent_id": f.worker_id,
            "if_idle": false,
            "idempotency_key": "s-retry-same-key",
        }),
        Some("s-retry-same-key"),
    )
    .err()
    .ok_or("reusing stop key with different if_idle must refuse")?;
    assert_eq!(reused.code(), Code::UsageInvalidValue);
    assert_eq!(reused.committed(), ErrorCommitted::No);

    let still_s3 = run_se_json(
        f.root.path(),
        &f.home,
        &f.repo,
        None,
        &["agent", "show", "worker"],
    )?;
    assert_eq!(still_s3["agent"]["value"]["session"]["session_id"], s3);
    assert_ne!(still_s3["agent"]["value"]["session"]["state"], "ended");
    fs::write(f.gate.join("release_turn"), "1")?;
    let stopped_s3 = wait_for_stop_if_idle_success(f, Some(&s3), "s-stop-s3")?;
    assert_eq!(stopped_s3["result"], "stopped");
    Ok(())
}

fn verify_active_turn_and_idempotency(f: &ManagedFixture, wrong_session: &str) -> Check {
    let s2 = verify_active_turn_refusal(f, wrong_session)?;
    verify_same_key_replay_and_reuse(f, &s2)
}

fn verify_pending_tool_approval(f: &ManagedFixture) -> Check {
    fs::write(f.gate.join("mode"), "approve")?;
    remove_if_present(&f.gate.join("turn_started"))?;
    let s4 = launch_worker(f, Some("request tool approval"), "l-apr-4")?;
    wait_for_file(&f.gate.join("turn_started"), Duration::from_secs(10))?;

    let parsed_project: ProjectId = f.project_id.parse()?;
    let approval_id = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let list: ToolApprovalListOutput = serde_json::from_value(
                ipc_owner_external(
                    &f.home,
                    ExternalRequest::ToolApprovalList {
                        project: Some(parsed_project.clone()),
                    },
                )?
                .value,
            )?;
            if let Some(found) = list
                .approvals
                .iter()
                .find(|a| a.agent_id.as_str() == f.worker_id)
            {
                break found.approval_id.clone();
            }
            if Instant::now() >= deadline {
                return Err("timed out waiting for pending tool approval".into());
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    };

    let apr_busy = ipc_owner_op(
        &f.home,
        Some(&f.project_id),
        "agent.stop",
        json!({
            "target_agent_id": f.worker_id,
            "expected_session_id": s4,
            "if_idle": true,
            "idempotency_key": "s-apr-busy",
        }),
        Some("s-apr-busy"),
    )
    .err()
    .ok_or("agent.stop if_idle with pending tool approval must refuse")?;
    assert_stop_conflict(&apr_busy, StopConflictReason::AtWork, Some(&s4))?;

    let _ = ipc_owner_external(
        &f.home,
        ExternalRequest::ToolApprovalDecide {
            project: Some(parsed_project),
            target: approval_id,
            approve: false,
            exact_id: true,
            option_id: None,
            form_response: None,
            reason: Some("test deny".into()),
        },
    )?;

    let stopped_s4 = wait_for_stop_if_idle_success(f, Some(&s4), "s-apr-busy")?;
    assert_eq!(stopped_s4["result"], "stopped", "{stopped_s4}");
    Ok(())
}

fn verify_captain_non_owner_stop_if_idle(f: &ManagedFixture) -> Check {
    let _ = run_se_json(
        f.root.path(),
        &f.home,
        &f.repo,
        None,
        &["agent", "add", "lead", "--external"],
    )?;
    let _ = run_se_json(
        f.root.path(),
        &f.home,
        &f.repo,
        None,
        &["captain", "set", "lead"],
    )?;
    let parsed_project: ProjectId = f.project_id.parse()?;
    let (_witness, seat) = open_external_seat_on_home(&f.home, &parsed_project, "lead")?;

    fs::write(f.gate.join("mode"), "hold")?;
    remove_if_present(&f.gate.join("turn_started"))?;
    remove_if_present(&f.gate.join("release_turn"))?;
    let s5 = launch_worker(f, Some("captain busy check"), "l-cap-5")?;
    wait_for_file(&f.gate.join("turn_started"), Duration::from_secs(10))?;

    let ep = decode_endpoint(&fs::read(f.home.join("endpoint.json"))?)?;
    let opts = ClientOptions {
        expected_generation: Some(ep.generation),
        timeout: Duration::from_secs(15),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let mut cap_conn = BlockingIpcClient::connect_cold_authenticated(
        &ep,
        ClientCredential::ExternalSession(se_types::Secret::new(seat.capability.into_bytes())?),
        NonZeroU32::new(DEFAULT_REPLY_BYTES).ok_or("non-zero reply bytes")?,
        &opts,
    )?;
    assert!(
        cap_conn
            .negotiated()
            .capabilities
            .as_deref()
            .is_some_and(|caps| caps.iter().any(|c| c == CAPABILITY_AGENT_STOP_IF_IDLE)),
        "cold authenticated session handshake must advertise agent.stop_if_idle"
    );

    let send_captain_stop =
        |conn: &mut se_host::client::BlockingConnection, req_id: u64, key: &str| {
            conn.exchange(
                se_host::IpcEnvelope {
                    version: se_types::API_VERSION,
                    request_id: req_id,
                    generation: ep.generation,
                    authority: None,
                    presence: None,
                    cli_selections: Some(json!({ "project": f.project_id })),
                    request: se_host::IpcRequest::Operation(se_host::RawOperation {
                        name: "agent.stop".into(),
                        arguments: json!({
                            "target_agent_id": f.worker_id,
                            "expected_session_id": s5,
                            "if_idle": true,
                            "idempotency_key": key,
                        }),
                        key: Some(se_types::IdempotencyKey::new(key)?),
                    }),
                },
                &opts,
            )
        };

    let busy = send_captain_stop(&mut cap_conn, 1, "s-cap-stop")
        .err()
        .ok_or("captain agent.stop if_idle during active turn must refuse")?;
    assert_stop_conflict(&busy, StopConflictReason::AtWork, Some(&s5))?;

    fs::write(f.gate.join("release_turn"), "1")?;
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut req_id = 2u64;
    let stopped = loop {
        match send_captain_stop(&mut cap_conn, req_id, "s-cap-stop") {
            Ok(out) => break out.value,
            Err(err) if err.code() == Code::StateConflict && Instant::now() < deadline => {
                req_id += 1;
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(err) => return Err(format!("captain stop if_idle failed: {err}").into()),
        }
    };
    assert_eq!(stopped["result"], "stopped", "{stopped}");
    Ok(())
}

fn verify_stale_settled_job_does_not_mask_live_idle_external_seat(f: &ManagedFixture) -> Check {
    // Prior managed sessions on `worker` have settled jobs still retained in `self.jobs`.
    // Enable external mode, claim a live idle external seat E1 on `worker`, and stop with
    // `if_idle: true` WITHOUT `expected_session_id`: must report `unwitnessed` (`complete: false`),
    // never `already-stopped` for the stale prior managed session.
    let _ = run_se_json(
        f.root.path(),
        &f.home,
        &f.repo,
        None,
        &["config", "set", "agent.worker.external", "true"],
    )?;
    let parsed_project: ProjectId = f.project_id.parse()?;
    let (witness, seat) = open_external_seat_on_home(&f.home, &parsed_project, "worker")?;
    let _ = ipc_owner_external(
        &f.home,
        ExternalRequest::SessionActivity {
            project: Some(parsed_project.clone()),
            agent: Some("worker".into()),
            session_id: Some(seat.session_id.clone()),
            state: ActivityState::Idle,
        },
    )?;

    let stop_out = ipc_stop_if_idle(
        &f.home,
        &f.project_id,
        &f.worker_id,
        None,
        "s-stale-job-vs-ext",
    )?;
    assert_eq!(
        stop_out.value["result"], "unwitnessed",
        "stale settled job must not mask live idle external seat as already-stopped: {}",
        stop_out.value
    );
    assert_eq!(
        stop_out.value["complete"], false,
        "external unwitnessed stop must have complete=false: {}",
        stop_out.value
    );

    let show = run_se_json(
        f.root.path(),
        &f.home,
        &f.repo,
        None,
        &["agent", "show", "worker"],
    )?;
    assert_eq!(show["agent"]["value"]["external_seat"]["state"], "active");

    let _ = ipc_owner_external(
        &f.home,
        ExternalRequest::Revoke {
            project: Some(parsed_project),
            agent: "worker".into(),
        },
    )?;
    drop(witness);
    Ok(())
}

#[test]
fn agent_stop_if_idle_managed_active_turn_approval_and_preconditions() -> Check {
    let f = setup_managed_fixture()?;
    let wrong_session = SessionId::from_parts(1_700_000_000_000, [0x77; 10])?.to_string();
    verify_idle_stop_and_already_stopped(&f, &wrong_session)?;
    verify_active_turn_and_idempotency(&f, &wrong_session)?;
    verify_pending_tool_approval(&f)?;
    verify_captain_non_owner_stop_if_idle(&f)?;
    verify_stale_settled_job_does_not_mask_live_idle_external_seat(&f)
}

fn verify_busy_external_seat_refusals(
    root: &Path,
    home: &Path,
    repo: &Path,
    project_id: &str,
    agent_id: &str,
    ext_session: &str,
) -> Check {
    let wrong_session = SessionId::from_parts(1_700_000_000_000, [0x99; 10])?.to_string();
    let ext_busy = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": agent_id,
            "if_idle": true,
            "idempotency_key": "s-ext-busy",
        }),
        Some("s-ext-busy"),
    )
    .err()
    .ok_or("agent.stop if_idle on busy external seat must refuse")?;
    assert_stop_conflict(&ext_busy, StopConflictReason::AtWork, Some(ext_session))?;

    let show_busy = run_se_json(root, home, repo, None, &["agent", "show", "main"])?;
    assert_eq!(
        show_busy["agent"]["value"]["external_seat"]["state"],
        "active"
    );
    assert_eq!(
        show_busy["agent"]["value"]["external_seat"]["activity"],
        "busy"
    );

    let ext_wrong = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": agent_id,
            "expected_session_id": wrong_session,
            "if_idle": true,
            "idempotency_key": "s-ext-wrong",
        }),
        Some("s-ext-wrong"),
    )
    .err()
    .ok_or("wrong expected_session_id on busy external seat must refuse")?;
    assert_stop_conflict(
        &ext_wrong,
        StopConflictReason::AnotherSession,
        Some(ext_session),
    )
}

fn verify_idle_and_revoked_external_seat(
    home: &Path,
    project_id: &str,
    parsed_project: &ProjectId,
    agent_id: &str,
    seat_session: &SessionId,
    witness: se_host::client::BlockingConnection,
) -> Check {
    let ext_session = seat_session.to_string();
    let _ = ipc_owner_external(
        home,
        ExternalRequest::SessionActivity {
            project: Some(parsed_project.clone()),
            agent: Some("main".into()),
            session_id: Some(seat_session.clone()),
            state: ActivityState::Idle,
        },
    )?;
    let ext_idle = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": agent_id,
            "expected_session_id": ext_session,
            "if_idle": true,
            "idempotency_key": "s-ext-idle",
        }),
        Some("s-ext-idle"),
    )?;
    assert_eq!(
        ext_idle.value["result"], "unwitnessed",
        "{}",
        ext_idle.value
    );

    let _ = ipc_owner_external(
        home,
        ExternalRequest::Revoke {
            project: Some(parsed_project.clone()),
            agent: "main".into(),
        },
    )?;
    drop(witness);

    let ext_ended = ipc_owner_op(
        home,
        Some(project_id),
        "agent.stop",
        json!({
            "target_agent_id": agent_id,
            "expected_session_id": ext_session,
            "if_idle": true,
            "idempotency_key": "s-ext-ended",
        }),
        Some("s-ext-ended"),
    )?;
    assert_eq!(ext_ended.value["result"], "already-stopped");
    Ok(())
}

#[test]
fn agent_stop_if_idle_external_seat_busy_vs_idle() -> Check {
    let root = TempRoot::new("stop-if-idle-ext")?;
    let (home, repo) = (root.path().join("home"), root.path().join("repo"));
    fs::create_dir_all(&repo)?;

    let init = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &[
            "init",
            "--provider",
            "claude",
            "--external",
            "--no-provider-mcp",
        ],
    )?;
    let project_id = init["project"]["id"]
        .as_str()
        .ok_or("missing project id")?
        .to_owned();
    let agent_id = init["agent"]["id"]
        .as_str()
        .ok_or("missing agent id")?
        .to_owned();
    let _ = run_se_json(root.path(), &home, &repo, None, &["up"])?;

    let parsed_project: ProjectId = project_id.parse()?;
    let (witness, seat) = open_external_seat_on_home(&home, &parsed_project, "main")?;
    let ext_session = seat.session_id.to_string();

    let _ = ipc_owner_external(
        &home,
        ExternalRequest::SessionActivity {
            project: Some(parsed_project.clone()),
            agent: Some("main".into()),
            session_id: Some(seat.session_id.clone()),
            state: ActivityState::Busy,
        },
    )?;
    verify_busy_external_seat_refusals(
        root.path(),
        &home,
        &repo,
        &project_id,
        &agent_id,
        &ext_session,
    )?;
    verify_idle_and_revoked_external_seat(
        &home,
        &project_id,
        &parsed_project,
        &agent_id,
        &seat.session_id,
        witness,
    )
}
