//! Protocol and workspace-boundary tests for Antigravity ACP features:
//! - non-interactive `authenticate` retry on `-32000` (session/new and session/load)
//! - `session/set_mode` enforcement and post-switch drift guard
//! - `session/set_config_option` (`thought_level` / `reasoning_effort`)
//! - Antigravity PascalCase tool inputs (`Path`, `TargetFile`, `CommandLine`, `Cwd`, `call_mcp_tool`)
#![cfg(feature = "listener")]

use se_config::config_policy::{ApprovalMode, LaunchPermissions, Preset};
use se_harness::{
    CallContext, HostFuture, ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport,
    SessionIdentity, StreamRead, StreamWrite,
    acp::{
        CapturedMessage, Connection, OpenRequest, PermissionPolicy, Session, WorkspaceAccess,
        WorkspaceCheck,
    },
};
use se_types::{Generation, Result};
use serde_json::{Value, json};
use std::{
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;

type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct FakeIo {
    writes: Mutex<Vec<Value>>,
    output: mpsc::UnboundedSender<StreamRead>,
    error: mpsc::UnboundedSender<StreamRead>,
    output_read: tokio::sync::Mutex<mpsc::UnboundedReceiver<StreamRead>>,
    error_read: tokio::sync::Mutex<mpsc::UnboundedReceiver<StreamRead>>,
}

fn fault(reason: &str) -> se_types::SeError {
    se_core::scope::unreadable("synthetic antigravity protocol I/O", reason)
}

impl FakeIo {
    fn new() -> Arc<Self> {
        let (output, output_read) = mpsc::unbounded_channel();
        let (error, error_read) = mpsc::unbounded_channel();
        Arc::new(Self {
            writes: Mutex::new(Vec::new()),
            output,
            error,
            output_read: tokio::sync::Mutex::new(output_read),
            error_read: tokio::sync::Mutex::new(error_read),
        })
    }
    fn emit(&self, value: Value) -> Check {
        let mut bytes = serde_json::to_vec(&value)?;
        bytes.push(b'\n');
        self.output
            .send(StreamRead::Bytes(bytes))
            .map_err(|_| "stdout closed")?;
        Ok(())
    }
    async fn write(&self, index: usize) -> Check<Value> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(item) = self
                .writes
                .lock()
                .map_err(|_| "poisoned")?
                .get(index)
                .cloned()
            {
                return Ok(item);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("timed out waiting for write[{index}]").into());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl ProviderIoPlatform for FakeIo {
    fn open(&self, _: &se_proc::OwnedProcess, _: &SessionIdentity) -> Result<ProviderIo> {
        Err(fault("no native process in protocol test"))
    }
    fn read<'a>(
        &'a self,
        _: &'a ProviderTransport,
        stream: ProviderStream,
        _: NonZeroU32,
        _: CallContext,
    ) -> HostFuture<'a, StreamRead> {
        Box::pin(async move {
            let receiver = match stream {
                ProviderStream::Output => &self.output_read,
                ProviderStream::Error => &self.error_read,
                ProviderStream::Input => return Err(fault("input cannot be read")),
            };
            Ok(receiver
                .lock()
                .await
                .recv()
                .await
                .unwrap_or(StreamRead::Eof))
        })
    }
    fn write<'a>(
        &'a self,
        _: &'a ProviderTransport,
        bytes: Vec<u8>,
        _: CallContext,
    ) -> HostFuture<'a, StreamWrite> {
        Box::pin(async move {
            let length = u32::try_from(bytes.len()).map_err(|_| fault("frame too large"))?;
            let value =
                serde_json::from_slice(&bytes).map_err(|_| fault("invalid outgoing frame"))?;
            self.writes
                .lock()
                .map_err(|_| fault("poisoned fixture"))?
                .push(value);
            Ok(StreamWrite {
                completed_bytes: length,
                failure: None,
            })
        })
    }
    fn finish_input<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn close<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
        Box::pin(async {
            let _ = self.output.send(StreamRead::Eof);
            let _ = self.error.send(StreamRead::Eof);
            Ok(())
        })
    }
}

fn cx() -> Result<CallContext> {
    Ok(CallContext::new(
        Generation::new(1)?,
        Duration::from_secs(5),
    ))
}

async fn new_session(policy: PermissionPolicy) -> Check<(Arc<FakeIo>, Arc<Session>)> {
    let io = FakeIo::new();
    let (conn, incoming) = Connection::open(
        io.clone(),
        ProviderTransport::console(),
        Generation::new(1)?,
    )
    .await;
    let session = Session::retain(
        conn,
        incoming,
        policy,
        WorkspaceAccess::ReadWrite,
        Arc::new(|| Box::pin(async { false })),
    )
    .await;
    Ok((io, session))
}

async fn init_antigravity(io: &Arc<FakeIo>, session: &Arc<Session>) -> Check {
    let s = session.clone();
    let c = cx()?;
    let task = tokio::spawn(async move { s.initialize(c).await });
    let req = io.write(0).await?;
    assert_eq!(req["method"], "initialize");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "protocolVersion": 1,
            "agentCapabilities": {
                "loadSession": true,
                "mcpCapabilities": {"http": true}
            },
            "authMethods": [
                {"id": "oauth-personal", "name": "Continue with Google"},
                {"id": "gemini-api-key", "name": "Gemini API key"},
                {"id": "agent-platform", "name": "Agent Platform"}
            ]
        }
    }))?;
    task.await??;
    Ok(())
}

#[tokio::test]
async fn open_with_auth_retries_once_on_32000_and_switches_auto_to_default() -> Check {
    let (io, session) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io, &session).await?;
    assert_eq!(
        session.auth_methods()?,
        vec!["oauth-personal", "gemini-api-key", "agent-platform"]
    );

    let s = session.clone();
    let c = cx()?;
    let op = tokio::spawn(async move {
        s.open_with_request(
            OpenRequest {
                cwd: "/synthetic/workspace",
                mcp_servers: vec![],
                previous: None,
                required_mode: "default",
                unadvertised_http_mcp: false,
                auth_method: Some("gemini-api-key"),
            },
            c,
        )
        .await
    });

    // Attempt 1: session/new fails with -32000 Authentication required
    let req1 = io.write(1).await?;
    assert_eq!(req1["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "error": {"code": -32000, "message": "Authentication required"}
    }))?;

    // Automatic authenticate("gemini-api-key")
    let req2 = io.write(2).await?;
    assert_eq!(req2["method"], "authenticate");
    assert_eq!(req2["params"]["methodId"], "gemini-api-key");
    io.emit(json!({"jsonrpc": "2.0", "id": req2["id"], "result": {}}))?;

    // Attempt 2: session/new starts in "auto" mode and advertises "default"
    let req3 = io.write(3).await?;
    assert_eq!(req3["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req3["id"],
        "result": {
            "sessionId": "agy-conv-1",
            "modes": {
                "currentModeId": "auto",
                "availableModes": [
                    {"id": "default", "name": "Default"},
                    {"id": "auto", "name": "Auto"},
                    {"id": "plan", "name": "Plan"}
                ]
            },
            "configOptions": [
                {
                    "id": "thought_level",
                    "category": "thought_level",
                    "type": "select",
                    "currentValue": "low",
                    "options": [{"value": "low"}, {"value": "high"}]
                }
            ]
        }
    }))?;

    // StateEngine enforces required mode via session/set_mode("default")
    let req4 = io.write(4).await?;
    assert_eq!(req4["method"], "session/set_mode");
    assert_eq!(req4["params"]["sessionId"], "agy-conv-1");
    assert_eq!(req4["params"]["modeId"], "default");
    io.emit(json!({"jsonrpc": "2.0", "id": req4["id"], "result": {}}))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "agy-conv-1",
            "update": {"sessionUpdate": "current_mode_update", "currentModeId": "default"}
        }
    }))?;

    let conv = op.await??;
    assert_eq!(conv, "agy-conv-1");
    assert_eq!(session.observe()?.current_mode.as_deref(), Some("default"));

    verify_effort_and_mode_drift(&io, &session, "agy-conv-1", 5).await
}

async fn verify_effort_and_mode_drift(
    io: &Arc<FakeIo>,
    session: &Arc<Session>,
    conversation: &str,
    next_write: usize,
) -> Check {
    let s2 = session.clone();
    let c2 = cx()?;
    let eff = tokio::spawn(async move { s2.set_reasoning_effort("high", c2).await });
    let req = io.write(next_write).await?;
    assert_eq!(req["method"], "session/set_config_option");
    assert_eq!(req["params"]["configId"], "thought_level");
    assert_eq!(req["params"]["value"], "high");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "configOptions": [{
                "id": "thought_level",
                "category": "thought_level",
                "type": "select",
                "currentValue": "high"
            }]
        }
    }))?;
    eff.await??;

    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": conversation,
            "update": {"sessionUpdate": "current_mode_update", "currentModeId": "auto"}
        }
    }))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(failure) = session.observe()?.failure {
            assert!(
                failure.message().contains("changed to Some(\"auto\")"),
                "unexpected drift failure: {}",
                failure.message()
            );
            return Ok(());
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "drift was not caught"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn open_with_auth_retries_session_load_and_verifies_replay() -> Check {
    let (io, session) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io, &session).await?;

    let expected = vec![
        CapturedMessage {
            role: "user".into(),
            text: "remember code word".into(),
        },
        CapturedMessage {
            role: "assistant".into(),
            text: "noted".into(),
        },
    ];
    let s = session.clone();
    let c = cx()?;
    let op = tokio::spawn(async move {
        s.open_with_request(
            OpenRequest {
                cwd: "/synthetic/workspace",
                mcp_servers: vec![],
                previous: Some(("agy-conv-2", expected)),
                required_mode: "default",
                unadvertised_http_mcp: false,
                auth_method: Some("gemini-api-key"),
            },
            c,
        )
        .await
    });

    let req1 = io.write(1).await?;
    assert_eq!(req1["method"], "session/load");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "error": {"code": -32000, "message": "Authentication required"}
    }))?;

    let req2 = io.write(2).await?;
    assert_eq!(req2["method"], "authenticate");
    io.emit(json!({"jsonrpc": "2.0", "id": req2["id"], "result": {}}))?;

    let req3 = io.write(3).await?;
    assert_eq!(req3["method"], "session/load");
    assert_eq!(req3["params"]["sessionId"], "agy-conv-2");
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "agy-conv-2",
            "update": {"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "remember code word"}}
        }
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "agy-conv-2",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "noted"}}
        }
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req3["id"],
        "result": {
            "modes": {
                "currentModeId": "default",
                "availableModes": [{"id": "default"}]
            }
        }
    }))?;

    let conv = op.await??;
    assert_eq!(conv, "agy-conv-2");
    Ok(())
}

#[tokio::test]
async fn required_mode_absent_from_available_modes_fails_closed() -> Check {
    let (io, session) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io, &session).await?;

    let s = session.clone();
    let c = cx()?;
    let op = tokio::spawn(async move {
        s.open_with_request(
            OpenRequest {
                cwd: "/synthetic/workspace",
                mcp_servers: vec![],
                previous: None,
                required_mode: "default",
                unadvertised_http_mcp: false,
                auth_method: None,
            },
            c,
        )
        .await
    });

    let req1 = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {
            "sessionId": "agy-conv-3",
            "modes": {
                "currentModeId": "auto",
                "availableModes": [{"id": "auto"}]
            }
        }
    }))?;

    let err = op
        .await?
        .err()
        .ok_or("missing required mode must fail closed")?;
    assert!(
        err.body
            .message()
            .contains("Configured native mode \"default\""),
        "unexpected error: {}",
        err.body.message()
    );
    assert!(
        session.observe()?.failure.is_some(),
        "failed mode check must poison session"
    );
    Ok(())
}

#[tokio::test]
async fn set_reasoning_effort_fails_closed_when_unadvertised_or_rejected() -> Check {
    let (io, session) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io, &session).await?;

    let s = session.clone();
    let c = cx()?;
    let op = tokio::spawn(async move {
        s.open("/synthetic/workspace", vec![], None, "", false, c)
            .await
    });
    let req1 = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {"sessionId": "agy-conv-4"}
    }))?;
    op.await??;

    let err = session
        .set_reasoning_effort("high", cx()?)
        .await
        .err()
        .ok_or("unadvertised thought_level must fail closed")?;
    assert!(
        err.body.message().contains("thought_level"),
        "unexpected error: {}",
        err.body.message()
    );
    Ok(())
}

#[test]
fn antigravity_pascal_case_tool_summaries_and_mcp_policy_work() {
    let locked = PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Locked,
        network: true,
        approval: ApprovalMode::OwnerQueue,
    });
    let default = PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Default,
        network: true,
        approval: ApprovalMode::OwnerQueue,
    });

    // Antigravity call_mcp_tool targeting stateengine is allowed even on locked
    let se_mcp = json!({
        "kind": "other",
        "title": "call_mcp_tool",
        "rawInput": {
            "ServerName": "stateengine",
            "ToolName": "stateengine_project_status"
        }
    });
    assert!(locked.decide(&se_mcp).is_ok());

    // Antigravity _meta.antigravity.mcp targeting stateengine is allowed, third-party refused
    let meta_se = json!({
        "kind": "other",
        "title": "mcp tool",
        "_meta": {"antigravity": {"mcp": {"server": "stateengine", "tool": "stateengine_mail_send"}}}
    });
    assert!(locked.decide(&meta_se).is_ok());
    let meta_other = json!({
        "kind": "other",
        "title": "mcp tool",
        "_meta": {"antigravity": {"mcp": {"server": "github", "tool": "create_issue"}}}
    });
    assert!(locked.decide(&meta_other).is_err());

    // Antigravity edit_file / write_file with PascalCase Path & CommandLine summaries
    let agy_edit = json!({
        "kind": "edit",
        "title": "write_file",
        "rawInput": {"Path": "/tmp/outside.txt", "Content": "hello"}
    });
    assert!(default.needs_workspace_check(&agy_edit));
    assert!(
        default
            .decide_with_workspace(&agy_edit, WorkspaceCheck::OutsideOrUnverified)
            .is_err()
    );
    assert!(
        default
            .decide_with_workspace(&agy_edit, WorkspaceCheck::Contained)
            .is_ok()
    );
    let desc = se_harness::acp::describe_tool_call(&agy_edit).unwrap_or_default();
    assert!(
        desc.contains("/tmp/outside.txt"),
        "expected Path in summary: {desc}"
    );

    let agy_cmd = json!({
        "kind": "execute",
        "title": "run_command",
        "rawInput": {"CommandLine": "cargo test --locked", "Cwd": "/repo"}
    });
    let cmd_desc = se_harness::acp::describe_tool_call(&agy_cmd).unwrap_or_default();
    assert_eq!(cmd_desc, "command: cargo test --locked");

    let agy_fetch = json!({
        "kind": "fetch",
        "title": "read_url",
        "rawInput": {"Url": "https://example.com/docs"}
    });
    let fetch_desc = se_harness::acp::describe_tool_call(&agy_fetch).unwrap_or_default();
    assert!(
        fetch_desc.contains("https://example.com/docs"),
        "{fetch_desc}"
    );
}

#[tokio::test]
async fn antigravity_pascal_case_path_enforces_workspace_boundary_on_default() -> Check {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let root = std::env::temp_dir().join(format!("se-agy-ws-{}-{nonce}", std::process::id()));
    let workspace = root.join("repo");
    let outside = root.join("outside.txt");
    std::fs::create_dir_all(&workspace)?;
    let inside = workspace.join("inside.txt");

    let default = PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Default,
        network: true,
        approval: ApprovalMode::OwnerQueue,
    });
    let (io, session) = new_session(default).await?;
    init_antigravity(&io, &session).await?;

    let ws_str = workspace.to_str().ok_or("utf8 workspace")?.to_owned();
    let s = session.clone();
    let c = cx()?;
    let open =
        tokio::spawn(async move { s.open(&ws_str, vec![], None, "default", false, c).await });
    let req1 = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {"sessionId": "agy-ws-1", "modes": {"currentModeId": "default"}}
    }))?;
    open.await??;

    let _prompt_id = session
        .prompt("k1".into(), "edit files".into(), cx()?)
        .await?;
    let _prompt_req = io.write(2).await?;

    // 1) In-workspace Antigravity write_file with PascalCase `Path` is auto-approved
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": "perm-in",
        "method": "session/request_permission",
        "params": {
            "sessionId": "agy-ws-1",
            "toolCall": {
                "toolCallId": "tc-1",
                "kind": "edit",
                "title": "write_file",
                "rawInput": {"Path": inside.display().to_string(), "Content": "ok"}
            },
            "options": [
                {"optionId": "allow", "name": "Allow once", "kind": "allow_once"},
                {"optionId": "deny", "name": "Deny", "kind": "reject_once"}
            ]
        }
    }))?;
    let allow_resp = io.write(3).await?;
    assert_eq!(allow_resp["id"], "perm-in");
    assert_eq!(allow_resp["result"]["outcome"]["optionId"], "allow");

    // 2) Outside-workspace Antigravity write_file with PascalCase `Path` parks for Owner approval
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": "perm-out",
        "method": "session/request_permission",
        "params": {
            "sessionId": "agy-ws-1",
            "toolCall": {
                "toolCallId": "tc-2",
                "kind": "edit",
                "title": "write_file",
                "rawInput": {"Path": outside.display().to_string(), "Content": "nope"}
            },
            "options": [
                {"optionId": "allow", "name": "Allow once", "kind": "allow_once"},
                {"optionId": "deny", "name": "Deny", "kind": "reject_once"}
            ]
        }
    }))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let pending = session.pending_approvals()?;
        if let Some(item) = pending.first() {
            assert!(
                item.summary.contains("outside.txt"),
                "pending approval summary should name outside file: {}",
                item.summary
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "outside edit was not parked"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}
