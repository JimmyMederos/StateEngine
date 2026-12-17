//! Protocol and workspace-boundary tests for Antigravity ACP features:
//! - non-interactive `authenticate` retry on `-32000` (session/new and session/load)
//! - `session/set_mode` enforcement, switch-window drift, and `config_option_update` drift
//! - `session/set_config_option` (`thought_level` / `reasoning_effort`)
//! - case/underscore-normalized tool inputs (`Path`/`To`/`Target`/`Dest`/`Arguments`/`CommandLine`)
#![cfg(feature = "listener")]

use se_config::config_policy::{ApprovalMode, LaunchPermissions, Preset};
use se_harness::{
    CallContext, HostFuture, ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport,
    SessionIdentity, StreamRead, StreamWrite,
    acp::{
        CapturedMessage, Connection, OpenAuth, OpenRequest, PermissionPolicy, Session,
        WorkspaceAccess, WorkspaceCheck,
    },
};
use se_types::{Generation, Result};
use serde_json::{Value, json};
use std::{
    num::NonZeroU32,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;

type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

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

async fn wait_for_failure(session: &Arc<Session>) -> Check<String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(failure) = session.observe()?.failure {
            return Ok(failure.message());
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected session failure"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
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
                auth_method: OpenAuth::Advertised("gemini-api-key"),
            },
            c,
        )
        .await
    });

    let req1 = io.write(1).await?;
    assert_eq!(req1["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "error": {"code": -32000, "message": "Authentication required"}
    }))?;

    let req2 = io.write(2).await?;
    assert_eq!(req2["method"], "authenticate");
    assert_eq!(req2["params"]["methodId"], "gemini-api-key");
    io.emit(json!({"jsonrpc": "2.0", "id": req2["id"], "result": {}}))?;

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
            "configOptions": [{
                "id": "thought_level",
                "category": "thought_level",
                "type": "select",
                "currentValue": "low",
                "options": [{"value": "low"}, {"value": "high"}]
            }]
        }
    }))?;

    let req4 = io.write(4).await?;
    assert_eq!(req4["method"], "session/set_mode");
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

    assert_eq!(op.await??, "agy-conv-1");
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

    // Mode drift reported only via config_option_update (without current_mode_update) fails closed
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": conversation,
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": [{
                    "id": "mode",
                    "category": "mode",
                    "type": "select",
                    "currentValue": "accept-edits"
                }]
            }
        }
    }))?;
    let msg = wait_for_failure(session).await?;
    assert!(
        msg.contains("changed to Some(\"accept-edits\")"),
        "unexpected config_option drift failure: {msg}"
    );
    Ok(())
}

#[tokio::test]
async fn open_with_auth_retries_session_load_and_rejects_second_32000_or_auth_error() -> Check {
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
                auth_method: OpenAuth::Advertised("gemini-api-key"),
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
        "result": {"modes": {"currentModeId": "default", "availableModes": [{"id": "default"}]}}
    }))?;
    assert_eq!(op.await??, "agy-conv-2");

    // Failed authenticate (-32603) fails closed with ACP authentication error
    let (io2, session2) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io2, &session2).await?;
    let s2 = session2.clone();
    let c2 = cx()?;
    let op2 = tokio::spawn(async move {
        s2.open_with_request(
            OpenRequest {
                cwd: "/synthetic/workspace",
                mcp_servers: vec![],
                previous: None,
                required_mode: "",
                unadvertised_http_mcp: false,
                auth_method: OpenAuth::Advertised("agent-platform"),
            },
            c2,
        )
        .await
    });
    let r1 = io2.write(1).await?;
    io2.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32000, "message": "Authentication required"}}))?;
    let r2 = io2.write(2).await?;
    assert_eq!(r2["method"], "authenticate");
    io2.emit(
        json!({"jsonrpc": "2.0", "id": r2["id"], "error": {"code": -32603, "message": "no ADC"}}),
    )?;
    let err2 = op2.await?.err().ok_or("failed authenticate must error")?;
    assert!(
        err2.body
            .message()
            .starts_with("Cannot read ACP authentication:"),
        "{}",
        err2.body.message()
    );
    verify_second_32000_does_not_loop().await
}

async fn verify_second_32000_does_not_loop() -> Check {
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
                required_mode: "",
                unadvertised_http_mcp: false,
                auth_method: OpenAuth::Advertised("gemini-api-key"),
            },
            c,
        )
        .await
    });
    let r1 = io.write(1).await?;
    assert_eq!(r1["method"], "session/new");
    io.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32000, "message": "Authentication required"}}))?;
    let r2 = io.write(2).await?;
    assert_eq!(r2["method"], "authenticate");
    io.emit(json!({"jsonrpc": "2.0", "id": r2["id"], "result": {}}))?;
    let r3 = io.write(3).await?;
    assert_eq!(r3["method"], "session/new");
    io.emit(json!({"jsonrpc": "2.0", "id": r3["id"], "error": {"code": -32000, "message": "Authentication required"}}))?;
    let err = op.await?.err().ok_or("second -32000 must fail closed")?;
    assert!(
        err.body.message().starts_with("Cannot read ACP operation:")
            && err.body.message().contains("-32000"),
        "{}",
        err.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn set_mode_rejects_switch_window_drift_null_mode_and_unsupported_method() -> Check {
    // 1) Concurrent current_mode_update "auto" during set_mode must NOT be masked by response "default"
    let (io, session) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io, &session).await?;
    let s = session.clone();
    let c = cx()?;
    let op = tokio::spawn(async move {
        s.open("/synthetic/workspace", vec![], None, "default", false, c)
            .await
    });
    let r1 = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": r1["id"],
        "result": {
            "sessionId": "agy-drift-1",
            "modes": {"currentModeId": "auto", "availableModes": [{"id": "default"}, {"id": "auto"}]}
        }
    }))?;
    let r2 = io.write(2).await?;
    assert_eq!(r2["method"], "session/set_mode");
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "agy-drift-1", "update": {"sessionUpdate": "current_mode_update", "currentModeId": "auto"}}
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": r2["id"],
        "result": {"modes": {"currentModeId": "default"}}
    }))?;
    let err = op.await?.err().ok_or("concurrent drift must fail closed")?;
    assert!(
        err.body.message().contains("ACP policy:"),
        "{}",
        err.body.message()
    );
    assert!(session.observe()?.failure.is_some());

    // 2) Missing/null currentModeId update during set_mode must fail closed
    let (io2, session2) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io2, &session2).await?;
    let s2 = session2.clone();
    let c2 = cx()?;
    let op2 = tokio::spawn(async move {
        s2.open("/synthetic/workspace", vec![], None, "default", false, c2)
            .await
    });
    let r1 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": r1["id"],
        "result": {
            "sessionId": "agy-drift-2",
            "modes": {"currentModeId": "auto", "availableModes": [{"id": "default"}, {"id": "auto"}]}
        }
    }))?;
    let r2 = io2.write(2).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "agy-drift-2", "update": {"sessionUpdate": "current_mode_update", "currentModeId": null}}
    }))?;
    io2.emit(json!({"jsonrpc": "2.0", "id": r2["id"], "result": {}}))?;
    assert!(
        op2.await?.is_err(),
        "null mode update during switch must fail closed"
    );
    assert!(session2.observe()?.failure.is_some());

    // 3) Unsupported session/set_mode (-32601) fails closed and poisons session
    let (io3, session3) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io3, &session3).await?;
    let s3 = session3.clone();
    let c3 = cx()?;
    let op3 = tokio::spawn(async move {
        s3.open("/synthetic/workspace", vec![], None, "default", false, c3)
            .await
    });
    let r1 = io3.write(1).await?;
    io3.emit(json!({
        "jsonrpc": "2.0",
        "id": r1["id"],
        "result": {"sessionId": "agy-drift-3", "modes": {"currentModeId": "auto"}}
    }))?;
    let r2 = io3.write(2).await?;
    io3.emit(json!({"jsonrpc": "2.0", "id": r2["id"], "error": {"code": -32601, "message": "not found"}}))?;
    let err3 = op3.await?.err().ok_or("unsupported set_mode must fail")?;
    assert!(
        err3.body
            .message()
            .contains("does not support ACP session/set_mode"),
        "{}",
        err3.body.message()
    );
    assert!(session3.observe()?.failure.is_some());
    Ok(())
}

#[tokio::test]
async fn set_reasoning_effort_fails_closed_on_unadvertised_empty_reply_or_rejection() -> Check {
    // 1) Unadvertised thought_level fails closed and poisons session
    let (io, session) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io, &session).await?;
    let s = session.clone();
    let c = cx()?;
    let op = tokio::spawn(async move {
        s.open("/synthetic/workspace", vec![], None, "", false, c)
            .await
    });
    let req1 = io.write(1).await?;
    io.emit(json!({"jsonrpc": "2.0", "id": req1["id"], "result": {"sessionId": "agy-eff-1"}}))?;
    op.await??;
    let err = session
        .set_reasoning_effort("high", cx()?)
        .await
        .err()
        .ok_or("unadvertised thought_level must fail closed")?;
    assert!(
        err.body.message().contains("thought_level"),
        "{}",
        err.body.message()
    );
    assert!(session.observe()?.failure.is_some());

    // 2) Empty `{}` reply without configOptions proof fails closed
    let (io2, session2) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io2, &session2).await?;
    let s2 = session2.clone();
    let c2 = cx()?;
    let op2 = tokio::spawn(async move {
        s2.open("/synthetic/workspace", vec![], None, "", false, c2)
            .await
    });
    let req1 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {
            "sessionId": "agy-eff-2",
            "configOptions": [{
                "id": "thought_level",
                "category": "thought_level",
                "currentValue": "low",
                "options": [{"value": "low"}, {"value": "high"}]
            }]
        }
    }))?;
    op2.await??;
    let s2b = session2.clone();
    let c2b = cx()?;
    let eff2 = tokio::spawn(async move { s2b.set_reasoning_effort("high", c2b).await });
    let req2 = io2.write(2).await?;
    io2.emit(json!({"jsonrpc": "2.0", "id": req2["id"], "result": {}}))?;
    assert!(eff2.await?.is_err(), "empty {{}} reply must fail closed");
    assert!(session2.observe()?.failure.is_some());

    // 3) `-32602` rejection surfaces previously advertised thought_level values
    let (io3, session3) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io3, &session3).await?;
    let s3 = session3.clone();
    let c3 = cx()?;
    let op3 = tokio::spawn(async move {
        s3.open("/synthetic/workspace", vec![], None, "", false, c3)
            .await
    });
    let req1 = io3.write(1).await?;
    io3.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {
            "sessionId": "agy-eff-3",
            "configOptions": [{
                "id": "thought_level",
                "category": "thought_level",
                "currentValue": "low",
                "options": [{"value": "low"}, {"value": "high"}]
            }]
        }
    }))?;
    op3.await??;
    let s3b = session3.clone();
    let c3b = cx()?;
    let eff3 = tokio::spawn(async move { s3b.set_reasoning_effort("max", c3b).await });
    let req2 = io3.write(2).await?;
    io3.emit(json!({"jsonrpc": "2.0", "id": req2["id"], "error": {"code": -32602, "message": "unsupported"}}))?;
    let err3 = eff3.await?.err().ok_or("-32602 rejection must fail")?;
    assert!(
        err3.body.message().contains("[\"low\", \"high\"]"),
        "expected advertised values on rejection: {}",
        err3.body.message()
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

    let se_mcp = json!({
        "kind": "other",
        "title": "call_mcp_tool",
        "rawInput": {"ServerName": "stateengine", "ToolName": "stateengine_project_status"}
    });
    assert!(locked.decide(&se_mcp).is_ok());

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
    assert!(desc.contains("/tmp/outside.txt"), "{desc}");

    let agy_cmd = json!({
        "kind": "execute",
        "title": "run_command",
        "rawInput": {"CommandLine": "cargo test --locked", "Cwd": "/repo"}
    });
    assert_eq!(
        se_harness::acp::describe_tool_call(&agy_cmd).as_deref(),
        Some("command: cargo test --locked")
    );

    let agy_patch = json!({
        "kind": "edit",
        "title": "apply_patch",
        "rawInput": {"Patch": "*** Begin Patch\n*** Update File: src/lib.rs\n*** End Patch"}
    });
    let patch_desc = se_harness::acp::describe_tool_call(&agy_patch).unwrap_or_default();
    assert!(patch_desc.contains("src/lib.rs"), "{patch_desc}");
}

fn emit_permission_request(io: &FakeIo, req_id: &str, tool_call: Value) -> Check {
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "session/request_permission",
        "params": {
            "sessionId": "agy-ws-1",
            "toolCall": tool_call,
            "options": [
                {"optionId": "allow", "name": "Allow once", "kind": "allow_once"},
                {"optionId": "deny", "name": "Deny", "kind": "reject_once"}
            ]
        }
    }))
}

async fn wait_for_pending_approvals(session: &Session, expected: usize, req_id: &str) -> Check {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if session.pending_approvals()?.len() >= expected {
            return Ok(());
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{req_id} was auto-approved instead of parking for Owner"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

type BypassCase = (
    &'static str,
    &'static str,
    Value,
    Option<Value>,
    Vec<String>,
);

fn outside_bypass_cases(in_str: &str, out_str: &str, out_dir: &str) -> Vec<BypassCase> {
    let huge_cmd = format!("echo {} tail-marker", "x".repeat(1200));
    vec![
        (
            "perm-to",
            "move",
            json!({"Path": in_str, "To": out_str}),
            None,
            vec![out_str.to_owned()],
        ),
        (
            "perm-target",
            "move",
            json!({"Path": in_str, "Target": out_str}),
            None,
            vec![out_str.to_owned()],
        ),
        (
            "perm-dest",
            "move",
            json!({"Path": in_str, "Dest": out_str}),
            None,
            vec![out_str.to_owned()],
        ),
        (
            "perm-args",
            "edit",
            json!({"Arguments": {"Path": out_str}}),
            Some(json!([{"path": in_str}])),
            vec![out_str.to_owned()],
        ),
        (
            "perm-diff-nohdr",
            "edit",
            json!({"path": out_str, "diff": "@@ -1 +1 @@\n-old\n+new\n"}),
            None,
            vec![out_str.to_owned()],
        ),
        (
            "perm-diff-insidehdr",
            "edit",
            json!({"path": out_str, "diff": "--- a/inside.txt\n+++ b/inside.txt\n@@ -1 +1 @@\n-old\n+new\n"}),
            None,
            vec![out_str.to_owned()],
        ),
        (
            "perm-many-paths",
            "move",
            json!({"paths": ["a.txt", "b.txt", "c.txt", "d.txt", "e.txt", out_str]}),
            None,
            vec![out_str.to_owned()],
        ),
        (
            "perm-cmd-path",
            "edit",
            json!({"command": "create", "path": out_str}),
            None,
            vec![out_str.to_owned(), "command: create".to_owned()],
        ),
        (
            "perm-code-path",
            "edit",
            json!({"code": "fn main() {}", "path": out_str}),
            None,
            vec![out_str.to_owned(), "code: fn main() {}".to_owned()],
        ),
        (
            "perm-cwd-cmd",
            "delete",
            json!({"command": "rm -rf build ../keys", "cwd": out_dir}),
            None,
            vec![
                out_dir.to_owned(),
                "command: rm -rf build ../keys".to_owned(),
            ],
        ),
        (
            "perm-huge-cmd-path",
            "edit",
            json!({"command": huge_cmd, "path": out_str}),
            None,
            vec![out_str.to_owned(), "command: echo xxx".to_owned()],
        ),
        (
            "perm-dir-diff",
            "edit",
            json!({"directory": out_dir, "path": "f.txt", "diff": "@@ -1 +1 @@\n-old\n+new\n"}),
            None,
            vec![out_dir.to_owned()],
        ),
        (
            "perm-cwd-diff",
            "edit",
            json!({"cwd": out_dir, "path": "f.txt", "diff": "@@ -1 +1 @@\n-old\n+new\n"}),
            None,
            vec![out_dir.to_owned()],
        ),
    ]
}

#[tokio::test]
async fn mixed_pascal_case_and_arguments_keys_enforce_workspace_boundary() -> Check {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let root = TempDirGuard(
        std::env::temp_dir().join(format!("se-agy-ws-{}-{nonce}", std::process::id())),
    );
    let workspace = root.0.join("repo");
    let outside = root.0.join("outside.txt");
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

    emit_permission_request(
        &io,
        "perm-in",
        json!({
            "toolCallId": "tc-in",
            "kind": "edit",
            "title": "write_file",
            "rawInput": {"Path": inside.display().to_string(), "Content": "ok"}
        }),
    )?;
    let allow_resp = io.write(3).await?;
    assert_eq!(allow_resp["id"], "perm-in");
    assert_eq!(allow_resp["result"]["outcome"]["optionId"], "allow");

    let in_str = inside.display().to_string();
    let out_str = outside.display().to_string();
    let out_dir = root.0.join("outside-dir");
    std::fs::create_dir_all(&out_dir)?;
    let out_dir_str = out_dir.display().to_string();
    let bypass_cases = outside_bypass_cases(&in_str, &out_str, &out_dir_str);
    let total = bypass_cases.len();
    let mut expected_needles = Vec::with_capacity(total);
    for (idx, (req_id, kind, raw_input, locations, needles)) in bypass_cases.into_iter().enumerate()
    {
        let mut tool_call = json!({
            "toolCallId": format!("tc-{idx}"),
            "kind": kind,
            "title": "edit_tool",
            "rawInput": raw_input,
        });
        if let Some(locs) = locations {
            tool_call["locations"] = locs;
        }
        emit_permission_request(&io, req_id, tool_call)?;
        wait_for_pending_approvals(&session, idx + 1, req_id).await?;
        expected_needles.push((req_id, needles));
    }
    let pending = session.pending_approvals()?;
    assert_eq!(pending.len(), total);
    for (approval, (req_id, needles)) in pending.iter().zip(&expected_needles) {
        assert!(
            approval.summary.len() <= 1024,
            "approval {req_id} exceeded 1024-byte cap: {}",
            approval.summary.len()
        );
        for needle in needles {
            assert!(
                approval.summary.contains(needle),
                "approval {req_id} ({}) summary hid expected {needle:?}: {}",
                approval.harness_request_id,
                approval.summary
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn response_session_rejects_contradictory_modes_and_config_option() -> Check {
    let (io, session) = new_session(PermissionPolicy::NeverAsk).await?;
    init_antigravity(&io, &session).await?;
    let s = session.clone();
    let c = cx()?;
    let op = tokio::spawn(async move {
        s.open("/synthetic/workspace", vec![], None, "default", false, c)
            .await
    });
    let req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "sessionId": "agy-conflict-1",
            "modes": {"currentModeId": "default", "availableModes": [{"id": "default"}, {"id": "auto"}]},
            "configOptions": [{"id": "mode", "category": "mode", "currentValue": "auto"}]
        }
    }))?;
    let err = op
        .await?
        .err()
        .ok_or("contradictory modes and configOptions must fail closed")?;
    assert!(
        err.body.message().contains("disagree"),
        "{}",
        err.body.message()
    );
    Ok(())
}
