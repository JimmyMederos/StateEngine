//! Protocol and permission tests for Grok Build (`grok agent --no-leader stdio`):
//! - unadvertised `"xai.api_key"` `authenticate` retry on `-32000` (`session/new` & `session/load`)
//! - already-signed-in session opens without calling `authenticate`
//! - `SearchReplace`/`Write` workspace containment + Owner approval prioritization
//! - `UseTool` StateEngine MCP auto-allow vs third-party MCP Owner approval
//! - `reasoning_effort` (`thought_level`) `session/set_config_option`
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
    se_core::scope::unreadable("synthetic grok protocol I/O", reason)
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

fn temp_workspace(label: &str) -> Check<(TempDirGuard, String)> {
    let dir = std::env::temp_dir().join(format!(
        "se-grok-proto-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let cwd = dir.to_string_lossy().into_owned();
    Ok((TempDirGuard(dir), cwd))
}

async fn init_grok_session(
    policy: PermissionPolicy,
    access: WorkspaceAccess,
) -> Check<(Arc<FakeIo>, Arc<Session>)> {
    let io = FakeIo::new();
    let (connection, incoming) = Connection::open(
        io.clone(),
        ProviderTransport::console(),
        Generation::new(1)?,
    )
    .await;
    let session = Session::retain(
        connection,
        incoming,
        policy,
        access,
        Arc::new(|| Box::pin(async { false })),
    )
    .await;
    let init = tokio::spawn({
        let session = session.clone();
        async move { session.initialize(cx()?).await }
    });
    let req = io.write(0).await?;
    assert_eq!(req["method"], "initialize");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "protocolVersion": 1,
            "agentCapabilities": {
                "loadSession": true,
                "mcpCapabilities": {"http": true, "sse": true}
            },
            "authMethods": [
                {"id": "grok.com", "name": "Grok", "description": "Sign in with Grok"}
            ]
        }
    }))?;
    init.await??;
    Ok((io, session))
}

fn default_owner_policy() -> PermissionPolicy {
    PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    })
}

fn reasoning_effort_option(current: &str) -> Value {
    json!({
        "id": "reasoning_effort",
        "category": "thought_level",
        "type": "select",
        "currentValue": current,
        "options": [
            {"value": "low", "name": "Low"},
            {"value": "medium", "name": "Medium"},
            {"value": "high", "name": "High"},
            {"value": "xhigh", "name": "Extra High"}
        ]
    })
}

#[tokio::test]
async fn grok_unadvertised_xai_api_key_retries_on_session_new_and_sets_effort() -> Check {
    let (_guard, cwd) = temp_workspace("auth-new")?;
    let (io, session) =
        init_grok_session(default_owner_policy(), WorkspaceAccess::ReadWrite).await?;
    let open = tokio::spawn({
        let session = session.clone();
        let cwd = cwd.clone();
        async move {
            session
                .open_with_request(
                    OpenRequest {
                        cwd: &cwd,
                        mcp_servers: Vec::new(),
                        previous: None,
                        required_mode: "",
                        unadvertised_http_mcp: false,
                        auth_method: OpenAuth::AllowUnadvertised("xai.api_key"),
                    },
                    cx()?,
                )
                .await
        }
    });
    let first = io.write(1).await?;
    assert_eq!(first["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": first["id"],
        "error": {"code": -32000, "message": "Authentication required", "data": "no auth method id provided"}
    }))?;
    let auth = io.write(2).await?;
    assert_eq!(auth["method"], "authenticate");
    assert_eq!(auth["params"]["methodId"], "xai.api_key");
    io.emit(json!({"jsonrpc": "2.0", "id": auth["id"], "result": {}}))?;
    let retry = io.write(3).await?;
    assert_eq!(retry["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": retry["id"],
        "result": {
            "sessionId": "grok-sess-1",
            "modes": null,
            "configOptions": [reasoning_effort_option("medium")]
        }
    }))?;
    assert_eq!(open.await??, "grok-sess-1");

    let effort = tokio::spawn({
        let session = session.clone();
        async move { session.set_reasoning_effort("high", cx()?).await }
    });
    let set_opt = io.write(4).await?;
    assert_eq!(set_opt["method"], "session/set_config_option");
    assert_eq!(set_opt["params"]["configId"], "reasoning_effort");
    assert_eq!(set_opt["params"]["value"], "high");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": set_opt["id"],
        "result": {"configOptions": [reasoning_effort_option("high")]}
    }))?;
    effort.await??;
    Ok(())
}

#[tokio::test]
async fn grok_unadvertised_xai_api_key_retries_on_session_load() -> Check {
    let (_guard, cwd) = temp_workspace("auth-load")?;
    let (io, session) =
        init_grok_session(default_owner_policy(), WorkspaceAccess::ReadWrite).await?;
    let expected = vec![
        CapturedMessage {
            role: "user".into(),
            text: "hi".into(),
        },
        CapturedMessage {
            role: "assistant".into(),
            text: "hello".into(),
        },
    ];
    let load = tokio::spawn({
        let session = session.clone();
        let cwd = cwd.clone();
        async move {
            session
                .open_with_request(
                    OpenRequest {
                        cwd: &cwd,
                        mcp_servers: Vec::new(),
                        previous: Some(("grok-sess-1", expected)),
                        required_mode: "",
                        unadvertised_http_mcp: false,
                        auth_method: OpenAuth::AllowUnadvertised("xai.api_key"),
                    },
                    cx()?,
                )
                .await
        }
    });
    let load1 = io.write(1).await?;
    assert_eq!(load1["method"], "session/load");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": load1["id"],
        "error": {"code": -32000, "message": "Authentication required"}
    }))?;
    let auth = io.write(2).await?;
    assert_eq!(auth["method"], "authenticate");
    assert_eq!(auth["params"]["methodId"], "xai.api_key");
    io.emit(json!({"jsonrpc": "2.0", "id": auth["id"], "result": {}}))?;
    let load2 = io.write(3).await?;
    assert_eq!(load2["method"], "session/load");
    for (kind, text) in [
        ("user_message_chunk", "hi"),
        ("agent_message_chunk", "hello"),
    ] {
        io.emit(json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "grok-sess-1",
                "update": {"sessionUpdate": kind, "content": {"type": "text", "text": text}}
            }
        }))?;
    }
    io.emit(json!({"jsonrpc": "2.0", "id": load2["id"], "result": {}}))?;
    assert_eq!(load.await??, "grok-sess-1");
    Ok(())
}

#[tokio::test]
async fn grok_signed_in_session_skips_authenticate_and_advertised_rejects_unlisted() -> Check {
    let (_guard, cwd) = temp_workspace("signed-in")?;
    let (io, session) =
        init_grok_session(default_owner_policy(), WorkspaceAccess::ReadWrite).await?;
    let open = tokio::spawn({
        let session = session.clone();
        let cwd = cwd.clone();
        async move {
            session
                .open_with_request(
                    OpenRequest {
                        cwd: &cwd,
                        mcp_servers: Vec::new(),
                        previous: None,
                        required_mode: "",
                        unadvertised_http_mcp: false,
                        auth_method: OpenAuth::AllowUnadvertised("xai.api_key"),
                    },
                    cx()?,
                )
                .await
        }
    });
    let first = io.write(1).await?;
    assert_eq!(first["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": first["id"],
        "result": {"sessionId": "grok-oauth-sess", "modes": null}
    }))?;
    assert_eq!(open.await??, "grok-oauth-sess");
    assert_eq!(io.writes.lock().map_err(|_| "poisoned")?.len(), 2);

    // OpenAuth::Advertised must still refuse to send an unadvertised method.
    let (io2, session2) =
        init_grok_session(default_owner_policy(), WorkspaceAccess::ReadWrite).await?;
    let open2 = tokio::spawn({
        let session = session2.clone();
        async move {
            session
                .open_with_request(
                    OpenRequest {
                        cwd: &cwd,
                        mcp_servers: Vec::new(),
                        previous: None,
                        required_mode: "",
                        unadvertised_http_mcp: false,
                        auth_method: OpenAuth::Advertised("xai.api_key"),
                    },
                    cx()?,
                )
                .await
        }
    });
    let req = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "error": {"code": -32000, "message": "Authentication required"}
    }))?;
    assert!(open2.await?.is_err());
    assert_eq!(io2.writes.lock().map_err(|_| "poisoned")?.len(), 2);
    Ok(())
}

#[test]
fn grok_tool_shapes_decide_mcp_and_workspace_edits_honestly() {
    let policy = default_owner_policy();
    let se_mcp = json!({
        "toolCallId": "c1",
        "kind": "other",
        "title": "mcp__stateengine__stateengine_status",
        "rawInput": {
            "variant": "UseTool",
            "tool_name": "mcp__stateengine__stateengine_status",
            "tool_input": {}
        },
        "_meta": {"x.ai/tool": {"version": 1, "name": "use_tool", "kind": "use_tool"}}
    });
    assert!(policy.decide(&se_mcp).is_ok());

    let third_party_mcp = json!({
        "toolCallId": "c2",
        "kind": "other",
        "title": "mcp__other__delete_all",
        "rawInput": {
            "variant": "UseTool",
            "tool_name": "mcp__other__delete_all",
            "tool_input": {"scope": "prod"}
        },
        "_meta": {"x.ai/tool": {"version": 1, "name": "use_tool", "kind": "use_tool"}}
    });
    assert!(policy.decide(&third_party_mcp).is_err());

    let search_replace = json!({
        "toolCallId": "c3",
        "kind": "edit",
        "title": "Edit `/tmp/outside.txt`",
        "rawInput": {
            "variant": "SearchReplace",
            "file_path": "/tmp/outside.txt",
            "old_string": "a",
            "new_string": "b"
        }
    });
    assert!(policy.needs_workspace_check(&search_replace));
    assert!(
        policy
            .decide_with_workspace(&search_replace, WorkspaceCheck::OutsideOrUnverified)
            .is_err()
    );
    assert!(
        policy
            .decide_with_workspace(&search_replace, WorkspaceCheck::Contained)
            .is_ok()
    );
}
