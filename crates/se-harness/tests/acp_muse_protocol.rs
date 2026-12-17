//! Protocol tests for Muse Code (`muse acp`):
//! - switches from Muse's default `onRequest` mode to `promptUnmatched` cleanly
//! - detects runtime mode drift to `allowAll` and fails closed
//! - re-enforces `promptUnmatched` across `session/load` resume
//! - rejects contradictory `modes` vs `configOptions` mode state
//! - fails closed on `-32000` unauthenticated open without calling `authenticate("muse-login")`
#![cfg(feature = "listener")]

#[path = "support/acp_fake_io.rs"]
mod acp_fake_io;

use acp_fake_io::{Check, FakeIo, TempDirGuard, cx};
use se_config::config_policy::{ApprovalMode, LaunchPermissions, Preset};
use se_harness::{
    ProviderTransport,
    acp::{
        CapturedMessage, Connection, OpenAuth, OpenRequest, PermissionPolicy, Session,
        WorkspaceAccess,
    },
};
use se_types::Generation;
use serde_json::{Value, json};
use std::sync::Arc;

fn temp_workspace(label: &str) -> Check<(TempDirGuard, String)> {
    let dir = std::env::temp_dir().join(format!(
        "se-muse-proto-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let cwd = dir.to_string_lossy().into_owned();
    Ok((TempDirGuard(dir), cwd))
}

fn muse_modes(current: &str) -> Value {
    json!({
        "currentModeId": current,
        "availableModes": [
            {"id": "allowAll", "name": "Allow all"},
            {"id": "promptUnmatched", "name": "Prompt unmatched"},
            {"id": "onRequest", "name": "On request"},
            {"id": "denyUnmatched", "name": "Deny unmatched"}
        ]
    })
}

fn muse_config_options(mode: &str) -> Value {
    json!([
        {
            "id": "mode",
            "name": "Mode",
            "category": "mode",
            "type": "select",
            "currentValue": mode,
            "options": [
                {"value": "allowAll", "name": "Allow all"},
                {"value": "promptUnmatched", "name": "Prompt unmatched"},
                {"value": "onRequest", "name": "On request"},
                {"value": "denyUnmatched", "name": "Deny unmatched"}
            ]
        }
    ])
}

async fn init_muse_session() -> Check<(Arc<FakeIo>, Arc<Session>)> {
    let io = FakeIo::new();
    let (connection, incoming) = Connection::open(
        io.clone(),
        ProviderTransport::console(),
        Generation::new(1)?,
    )
    .await;
    let policy = PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    });
    let session = Session::retain(
        connection,
        incoming,
        policy,
        WorkspaceAccess::ReadWrite,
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
            "agentInfo": {"name": "muse", "version": "1.5.0"},
            "agentCapabilities": {"loadSession": true, "mcpCapabilities": {"http": true, "sse": false}},
            "authMethods": [{"id": "muse-login", "name": "Log in to Muse"}]
        }
    }))?;
    init.await??;
    Ok((io, session))
}

fn spawn_open(
    session: Arc<Session>,
    cwd: String,
    required_mode: &'static str,
) -> Result<tokio::task::JoinHandle<se_types::Result<String>>, Box<dyn std::error::Error>> {
    let call_cx = cx()?;
    Ok(tokio::spawn(async move {
        session
            .open_with_request(
                OpenRequest {
                    cwd: &cwd,
                    mcp_servers: Vec::new(),
                    previous: None,
                    required_mode,
                    unadvertised_http_mcp: false,
                    auth_method: OpenAuth::None,
                },
                call_cx,
            )
            .await
    }))
}

#[tokio::test]
async fn muse_open_switches_from_on_request_to_prompt_unmatched_and_catches_drift() -> Check {
    let (_guard, cwd) = temp_workspace("mode-switch")?;
    let (io, session) = init_muse_session().await?;
    assert_eq!(session.auth_methods()?, vec!["muse-login"]);

    let open = spawn_open(session.clone(), cwd, "promptUnmatched")?;
    let new_req = io.write(1).await?;
    assert_eq!(new_req["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "muse-sess-1",
            "modes": muse_modes("onRequest"),
            "configOptions": muse_config_options("onRequest")
        }
    }))?;

    let mode_req = io.write(2).await?;
    assert_eq!(mode_req["method"], "session/set_mode");
    assert_eq!(mode_req["params"]["modeId"], "promptUnmatched");
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "muse-sess-1",
            "update": {"sessionUpdate": "current_mode_update", "currentModeId": "promptUnmatched"}
        }
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "muse-sess-1",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": muse_config_options("promptUnmatched")
            }
        }
    }))?;
    io.emit(json!({"jsonrpc": "2.0", "id": mode_req["id"], "result": {}}))?;
    assert_eq!(open.await??, "muse-sess-1");

    // Runtime drift to allowAll must fail closed.
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "muse-sess-1",
            "update": {"sessionUpdate": "current_mode_update", "currentModeId": "allowAll"}
        }
    }))?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Some(f) = session.observe()?.failure {
            assert!(f.message().contains("allowAll"), "msg={}", f.message());
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    Err("expected runtime drift to allowAll to fail closed".into())
}

#[tokio::test]
async fn muse_contradictory_mode_and_unauthenticated_open_fail_closed() -> Check {
    // 1. Contradictory modes (promptUnmatched) vs configOptions (allowAll) must fail closed.
    let (_g1, cwd1) = temp_workspace("contradictory")?;
    let (io1, s1) = init_muse_session().await?;
    let open1 = spawn_open(s1.clone(), cwd1, "promptUnmatched")?;
    let req1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {
            "sessionId": "muse-contra-1",
            "modes": muse_modes("promptUnmatched"),
            "configOptions": muse_config_options("allowAll")
        }
    }))?;
    let err1 = open1
        .await?
        .err()
        .ok_or("contradictory mode and configOptions must fail closed")?;
    assert!(
        err1.body.message().contains("allowAll") || err1.body.message().contains("promptUnmatched"),
        "err={}",
        err1.body.message()
    );

    // 2. Unauthenticated -32000 fails closed as auth-required without calling authenticate.
    let (_g2, cwd2) = temp_workspace("unauth")?;
    let (io2, s2) = init_muse_session().await?;
    let open2 = spawn_open(s2.clone(), cwd2, "promptUnmatched")?;
    let req2 = io2.write(1).await?;
    assert_eq!(req2["method"], "session/new");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req2["id"],
        "error": {"code": -32000, "message": "log in to Muse before opening a session"}
    }))?;
    let err2 = open2
        .await?
        .err()
        .ok_or("unauthenticated session/new must fail closed")?;
    assert!(
        err2.body.message().contains("Cannot read ACP operation:")
            && err2.body.message().contains("protocol error -32000"),
        "expected auth-required error, got: {}",
        err2.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn muse_resume_re_enforces_prompt_unmatched() -> Check {
    let (_guard, cwd) = temp_workspace("resume-mode")?;
    let (io, session) = init_muse_session().await?;
    let expected = vec![
        CapturedMessage {
            role: "user".into(),
            text: "hi".into(),
        },
        CapturedMessage {
            role: "assistant".into(),
            text: "muse-done".into(),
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
                        previous: Some(("muse-sess-1", expected)),
                        required_mode: "promptUnmatched",
                        unadvertised_http_mcp: false,
                        auth_method: OpenAuth::None,
                    },
                    cx()?,
                )
                .await
        }
    });
    let load_req = io.write(1).await?;
    assert_eq!(load_req["method"], "session/load");
    for (kind, text) in [
        ("user_message_chunk", "hi"),
        ("agent_message_chunk", "muse-done"),
    ] {
        io.emit(json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "muse-sess-1",
                "update": {"sessionUpdate": kind, "content": {"type": "text", "text": text}}
            }
        }))?;
    }
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": load_req["id"],
        "result": {
            "modes": muse_modes("onRequest"),
            "configOptions": muse_config_options("onRequest")
        }
    }))?;
    let mode_req = io.write(2).await?;
    assert_eq!(mode_req["method"], "session/set_mode");
    assert_eq!(mode_req["params"]["modeId"], "promptUnmatched");
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "muse-sess-1",
            "update": {"sessionUpdate": "current_mode_update", "currentModeId": "promptUnmatched"}
        }
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "muse-sess-1",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": muse_config_options("promptUnmatched")
            }
        }
    }))?;
    io.emit(json!({"jsonrpc": "2.0", "id": mode_req["id"], "result": {}}))?;
    assert_eq!(load.await??, "muse-sess-1");
    Ok(())
}
