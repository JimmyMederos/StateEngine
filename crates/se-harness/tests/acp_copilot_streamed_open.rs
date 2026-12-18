//! Protocol regression tests for GitHub Copilot streamed mode updates during
//! `session/new` and `session/load` when the session response omits `modes` and
//! `configOptions`.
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

const AGENT_MODE: &str = "https://agentclientprotocol.com/protocol/session-modes#agent";
const AUTOPILOT_MODE: &str = "https://agentclientprotocol.com/protocol/session-modes#autopilot";

fn temp_workspace(label: &str) -> Check<(TempDirGuard, String)> {
    let dir = std::env::temp_dir().join(format!(
        "se-copilot-stream-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let s = dir.to_string_lossy().into_owned();
    Ok((TempDirGuard(dir), s))
}

fn default_policy() -> PermissionPolicy {
    PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::NonInteractive,
    })
}

fn copilot_config_options(mode: &str, allow_all: &str) -> Value {
    json!([
        {
            "id": "mode",
            "category": "mode",
            "type": "select",
            "currentValue": mode,
            "options": [
                {"value": AGENT_MODE, "name": "Agent"},
                {"value": AUTOPILOT_MODE, "name": "Autopilot"},
            ],
        },
        {
            "id": "allow_all",
            "category": "permissions",
            "type": "select",
            "currentValue": allow_all,
            "options": [
                {"value": "off", "name": "Manual"},
                {"value": "on", "name": "Allow All"},
            ],
        },
    ])
}

async fn init_copilot() -> Check<(Arc<FakeIo>, Arc<Session>)> {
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
        default_policy(),
        WorkspaceAccess::ReadWrite,
        Arc::new(|| Box::pin(async { false })),
    )
    .await;
    let init = tokio::spawn({
        let session = Arc::clone(&session);
        async move { session.initialize(cx()?).await }
    });
    let req = io.write(0).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "protocolVersion": 1,
            "agentInfo": {"name": "Copilot", "version": "1.0.128"},
            "agentCapabilities": {"loadSession": true, "mcpCapabilities": {"http": true}},
            "authMethods": [{"id": "copilot-login", "name": "Log in with Copilot CLI"}],
        }
    }))?;
    init.await??;
    Ok((io, session))
}

#[tokio::test]
async fn copilot_streamed_autopilot_during_open_and_resume_fails_closed_when_response_omits_modes()
-> Check {
    // Part 1: session/new streams config_option_update(autopilot, allow_all="off"),
    // then responds without modes or configOptions -> must NOT clear streamed autopilot.
    let (_g1, cwd1) = temp_workspace("open")?;
    let (io1, s1) = init_copilot().await?;
    let open1 = tokio::spawn({
        let s1 = Arc::clone(&s1);
        let cwd1 = cwd1.clone();
        async move {
            s1.open_with_request(
                OpenRequest {
                    cwd: &cwd1,
                    mcp_servers: Vec::new(),
                    previous: None,
                    required_mode: "",
                    unadvertised_http_mcp: false,
                    auth_method: OpenAuth::None,
                },
                cx()?,
            )
            .await
        }
    });
    let r1 = io1.write(1).await?;
    assert_eq!(r1["method"], "session/new");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-stream-open",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": copilot_config_options(AUTOPILOT_MODE, "off"),
            }
        }
    }))?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": r1["id"],
        "result": {"sessionId": "cop-stream-open"}
    }))?;
    let err1 = open1
        .await?
        .err()
        .ok_or("expected streamed autopilot refusal on open")?;
    assert!(err1.body.message().contains("enables Allow-All"));

    // Part 2: session/load streams config_option_update(autopilot, allow_all="off"),
    // then responds `{}` without modes or configOptions -> must NOT clear streamed autopilot.
    let (_g2, cwd2) = temp_workspace("resume")?;
    let (io2, s2) = init_copilot().await?;
    let expected = vec![CapturedMessage {
        role: "user".into(),
        text: "hi".into(),
    }];
    let open2 = tokio::spawn({
        let s2 = Arc::clone(&s2);
        let cwd2 = cwd2.clone();
        async move {
            s2.open_with_request(
                OpenRequest {
                    cwd: &cwd2,
                    mcp_servers: Vec::new(),
                    previous: Some(("cop-stream-load", expected)),
                    required_mode: "",
                    unadvertised_http_mcp: false,
                    auth_method: OpenAuth::None,
                },
                cx()?,
            )
            .await
        }
    });
    let r2 = io2.write(1).await?;
    assert_eq!(r2["method"], "session/load");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-stream-load",
            "update": {
                "sessionUpdate": "user_message_chunk",
                "content": {"type": "text", "text": "hi"}
            }
        }
    }))?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-stream-load",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": copilot_config_options(AUTOPILOT_MODE, "off"),
            }
        }
    }))?;
    io2.emit(json!({"jsonrpc": "2.0", "id": r2["id"], "result": {}}))?;
    let err2 = open2
        .await?
        .err()
        .ok_or("expected streamed autopilot refusal on resume")?;
    assert!(err2.body.message().contains("enables Allow-All"));
    Ok(())
}

fn spawn_open(
    session: &Arc<Session>,
    cwd: &str,
    required_mode: &'static str,
) -> Check<tokio::task::JoinHandle<se_types::Result<String>>> {
    let session = Arc::clone(session);
    let cwd = cwd.to_owned();
    let context = cx()?;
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
                context,
            )
            .await
    }))
}

#[tokio::test]
async fn copilot_streamed_duplicate_mode_and_current_mode_update_fail_closed() -> Check {
    let dup_opts = json!([
        {"id": "mode", "category": "mode", "type": "select", "currentValue": AGENT_MODE, "options": [{"value": AGENT_MODE, "name": "Agent"}]},
        {"id": "mode2", "category": "mode", "type": "select", "currentValue": AUTOPILOT_MODE, "options": [{"value": AUTOPILOT_MODE, "name": "Autopilot"}]},
        {"id": "allow_all", "category": "permissions", "type": "select", "currentValue": "off", "options": [{"value": "off", "name": "Manual"}]},
    ]);

    // Part 1: streamed duplicate mode options + allow_all="off" under required AGENT_MODE.
    let (_g1, cwd1) = temp_workspace("dup-required")?;
    let (io1, s1) = init_copilot().await?;
    let open1 = spawn_open(&s1, &cwd1, AGENT_MODE)?;
    let r1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "cop-dup-1", "update": {"sessionUpdate": "config_option_update", "configOptions": dup_opts}}
    }))?;
    io1.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "result": {"sessionId": "cop-dup-1"}}))?;
    let err1 = open1
        .await?
        .err()
        .ok_or("expected duplicate mode refusal")?;
    assert!(err1.body.message().contains("duplicate mode"));

    // Part 2: same streamed duplicate mode under empty required_mode -> also fails closed.
    let (_g2, cwd2) = temp_workspace("dup-empty")?;
    let (io2, s2) = init_copilot().await?;
    let open2 = spawn_open(&s2, &cwd2, "")?;
    let r2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "cop-dup-2", "update": {"sessionUpdate": "config_option_update", "configOptions": dup_opts}}
    }))?;
    io2.emit(json!({"jsonrpc": "2.0", "id": r2["id"], "result": {"sessionId": "cop-dup-2"}}))?;
    let err2 = open2
        .await?
        .err()
        .ok_or("expected duplicate mode refusal")?;
    assert!(err2.body.message().contains("duplicate mode"));

    // Part 3: streamed current_mode_update(autopilot) + allow_all="off" -> fails closed.
    let (_g3, cwd3) = temp_workspace("stream-current-mode")?;
    let (io3, s3) = init_copilot().await?;
    let open3 = spawn_open(&s3, &cwd3, "")?;
    let r3 = io3.write(1).await?;
    io3.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "cop-cm-3", "update": {"sessionUpdate": "current_mode_update", "currentModeId": AUTOPILOT_MODE}}
    }))?;
    io3.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "cop-cm-3", "update": {"sessionUpdate": "config_option_update", "configOptions": [{"id": "allow_all", "category": "permissions", "type": "select", "currentValue": "off", "options": [{"value": "off", "name": "Manual"}]}]}}
    }))?;
    io3.emit(json!({"jsonrpc": "2.0", "id": r3["id"], "result": {"sessionId": "cop-cm-3"}}))?;
    let err3 = open3.await?.err().ok_or("expected autopilot refusal")?;
    assert!(err3.body.message().contains("enables Allow-All"));
    Ok(())
}
