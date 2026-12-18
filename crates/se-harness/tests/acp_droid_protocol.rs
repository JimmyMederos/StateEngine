//! Protocol tests for Factory Droid (`droid acp`):
//! - resets `auto-medium` / `auto-high` to `normal` via `session/set_mode` on open and `session/load`
//! - fails closed on runtime mode drift away from `normal`
//! - retries `-32000` auth errors via `authenticate({ methodId: "factory-api-key" })` when configured
//! - preserves usage-limit remedies on `-32000` quota errors without triggering `authenticate`
//! - applies saved model via `session/set_model` and `reasoning_effort` via `session/set_config_option`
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

const DROID_LOGIN_REMEDY: &str = "Sign in to Factory Droid with `droid` in your own terminal (or set FACTORY_API_KEY and restart the host), then retry launch.";

fn temp_workspace(label: &str) -> Check<(TempDirGuard, String)> {
    let dir = std::env::temp_dir().join(format!(
        "se-droid-proto-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok((
        TempDirGuard(dir.clone()),
        dir.to_string_lossy().into_owned(),
    ))
}

fn default_policy() -> PermissionPolicy {
    PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::NonInteractive,
    })
}

fn droid_modes(current: &str) -> Value {
    json!({
        "currentModeId": current,
        "availableModes": [
            {"id": "normal", "name": "Auto (Off)"},
            {"id": "spec", "name": "Spec"},
            {"id": "auto-low", "name": "Auto (Low)"},
            {"id": "auto-medium", "name": "Auto (Medium)"},
            {"id": "auto-high", "name": "Auto (High)"}
        ]
    })
}

fn droid_config_options(mode: &str, model: &str, effort: &str) -> Value {
    json!([
        {
            "id": "autonomy_level",
            "name": "Autonomy Level",
            "category": "mode",
            "type": "select",
            "currentValue": mode,
            "options": [
                {"value": "normal", "name": "Auto (Off)"},
                {"value": "spec", "name": "Spec"},
                {"value": "auto-low", "name": "Auto (Low)"},
                {"value": "auto-medium", "name": "Auto (Medium)"},
                {"value": "auto-high", "name": "Auto (High)"}
            ]
        },
        {
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": model,
            "options": [
                {"value": "auto", "name": "Auto Model"},
                {"value": "claude-opus-5-5", "name": "Opus 5.5"}
            ]
        },
        {
            "id": "reasoning_effort",
            "name": "Reasoning Effort",
            "category": "thought_level",
            "type": "select",
            "currentValue": effort,
            "options": [
                {"value": "low", "name": "Low"},
                {"value": "medium", "name": "Medium"},
                {"value": "high", "name": "High"},
                {"value": "max", "name": "Max"}
            ]
        }
    ])
}

async fn init_droid() -> Check<(Arc<FakeIo>, Arc<Session>)> {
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
            "agentInfo": {"name": "@factory/cli", "title": "Factory Droid", "version": "1.37.0"},
            "agentCapabilities": {
                "loadSession": true,
                "mcpCapabilities": {"http": true, "sse": true}
            },
            "authMethods": [
                {"id": "device-pairing", "name": "Device Pairing"},
                {"id": "factory-api-key", "name": "Factory API Key"}
            ]
        }
    }))?;
    init.await??;
    Ok((io, session))
}

fn spawn_open(
    session: &Arc<Session>,
    cwd: &str,
    previous: Option<(String, Vec<CapturedMessage>)>,
    auth_method: OpenAuth<'static>,
) -> Check<tokio::task::JoinHandle<se_types::Result<String>>> {
    let session = Arc::clone(session);
    let cwd = cwd.to_owned();
    let context = cx()?;
    Ok(tokio::spawn(async move {
        let prev_ref = previous
            .as_ref()
            .map(|(id, msgs)| (id.as_str(), msgs.clone()));
        session
            .open_with_request(
                OpenRequest {
                    cwd: &cwd,
                    mcp_servers: Vec::new(),
                    previous: prev_ref,
                    required_mode: "normal",
                    unadvertised_http_mcp: false,
                    auth_method,
                },
                context,
            )
            .await
    }))
}

async fn wait_for_failure(session: &Session) -> Check<se_types::ErrorBody> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut rx = session.subscribe();
    loop {
        if let Some(fail) = session.observe()?.failure {
            return Ok(fail);
        }
        tokio::time::timeout_at(deadline, rx.changed()).await??;
    }
}

#[tokio::test]
async fn droid_resets_auto_medium_on_open_and_fails_on_drift() -> Check {
    let (_g, cwd) = temp_workspace("open-drift")?;
    let (io, session) = init_droid().await?;
    let open = spawn_open(&session, &cwd, None, OpenAuth::None)?;
    let req_new = io.write(1).await?;
    assert_eq!(req_new["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "droid-sess-1",
            "modes": droid_modes("auto-medium"),
            "configOptions": droid_config_options("auto-medium", "claude-opus-5-5", "medium")
        }
    }))?;
    let req_mode = io.write(2).await?;
    assert_eq!(req_mode["method"], "session/set_mode");
    assert_eq!(req_mode["params"]["modeId"], "normal");
    io.emit(json!({"jsonrpc": "2.0", "id": req_mode["id"], "result": {}}))?;
    assert_eq!(open.await??, "droid-sess-1");

    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "droid-sess-1",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": droid_config_options("auto-high", "claude-opus-5-5", "medium")
            }
        }
    }))?;
    let fail = wait_for_failure(&session).await?;
    assert!(
        fail.message().contains("auto-high"),
        "expected drift failure mentioning auto-high, got: {}",
        fail.message()
    );
    Ok(())
}

#[tokio::test]
async fn droid_resume_resets_auto_high_and_sets_model_and_reasoning() -> Check {
    let (_g, cwd) = temp_workspace("resume-cfg")?;
    let (io, session) = init_droid().await?;
    let open = spawn_open(
        &session,
        &cwd,
        Some((
            "saved-droid-1".into(),
            vec![
                CapturedMessage {
                    role: "user".into(),
                    text: "hello".into(),
                },
                CapturedMessage {
                    role: "assistant".into(),
                    text: "hi".into(),
                },
            ],
        )),
        OpenAuth::None,
    )?;
    let req_load = io.write(1).await?;
    assert_eq!(req_load["method"], "session/load");
    for (upd, text) in [
        ("user_message_chunk", "hello"),
        ("agent_message_chunk", "hi"),
    ] {
        io.emit(json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "saved-droid-1",
                "update": {"sessionUpdate": upd, "content": {"type": "text", "text": text}}
            }
        }))?;
    }
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_load["id"],
        "result": {
            "modes": droid_modes("auto-high"),
            "configOptions": droid_config_options("auto-high", "claude-opus-5-5", "medium")
        }
    }))?;
    let req_mode = io.write(2).await?;
    assert_eq!(req_mode["method"], "session/set_mode");
    assert_eq!(req_mode["params"]["modeId"], "normal");
    io.emit(json!({"jsonrpc": "2.0", "id": req_mode["id"], "result": {}}))?;
    assert_eq!(open.await??, "saved-droid-1");

    let set_model = tokio::spawn({
        let session = Arc::clone(&session);
        async move { session.set_model("auto", cx()?).await }
    });
    let req_model = io.write(3).await?;
    assert_eq!(req_model["method"], "session/set_model");
    assert_eq!(req_model["params"]["modelId"], "auto");
    io.emit(json!({"jsonrpc": "2.0", "id": req_model["id"], "result": {}}))?;
    set_model.await??;

    let set_effort = tokio::spawn({
        let session = Arc::clone(&session);
        async move { session.set_reasoning_effort("high", cx()?).await }
    });
    let req_effort = io.write(4).await?;
    assert_eq!(req_effort["method"], "session/set_config_option");
    assert_eq!(req_effort["params"]["configId"], "reasoning_effort");
    assert_eq!(req_effort["params"]["value"], "high");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_effort["id"],
        "result": {
            "configOptions": droid_config_options("normal", "auto", "high")
        }
    }))?;
    set_effort.await??;
    Ok(())
}

#[tokio::test]
async fn droid_factory_api_key_auth_retry_and_quota_32000_isolation() -> Check {
    let (_g1, cwd1) = temp_workspace("auth-retry")?;
    let (io1, s1) = init_droid().await?;
    let open1 = spawn_open(&s1, &cwd1, None, OpenAuth::Advertised("factory-api-key"))?;
    let req_new1 = io1.write(1).await?;
    assert_eq!(req_new1["method"], "session/new");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new1["id"],
        "error": {"code": -32000, "message": "Authentication required: set FACTORY_API_KEY"}
    }))?;
    let req_auth = io1.write(2).await?;
    assert_eq!(req_auth["method"], "authenticate");
    assert_eq!(req_auth["params"]["methodId"], "factory-api-key");
    io1.emit(json!({"jsonrpc": "2.0", "id": req_auth["id"], "result": {}}))?;
    let req_retry = io1.write(3).await?;
    assert_eq!(req_retry["method"], "session/new");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req_retry["id"],
        "result": {
            "sessionId": "droid-authed-1",
            "modes": droid_modes("auto-medium"),
            "configOptions": droid_config_options("auto-medium", "claude-opus-5-5", "medium")
        }
    }))?;
    let req_mode = io1.write(4).await?;
    assert_eq!(req_mode["method"], "session/set_mode");
    assert_eq!(req_mode["params"]["modeId"], "normal");
    io1.emit(json!({"jsonrpc": "2.0", "id": req_mode["id"], "result": {}}))?;
    assert_eq!(open1.await??, "droid-authed-1");

    // A -32000 quota error must NOT trigger authenticate and must preserve usage-limit remedy.
    let (_g2, cwd2) = temp_workspace("quota-no-auth")?;
    let (io2, s2) = init_droid().await?;
    s2.set_auth_remedy(DROID_LOGIN_REMEDY)?;
    let open2 = spawn_open(&s2, &cwd2, None, OpenAuth::Advertised("factory-api-key"))?;
    let req_new2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new2["id"],
        "error": {"code": -32000, "message": "Quota exceeded for today"}
    }))?;
    let err = open2
        .await?
        .err()
        .ok_or("expected quota error on session/new")?;
    assert!(
        err.body.message().contains("usage, quota, or rate limit"),
        "expected UsageLimit summary, got: {}",
        err.body.message()
    );
    let remedy = err.body.remedy(&se_types::RenderCx::default())?;
    assert!(
        !remedy.text.contains("`droid`") && remedy.text.contains("usage or rate limit"),
        "quota error must preserve usage-limit remedy: {}",
        remedy.text
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), io2.write(2))
            .await
            .is_err(),
        "quota -32000 must not trigger an authenticate retry"
    );
    Ok(())
}
