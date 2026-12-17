//! Protocol tests for Oh My Pi (`omp acp --approval-mode always-ask`):
//! - `session/set_model` returning `-32601 Method not found` falls back cleanly to
//!   `session/set_config_option("model", modelId)` without poisoning the session
//! - readback verification fails closed if `session/set_config_option` reports another model
//! - `session/set_model` `-32601` without an advertised `model` config option fails closed
//! - large (>32) model catalogs still allow selecting models past index 32
//! - `thinking` (`category = "thought_level"`) and `modes` (`default`/`plan`) enforcement
#![cfg(feature = "listener")]

#[path = "support/acp_fake_io.rs"]
mod acp_fake_io;

use acp_fake_io::{Check, FakeIo, TempDirGuard, cx};
use se_config::config_policy::{ApprovalMode, LaunchPermissions, Preset};
use se_harness::{
    ProviderTransport,
    acp::{Connection, OpenAuth, OpenRequest, PermissionPolicy, Session, WorkspaceAccess},
};
use se_types::Generation;
use serde_json::{Value, json};
use std::sync::Arc;

fn temp_workspace(label: &str) -> Check<(TempDirGuard, String)> {
    let dir = std::env::temp_dir().join(format!(
        "se-omp-proto-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let cwd = dir.to_string_lossy().into_owned();
    Ok((TempDirGuard(dir), cwd))
}

fn omp_modes(current: &str) -> Value {
    json!({
        "currentModeId": current,
        "availableModes": [
            {"id": "default", "name": "Default"},
            {"id": "plan", "name": "Plan"}
        ]
    })
}

fn omp_config_options(mode: &str, model: &str, thinking: &str, models: &[&str]) -> Value {
    let model_opts: Vec<Value> = models
        .iter()
        .map(|m| json!({"value": m, "name": m}))
        .collect();
    json!([
        {
            "id": "mode",
            "name": "Mode",
            "category": "mode",
            "type": "select",
            "currentValue": mode,
            "options": [
                {"value": "default", "name": "Default"},
                {"value": "plan", "name": "Plan"}
            ]
        },
        {
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": model,
            "options": model_opts
        },
        {
            "id": "thinking",
            "name": "Thinking",
            "category": "thought_level",
            "type": "select",
            "currentValue": thinking,
            "options": [
                {"value": "off", "name": "Off"},
                {"value": "auto", "name": "Auto"},
                {"value": "low", "name": "low"},
                {"value": "medium", "name": "medium"},
                {"value": "high", "name": "high"}
            ]
        }
    ])
}

async fn init_omp_session() -> Check<(Arc<FakeIo>, Arc<Session>)> {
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
            "agentInfo": {"name": "omp", "title": "omp", "version": "1.0.0"},
            "agentCapabilities": {"loadSession": true, "mcpCapabilities": {"http": true}},
            "authMethods": [{"id": "agent", "name": "Use existing local credentials"}]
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
async fn omp_model_falls_back_to_set_config_option_sets_thinking_and_catches_drift() -> Check {
    let (_guard, cwd) = temp_workspace("model-fallback")?;
    let (io, session) = init_omp_session().await?;
    let models = ["anthropic/claude-haiku-4", "anthropic/claude-sonnet-4"];

    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    assert_eq!(new_req["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "omp-sess-1",
            "modes": omp_modes("default"),
            "configOptions": omp_config_options("default", models[0], "off", &models)
        }
    }))?;
    assert_eq!(open.await??, "omp-sess-1");

    let set_model = tokio::spawn({
        let session = session.clone();
        async move { session.set_model("anthropic/claude-sonnet-4", cx()?).await }
    });
    let legacy_req = io.write(2).await?;
    assert_eq!(legacy_req["method"], "session/set_model");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": legacy_req["id"],
        "error": {"code": -32601, "message": "Method not found"}
    }))?;
    let opt_req = io.write(3).await?;
    assert_eq!(opt_req["method"], "session/set_config_option");
    assert_eq!(opt_req["params"]["configId"], "model");
    assert_eq!(opt_req["params"]["value"], "anthropic/claude-sonnet-4");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": opt_req["id"],
        "result": {"configOptions": omp_config_options("default", models[1], "off", &models)}
    }))?;
    set_model.await??;

    let set_effort = tokio::spawn({
        let session = session.clone();
        async move { session.set_reasoning_effort("high", cx()?).await }
    });
    let think_req = io.write(4).await?;
    assert_eq!(think_req["params"]["configId"], "thinking");
    assert_eq!(think_req["params"]["value"], "high");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": think_req["id"],
        "result": {"configOptions": omp_config_options("default", models[1], "high", &models)}
    }))?;
    set_effort.await??;

    // Mode drift to plan must fail closed.
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "omp-sess-1",
            "update": {"sessionUpdate": "current_mode_update", "currentModeId": "plan"}
        }
    }))?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Some(f) = session.observe()?.failure {
            assert!(f.message().contains("plan"), "msg={}", f.message());
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    Err("expected mode drift to plan to fail closed".into())
}

#[tokio::test]
async fn omp_model_fallback_rejects_mismatched_readback_and_missing_option() -> Check {
    // 1. Mismatched readback after session/set_config_option must fail closed.
    let (_g1, cwd1) = temp_workspace("mismatch")?;
    let (io1, s1) = init_omp_session().await?;
    let models = ["anthropic/claude-haiku-4", "anthropic/claude-sonnet-4"];
    let open1 = spawn_open(s1.clone(), cwd1, "default")?;
    let new1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": new1["id"],
        "result": {
            "sessionId": "omp-sess-2",
            "modes": omp_modes("default"),
            "configOptions": omp_config_options("default", models[0], "off", &models)
        }
    }))?;
    assert_eq!(open1.await??, "omp-sess-2");

    let set_m1 = tokio::spawn({
        let s1 = s1.clone();
        async move { s1.set_model("anthropic/claude-sonnet-4", cx()?).await }
    });
    let r1 = io1.write(2).await?;
    io1.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let r2 = io1.write(3).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": r2["id"],
        "result": {"configOptions": omp_config_options("default", models[0], "off", &models)}
    }))?;
    let err1 = set_m1
        .await?
        .err()
        .ok_or("mismatched model readback must fail closed")?;
    assert!(
        err1.body.message().contains("claude-sonnet-4"),
        "err={}",
        err1.body.message()
    );

    // 2. -32601 without advertised model config option must fail closed.
    let (_g2, cwd2) = temp_workspace("no-opt")?;
    let (io2, s2) = init_omp_session().await?;
    let open2 = spawn_open(s2.clone(), cwd2, "default")?;
    let new2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": new2["id"],
        "result": {"sessionId": "omp-sess-3", "modes": omp_modes("default")}
    }))?;
    assert_eq!(open2.await??, "omp-sess-3");
    let set_m2 = tokio::spawn({
        let s2 = s2.clone();
        async move { s2.set_model("anthropic/claude-sonnet-4", cx()?).await }
    });
    let r3 = io2.write(2).await?;
    io2.emit(json!({"jsonrpc": "2.0", "id": r3["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let err2 = set_m2
        .await?
        .err()
        .ok_or("-32601 without model option must fail closed")?;
    assert!(
        err2.body.message().contains("session/set_model"),
        "err={}",
        err2.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn omp_model_fallback_selects_model_past_32_item_display_cap() -> Check {
    let (_guard, cwd) = temp_workspace("large-catalog")?;
    let (io, session) = init_omp_session().await?;
    let owned: Vec<String> = (0..40).map(|i| format!("provider/model-{i}")).collect();
    let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    let target = refs[39];

    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "omp-sess-40",
            "modes": omp_modes("default"),
            "configOptions": omp_config_options("default", refs[0], "off", &refs)
        }
    }))?;
    assert_eq!(open.await??, "omp-sess-40");

    let set_model = tokio::spawn({
        let session = session.clone();
        let target = target.to_owned();
        async move { session.set_model(&target, cx()?).await }
    });
    let r1 = io.write(2).await?;
    io.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let r2 = io.write(3).await?;
    assert_eq!(r2["params"]["value"], target);
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": r2["id"],
        "result": {"configOptions": omp_config_options("default", target, "off", &refs)}
    }))?;
    set_model.await??;
    Ok(())
}
