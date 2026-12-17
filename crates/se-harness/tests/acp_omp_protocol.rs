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

async fn new_session() -> Check<(Arc<FakeIo>, Arc<Session>)> {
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
    Ok((io, session))
}

async fn init_omp_session() -> Check<(Arc<FakeIo>, Arc<Session>)> {
    let (io, session) = new_session().await?;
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
    let msg1 = err1.body.message();
    assert!(
        msg1.contains("reported")
            && msg1.contains("claude-haiku-4")
            && msg1.contains("claude-sonnet-4"),
        "err={msg1}"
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

#[tokio::test]
async fn omp_reasoning_effort_reverting_selected_model_fails_closed() -> Check {
    let (_guard, cwd) = temp_workspace("model-revert")?;
    let (io, session) = init_omp_session().await?;
    let models = ["openai/gpt-5.4", "anthropic/claude-sonnet-4"];

    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "omp-revert-1",
            "modes": omp_modes("default"),
            "configOptions": omp_config_options("default", models[0], "off", &models)
        }
    }))?;
    assert_eq!(open.await??, "omp-revert-1");

    let set_model = tokio::spawn({
        let session = session.clone();
        async move { session.set_model(models[1], cx()?).await }
    });
    let r1 = io.write(2).await?;
    io.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let r2 = io.write(3).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": r2["id"],
        "result": {"configOptions": omp_config_options("default", models[1], "off", &models)}
    }))?;
    set_model.await??;

    // Agent applies thinking=high but silently reverts model back to models[0].
    let set_eff = tokio::spawn({
        let session = session.clone();
        async move { session.set_reasoning_effort("high", cx()?).await }
    });
    let r3 = io.write(4).await?;
    assert_eq!(r3["params"]["configId"], "thinking");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": r3["id"],
        "result": {"configOptions": omp_config_options("default", models[0], "high", &models)}
    }))?;
    let err = set_eff
        .await?
        .err()
        .ok_or("model revert during reasoning_effort must fail closed")?;
    let msg = err.body.message();
    assert!(
        msg.contains("anthropic/claude-sonnet-4") && msg.contains("openai/gpt-5.4"),
        "err={msg}"
    );
    assert!(session.observe()?.failure.is_some());
    Ok(())
}

#[tokio::test]
async fn model_fallback_rejects_invalid_and_stale_selectors() -> Check {
    // 1. Conflicting category and non-select type are rejected; malformed update clears stale selector.
    let (_g1, cwd1) = temp_workspace("bad-selector")?;
    let (io1, s1) = init_omp_session().await?;
    let open1 = spawn_open(s1.clone(), cwd1, "default")?;
    let new1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": new1["id"],
        "result": {
            "sessionId": "omp-bad-1",
            "modes": omp_modes("default"),
            "configOptions": [
                {"id": "model", "category": "thought_level", "type": "select", "currentValue": "low", "options": [{"value": "low"}]},
                {"id": "other_model", "category": "model", "type": "boolean", "currentValue": "a", "options": [{"value": "a"}]}
            ]
        }
    }))?;
    assert_eq!(open1.await??, "omp-bad-1");
    let set1 = tokio::spawn({
        let s1 = s1.clone();
        async move { s1.set_model("low", cx()?).await }
    });
    let r1 = io1.write(2).await?;
    io1.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let err1 = set1
        .await?
        .err()
        .ok_or("invalid selectors must not match")?;
    assert!(
        err1.body
            .message()
            .contains("advertised no model config option"),
        "err={}",
        err1.body.message()
    );

    // 2. Malformed config_option_update clears previously valid model_option.
    let (_g2, cwd2) = temp_workspace("stale-clear")?;
    let (io2, s2) = init_omp_session().await?;
    let open2 = spawn_open(s2.clone(), cwd2, "default")?;
    let new2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": new2["id"],
        "result": {
            "sessionId": "omp-stale-2",
            "modes": omp_modes("default"),
            "configOptions": omp_config_options("default", "openai/gpt-5.4", "off", &["openai/gpt-5.4"])
        }
    }))?;
    assert_eq!(open2.await??, "omp-stale-2");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "omp-stale-2",
            "update": {"sessionUpdate": "config_option_update", "configOptions": "malformed"}
        }
    }))?;
    let set2 = tokio::spawn({
        let s2 = s2.clone();
        async move { s2.set_model("openai/gpt-5.4", cx()?).await }
    });
    let r2 = io2.write(2).await?;
    io2.emit(json!({"jsonrpc": "2.0", "id": r2["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let err2 = set2.await?.err().ok_or("stale selector must be cleared")?;
    assert!(
        err2.body
            .message()
            .contains("advertised no model config option"),
        "err={}",
        err2.body.message()
    );

    Ok(())
}

#[tokio::test]
async fn model_fallback_rejects_unadvertised_model_before_rpc() -> Check {
    // Unadvertised model fails closed BEFORE sending session/set_config_option.
    let (_g3, cwd3) = temp_workspace("unadvertised")?;
    let (io3, s3) = init_omp_session().await?;
    let open3 = spawn_open(s3.clone(), cwd3, "default")?;
    let new3 = io3.write(1).await?;
    io3.emit(json!({
        "jsonrpc": "2.0",
        "id": new3["id"],
        "result": {
            "sessionId": "omp-unadv-3",
            "modes": omp_modes("default"),
            "configOptions": omp_config_options("default", "openai/gpt-5.4", "off", &["openai/gpt-5.4"])
        }
    }))?;
    assert_eq!(open3.await??, "omp-unadv-3");
    let set3 = tokio::spawn({
        let s3 = s3.clone();
        async move { s3.set_model("anthropic/not-listed", cx()?).await }
    });
    let r3 = io3.write(2).await?;
    io3.emit(json!({"jsonrpc": "2.0", "id": r3["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let err3 = set3
        .await?
        .err()
        .ok_or("unadvertised model must fail closed")?;
    assert!(
        err3.body.message().contains("does not advertise model"),
        "err={}",
        err3.body.message()
    );
    assert!(s3.observe()?.failure.is_some());
    Ok(())
}

#[tokio::test]
async fn generic_acp_harness_grouped_model_options_and_error_poisoning() -> Check {
    // Non-omp ACP agent advertising grouped model select options.
    let (_g1, cwd1) = temp_workspace("grouped-model")?;
    let (io1, s1) = new_session().await?;
    let init = tokio::spawn({
        let s1 = s1.clone();
        async move { s1.initialize(cx()?).await }
    });
    let init_req = io1.write(0).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": init_req["id"],
        "result": {"protocolVersion": 1, "agentInfo": {"name": "other-acp", "version": "1.0.0"}}
    }))?;
    init.await??;
    let grouped = json!([{
        "id": "model_selector",
        "category": "model",
        "type": "select",
        "currentValue": "alpha/v1",
        "options": [
            {"group": "alpha", "name": "Alpha", "options": [{"value": "alpha/v1", "name": "V1"}]},
            {"group": "beta", "name": "Beta", "options": [{"value": "beta/v2", "name": "V2"}]}
        ]
    }]);
    let open1 = spawn_open(s1.clone(), cwd1, "")?;
    let new1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": new1["id"],
        "result": {"sessionId": "other-1", "configOptions": grouped}
    }))?;
    assert_eq!(open1.await??, "other-1");

    let set_ok = tokio::spawn({
        let s1 = s1.clone();
        async move { s1.set_model("beta/v2", cx()?).await }
    });
    let r1 = io1.write(2).await?;
    assert_eq!(r1["method"], "session/set_model");
    io1.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let r2 = io1.write(3).await?;
    assert_eq!(r2["method"], "session/set_config_option");
    assert_eq!(r2["params"]["configId"], "model_selector");
    assert_eq!(r2["params"]["value"], "beta/v2");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": r2["id"],
        "result": {"configOptions": [{
            "id": "model_selector",
            "category": "model",
            "type": "select",
            "currentValue": "beta/v2",
            "options": grouped[0]["options"]
        }]}
    }))?;
    set_ok.await??;

    // A set_config_option error after -32601 must poison the session.
    let set_err = tokio::spawn({
        let s1 = s1.clone();
        async move { s1.set_model("alpha/v1", cx()?).await }
    });
    let r3 = io1.write(4).await?;
    io1.emit(json!({"jsonrpc": "2.0", "id": r3["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let r4 = io1.write(5).await?;
    io1.emit(json!({"jsonrpc": "2.0", "id": r4["id"], "error": {"code": -32602, "message": "provider disabled"}}))?;
    let err = set_err
        .await?
        .err()
        .ok_or("set_config_option rejection must fail")?;
    assert!(
        err.body.message().contains("rejected model") && err.body.message().contains("-32602"),
        "err={}",
        err.body.message()
    );
    assert!(s1.observe()?.failure.is_some());
    Ok(())
}

#[tokio::test]
async fn ambiguous_duplicate_ids_across_categories_and_past_index_64_fail_closed() -> Check {
    // 1. Model and thought_level sharing the same id must both fail closed as ambiguous.
    let (_g1, cwd1) = temp_workspace("dup-cross-cat")?;
    let (io1, s1) = init_omp_session().await?;
    let open1 = spawn_open(s1.clone(), cwd1, "default")?;
    let new1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": new1["id"],
        "result": {
            "sessionId": "omp-dup-1",
            "modes": omp_modes("default"),
            "configOptions": [
                {"id": "shared_id", "category": "model", "type": "select", "currentValue": "m1", "options": [{"value": "m1"}]},
                {"id": "shared_id", "category": "thought_level", "type": "select", "currentValue": "low", "options": [{"value": "low"}]}
            ]
        }
    }))?;
    assert_eq!(open1.await??, "omp-dup-1");

    let set_m = tokio::spawn({
        let s1 = s1.clone();
        async move { s1.set_model("m1", cx()?).await }
    });
    let r1 = io1.write(2).await?;
    io1.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let err_m = set_m
        .await?
        .err()
        .ok_or("shared id must fail closed for model")?;
    assert!(
        err_m.body.message().contains("ambiguous"),
        "expected ambiguous cause, got: {}",
        err_m.body.message()
    );

    let (_g1b, cwd1b) = temp_workspace("dup-cross-cat-thought")?;
    let (io1b, s1b) = init_omp_session().await?;
    let open1b = spawn_open(s1b.clone(), cwd1b, "default")?;
    let new1b = io1b.write(1).await?;
    io1b.emit(json!({
        "jsonrpc": "2.0",
        "id": new1b["id"],
        "result": {
            "sessionId": "omp-dup-1b",
            "modes": omp_modes("default"),
            "configOptions": [
                {"id": "shared_id", "category": "model", "type": "select", "currentValue": "m1", "options": [{"value": "m1"}]},
                {"id": "shared_id", "category": "thought_level", "type": "select", "currentValue": "low", "options": [{"value": "low"}]}
            ]
        }
    }))?;
    assert_eq!(open1b.await??, "omp-dup-1b");
    let err_t = s1b
        .set_reasoning_effort("low", cx()?)
        .await
        .err()
        .ok_or("shared id must fail closed for thought_level")?;
    assert!(
        err_t.body.message().contains("ambiguous"),
        "expected ambiguous thought_level cause, got: {}",
        err_t.body.message()
    );

    // 2. Duplicate id past index 64 must still be detected and rejected as ambiguous.
    let (_g2, cwd2) = temp_workspace("dup-past-64")?;
    let (io2, s2) = init_omp_session().await?;
    let mut opts = vec![json!({
        "id": "model",
        "category": "model",
        "type": "select",
        "currentValue": "m1",
        "options": [{"value": "m1"}]
    })];
    for i in 0..65 {
        opts.push(json!({"id": format!("extra_{i}"), "type": "select", "currentValue": "v", "options": [{"value": "v"}]}));
    }
    opts.push(json!({"id": "model", "category": "other", "type": "select", "currentValue": "x", "options": [{"value": "x"}]}));
    let open2 = spawn_open(s2.clone(), cwd2, "default")?;
    let new2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": new2["id"],
        "result": {"sessionId": "omp-dup-2", "modes": omp_modes("default"), "configOptions": opts}
    }))?;
    assert_eq!(open2.await??, "omp-dup-2");
    let set_m2 = tokio::spawn({
        let s2 = s2.clone();
        async move { s2.set_model("m1", cx()?).await }
    });
    let r2 = io2.write(2).await?;
    io2.emit(json!({"jsonrpc": "2.0", "id": r2["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let err_m2 = set_m2
        .await?
        .err()
        .ok_or("duplicate past index 64 must fail closed")?;
    assert!(
        err_m2.body.message().contains("ambiguous"),
        "expected ambiguous cause, got: {}",
        err_m2.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn duplicate_id_in_set_config_option_readback_fails_closed() -> Check {
    let (_guard, cwd) = temp_workspace("dup-readback")?;
    let (io, session) = init_omp_session().await?;
    let models = ["openai/gpt-5.4", "anthropic/claude-sonnet-4"];
    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "omp-dup-rb",
            "modes": omp_modes("default"),
            "configOptions": omp_config_options("default", models[0], "off", &models)
        }
    }))?;
    assert_eq!(open.await??, "omp-dup-rb");

    let set_m = tokio::spawn({
        let session = session.clone();
        async move { session.set_model(models[1], cx()?).await }
    });
    let r1 = io.write(2).await?;
    io.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let r2 = io.write(3).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": r2["id"],
        "result": {
            "configOptions": [
                {"id": "mode", "category": "mode", "type": "select", "currentValue": "default", "options": [{"value": "default"}]},
                {"id": "model", "category": "model", "type": "select", "currentValue": models[1], "options": [{"value": models[1]}]},
                {"id": "model", "category": "other", "type": "select", "currentValue": models[0], "options": [{"value": models[0]}]}
            ]
        }
    }))?;
    let err = set_m
        .await?
        .err()
        .ok_or("duplicate id in readback must fail closed")?;
    assert!(
        err.body.message().contains("ambiguous"),
        "expected ambiguous readback refusal, got: {}",
        err.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn distinct_ids_sharing_thought_level_category_use_first_in_array_order() -> Check {
    let (_guard, cwd) = temp_workspace("distinct-thought")?;
    let (io, session) = init_omp_session().await?;
    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "omp-dist-1",
            "modes": omp_modes("default"),
            "configOptions": [
                {"id": "mode", "category": "mode", "type": "select", "currentValue": "default", "options": [{"value": "default"}]},
                {"id": "thinking_primary", "category": "thought_level", "type": "select", "currentValue": "low", "options": [{"value": "low"}, {"value": "high"}]},
                {"id": "thinking_secondary", "category": "thought_level", "type": "select", "currentValue": "off", "options": [{"value": "off"}]}
            ]
        }
    }))?;
    assert_eq!(open.await??, "omp-dist-1");

    let set_eff = tokio::spawn({
        let session = session.clone();
        async move { session.set_reasoning_effort("high", cx()?).await }
    });
    let r = io.write(2).await?;
    assert_eq!(r["params"]["configId"], "thinking_primary");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": r["id"],
        "result": {
            "configOptions": [
                {"id": "mode", "category": "mode", "type": "select", "currentValue": "default", "options": [{"value": "default"}]},
                {"id": "thinking_primary", "category": "thought_level", "type": "select", "currentValue": "high", "options": [{"value": "low"}, {"value": "high"}]},
                {"id": "thinking_secondary", "category": "thought_level", "type": "select", "currentValue": "off", "options": [{"value": "off"}]}
            ]
        }
    }))?;
    set_eff.await??;
    Ok(())
}

#[tokio::test]
async fn model_fallback_rejects_missing_or_null_type() -> Check {
    // 1. Missing type on model selector must be rejected for the model fallback.
    let (_g1, cwd1) = temp_workspace("missing-type")?;
    let (io1, s1) = init_omp_session().await?;
    let open1 = spawn_open(s1.clone(), cwd1, "default")?;
    let new1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": new1["id"],
        "result": {
            "sessionId": "omp-notype-1",
            "modes": omp_modes("default"),
            "configOptions": [
                {"id": "model", "category": "model", "currentValue": "m1", "options": [{"value": "m1"}]}
            ]
        }
    }))?;
    assert_eq!(open1.await??, "omp-notype-1");
    let set1 = tokio::spawn({
        let s1 = s1.clone();
        async move { s1.set_model("m1", cx()?).await }
    });
    let r1 = io1.write(2).await?;
    io1.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let err1 = set1
        .await?
        .err()
        .ok_or("model option without explicit select type must fail closed")?;
    assert!(
        err1.body
            .message()
            .contains("advertised no model config option"),
        "expected missing-option refusal, got: {}",
        err1.body.message()
    );

    // 1b. Explicit type: null on model selector must also be rejected.
    let (_g1n, cwd1n) = temp_workspace("null-type")?;
    let (io1n, s1n) = init_omp_session().await?;
    let open1n = spawn_open(s1n.clone(), cwd1n, "default")?;
    let new1n = io1n.write(1).await?;
    io1n.emit(json!({
        "jsonrpc": "2.0",
        "id": new1n["id"],
        "result": {
            "sessionId": "omp-nulltype-1",
            "modes": omp_modes("default"),
            "configOptions": [
                {"id": "model", "category": "model", "type": null, "currentValue": "m1", "options": [{"value": "m1"}]}
            ]
        }
    }))?;
    assert_eq!(open1n.await??, "omp-nulltype-1");
    let set1n = tokio::spawn({
        let s1n = s1n.clone();
        async move { s1n.set_model("m1", cx()?).await }
    });
    let r1n = io1n.write(2).await?;
    io1n.emit(json!({"jsonrpc": "2.0", "id": r1n["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let err1n = set1n
        .await?
        .err()
        .ok_or("model option with null type must fail closed")?;
    assert!(
        err1n
            .body
            .message()
            .contains("advertised no model config option"),
        "expected missing-option refusal for null type, got: {}",
        err1n.body.message()
    );

    Ok(())
}

#[tokio::test]
async fn model_fallback_rejects_mixed_flat_and_grouped_options() -> Check {
    // Mixed flat + grouped options must be treated as incomplete and fail closed.
    let (_g2, cwd2) = temp_workspace("mixed-opts")?;
    let (io2, s2) = init_omp_session().await?;
    let open2 = spawn_open(s2.clone(), cwd2, "default")?;
    let new2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": new2["id"],
        "result": {
            "sessionId": "omp-mixed-2",
            "modes": omp_modes("default"),
            "configOptions": [{
                "id": "model",
                "category": "model",
                "type": "select",
                "currentValue": "m1",
                "options": [
                    {"value": "m1"},
                    {"group": "g", "options": [{"value": "m2"}]}
                ]
            }]
        }
    }))?;
    assert_eq!(open2.await??, "omp-mixed-2");
    let set2 = tokio::spawn({
        let s2 = s2.clone();
        async move { s2.set_model("m1", cx()?).await }
    });
    let r2 = io2.write(2).await?;
    io2.emit(json!({"jsonrpc": "2.0", "id": r2["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let err2 = set2
        .await?
        .err()
        .ok_or("mixed flat/grouped options must fail closed")?;
    assert!(
        err2.body.message().contains("incomplete or invalid"),
        "err={}",
        err2.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn reasoning_effort_reordering_two_model_selectors_and_reverting_selected_id_fails_closed()
-> Check {
    let (_guard, cwd) = temp_workspace("reorder-model")?;
    let (io, session) = init_omp_session().await?;
    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "omp-reorder-1",
            "modes": omp_modes("default"),
            "configOptions": [
                {"id": "mode", "category": "mode", "type": "select", "currentValue": "default", "options": [{"value": "default"}]},
                {"id": "model_primary", "category": "model", "type": "select", "currentValue": "m0", "options": [{"value": "m0"}, {"value": "m1"}]},
                {"id": "model_secondary", "category": "model", "type": "select", "currentValue": "m1", "options": [{"value": "m0"}, {"value": "m1"}]},
                {"id": "thinking", "category": "thought_level", "type": "select", "currentValue": "off", "options": [{"value": "off"}, {"value": "high"}]}
            ]
        }
    }))?;
    assert_eq!(open.await??, "omp-reorder-1");

    let set_m = tokio::spawn({
        let session = session.clone();
        async move { session.set_model("m1", cx()?).await }
    });
    let r1 = io.write(2).await?;
    io.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let r2 = io.write(3).await?;
    assert_eq!(r2["params"]["configId"], "model_primary");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": r2["id"],
        "result": {
            "configOptions": [
                {"id": "mode", "category": "mode", "type": "select", "currentValue": "default", "options": [{"value": "default"}]},
                {"id": "model_primary", "category": "model", "type": "select", "currentValue": "m1", "options": [{"value": "m0"}, {"value": "m1"}]},
                {"id": "model_secondary", "category": "model", "type": "select", "currentValue": "m1", "options": [{"value": "m0"}, {"value": "m1"}]},
                {"id": "thinking", "category": "thought_level", "type": "select", "currentValue": "off", "options": [{"value": "off"}, {"value": "high"}]}
            ]
        }
    }))?;
    set_m.await??;

    // Agent reorders model_secondary ("m1") before model_primary (reverted to "m0").
    let set_eff = tokio::spawn({
        let session = session.clone();
        async move { session.set_reasoning_effort("high", cx()?).await }
    });
    let r3 = io.write(4).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": r3["id"],
        "result": {
            "configOptions": [
                {"id": "mode", "category": "mode", "type": "select", "currentValue": "default", "options": [{"value": "default"}]},
                {"id": "model_secondary", "category": "model", "type": "select", "currentValue": "m1", "options": [{"value": "m0"}, {"value": "m1"}]},
                {"id": "model_primary", "category": "model", "type": "select", "currentValue": "m0", "options": [{"value": "m0"}, {"value": "m1"}]},
                {"id": "thinking", "category": "thought_level", "type": "select", "currentValue": "high", "options": [{"value": "off"}, {"value": "high"}]}
            ]
        }
    }))?;
    let err = set_eff
        .await?
        .err()
        .ok_or("reverting selected model configId behind a reordered selector must fail closed")?;
    assert!(
        err.body.message().contains("\"m1\"") && err.body.message().contains("\"m0\""),
        "err={}",
        err.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn model_selector_past_index_64_is_discovered_and_selected() -> Check {
    let (_guard, cwd) = temp_workspace("past-64")?;
    let (io, session) = init_omp_session().await?;
    let mut opts = vec![json!({
        "id": "mode",
        "category": "mode",
        "type": "select",
        "currentValue": "default",
        "options": [{"value": "default"}]
    })];
    for i in 0..65 {
        opts.push(json!({"id": format!("opt_{i}"), "type": "select", "currentValue": "v", "options": [{"value": "v"}]}));
    }
    opts.push(json!({
        "id": "model_late",
        "category": "model",
        "type": "select",
        "currentValue": "m0",
        "options": [{"value": "m0"}, {"value": "m1"}]
    }));
    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {"sessionId": "omp-late-1", "modes": omp_modes("default"), "configOptions": opts}
    }))?;
    assert_eq!(open.await??, "omp-late-1");

    let set_m = tokio::spawn({
        let session = session.clone();
        async move { session.set_model("m1", cx()?).await }
    });
    let r1 = io.write(2).await?;
    io.emit(json!({"jsonrpc": "2.0", "id": r1["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let r2 = io.write(3).await?;
    assert_eq!(r2["params"]["configId"], "model_late");
    let mut updated = opts.clone();
    if let Some(last) = updated.last_mut() {
        last["currentValue"] = json!("m1");
    }
    io.emit(json!({"jsonrpc": "2.0", "id": r2["id"], "result": {"configOptions": updated}}))?;
    set_m.await??;
    Ok(())
}
