//! Protocol tests for Amp (`amp-acp`):
//! - enforces `execution-environment = "local"` and `permission = "default"` on both `session/new`
//!   and `session/load` under every non-bypass profile, resetting persisted `orb` and `bypass`
//! - falls back from `session/set_model` `-32601` to `session/set_config_option("amp-model", ...)`
//!   and sets `reasoning-effort` via `session/set_config_option`
//! - fails closed on absent, ambiguous, malformed, non-select, extra-mode, reverted, or rejected
//!   options and on runtime drift of either `permission` or `execution-environment`
//! - skips enforcement under named bypass (`NeverAsk`) and honors configured `amp` precedence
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
        "se-amp-proto-{label}-{}-{}",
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
        network: true,
        approval: ApprovalMode::NonInteractive,
    })
}

fn amp_config_options(exec_env: &str, perm: &str, model: &str, effort: &str) -> Value {
    json!([
        {
            "type": "select",
            "id": "execution-environment",
            "name": "Execution Environment",
            "category": "mode",
            "currentValue": exec_env,
            "options": [
                {"value": "local", "name": "Local"},
                {"value": "orb", "name": "Orb"}
            ]
        },
        {
            "type": "select",
            "id": "permission",
            "name": "Permissions",
            "category": "mode",
            "currentValue": perm,
            "options": [
                {"value": "default", "name": "Default"},
                {"value": "bypass", "name": "Bypass"}
            ]
        },
        {
            "type": "select",
            "id": "amp-model",
            "name": "Model",
            "category": "model",
            "currentValue": model,
            "options": [
                {"value": "default", "name": "Default"},
                {"value": "anthropic/claude-sonnet-4", "name": "Claude Sonnet 4"}
            ]
        },
        {
            "type": "select",
            "id": "reasoning-effort",
            "name": "Reasoning Effort",
            "category": "thought_level",
            "currentValue": effort,
            "options": [
                {"value": "auto", "name": "Auto"},
                {"value": "low", "name": "Low"},
                {"value": "high", "name": "High"}
            ]
        }
    ])
}

async fn init_amp_with(
    policy: PermissionPolicy,
    agent_name: &str,
    auth_methods: Value,
    mark_configured: bool,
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
            "agentCapabilities": {
                "loadSession": true,
                "mcpCapabilities": {"http": true, "sse": true}
            },
            "authMethods": auth_methods,
            "agentInfo": {"name": agent_name, "version": "0.13.0"}
        }
    }))?;
    init.await??;
    if mark_configured {
        session.mark_configured_amp()?;
    }
    Ok((io, session))
}

async fn wait_for_failure(session: &Session) -> Check<se_types::ErrorBody> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Some(fail) = session.observe()?.failure {
            return Ok(fail);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("timed out waiting for session failure".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

async fn expect_amp_reset_switches(io: &FakeIo) -> Check {
    let sw1 = io.write(2).await?;
    assert_eq!(sw1["method"], "session/set_config_option");
    assert_eq!(sw1["params"]["configId"], "execution-environment");
    assert_eq!(sw1["params"]["value"], "local");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": sw1["id"],
        "result": {"configOptions": amp_config_options("local", "bypass", "default", "auto")}
    }))?;

    let sw2 = io.write(3).await?;
    assert_eq!(sw2["method"], "session/set_config_option");
    assert_eq!(sw2["params"]["configId"], "permission");
    assert_eq!(sw2["params"]["value"], "default");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": sw2["id"],
        "result": {"configOptions": amp_config_options("local", "default", "default", "auto")}
    }))?;
    Ok(())
}

#[tokio::test]
async fn amp_resets_orb_and_bypass_on_open_sets_model_effort_and_detects_drift() -> Check {
    let (_g, cwd) = temp_workspace("open-reset")?;
    let (io, s) = init_amp_with(
        default_policy(),
        "amp-acp",
        json!([{"id": "setup", "name": "Amp API Key Setup"}]),
        true,
    )
    .await?;

    let open = tokio::spawn({
        let s = Arc::clone(&s);
        let cwd = cwd.clone();
        async move {
            s.open_with_request(
                OpenRequest {
                    cwd: &cwd,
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
    let req_new = io.write(1).await?;
    assert_eq!(req_new["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "S-amp-1",
            "configOptions": amp_config_options("orb", "bypass", "default", "auto")
        }
    }))?;
    expect_amp_reset_switches(&io).await?;
    assert_eq!(open.await??, "S-amp-1");

    // Model falls back from session/set_model -32601 to session/set_config_option("amp-model").
    let set_model = tokio::spawn({
        let s = Arc::clone(&s);
        async move { s.set_model("anthropic/claude-sonnet-4", cx()?).await }
    });
    let r_sm = io.write(4).await?;
    assert_eq!(r_sm["method"], "session/set_model");
    io.emit(json!({"jsonrpc": "2.0", "id": r_sm["id"], "error": {"code": -32601, "message": "Method not found"}}))?;
    let r_cm = io.write(5).await?;
    assert_eq!(r_cm["method"], "session/set_config_option");
    assert_eq!(r_cm["params"]["configId"], "amp-model");
    assert_eq!(r_cm["params"]["value"], "anthropic/claude-sonnet-4");
    io.emit(json!({
        "jsonrpc": "2.0", "id": r_cm["id"],
        "result": {"configOptions": amp_config_options("local", "default", "anthropic/claude-sonnet-4", "auto")}
    }))?;
    set_model.await??;

    // Reasoning effort updates via session/set_config_option("reasoning-effort").
    let set_eff = tokio::spawn({
        let s = Arc::clone(&s);
        async move { s.set_reasoning_effort("high", cx()?).await }
    });
    let r_ef = io.write(6).await?;
    assert_eq!(r_ef["params"]["configId"], "reasoning-effort");
    assert_eq!(r_ef["params"]["value"], "high");
    io.emit(json!({
        "jsonrpc": "2.0", "id": r_ef["id"],
        "result": {"configOptions": amp_config_options("local", "default", "anthropic/claude-sonnet-4", "high")}
    }))?;
    set_eff.await??;

    // Runtime drift of execution-environment back to "orb" must fail closed.
    io.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {
            "sessionId": "S-amp-1",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": amp_config_options("orb", "default", "anthropic/claude-sonnet-4", "high")
            }
        }
    }))?;
    let fail = wait_for_failure(&s).await?;
    assert!(
        fail.message().contains("execution-environment") && fail.message().contains("orb"),
        "expected execution-environment drift failure, got: {}",
        fail.message()
    );
    Ok(())
}

#[tokio::test]
async fn amp_resets_persisted_bypass_and_orb_on_load_and_detects_permission_drift() -> Check {
    let (_g, cwd) = temp_workspace("load-reset")?;
    let (io, s) = init_amp_with(
        default_policy(),
        "amp-acp",
        json!([{"id": "setup", "name": "Amp API Key Setup"}]),
        true,
    )
    .await?;

    let load = tokio::spawn({
        let s = Arc::clone(&s);
        let cwd = cwd.clone();
        async move {
            s.open_with_request(
                OpenRequest {
                    cwd: &cwd,
                    mcp_servers: Vec::new(),
                    previous: Some((
                        "S-amp-old",
                        vec![CapturedMessage {
                            role: "user".into(),
                            text: "prior".into(),
                        }],
                    )),
                    required_mode: "",
                    unadvertised_http_mcp: false,
                    auth_method: OpenAuth::None,
                },
                cx()?,
            )
            .await
        }
    });
    let req_load = io.write(1).await?;
    assert_eq!(req_load["method"], "session/load");
    assert_eq!(req_load["params"]["sessionId"], "S-amp-old");
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "S-amp-old",
            "update": {
                "sessionUpdate": "user_message_chunk",
                "content": {"type": "text", "text": "prior"}
            }
        }
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_load["id"],
        "result": {
            "configOptions": amp_config_options("orb", "bypass", "default", "auto")
        }
    }))?;

    let sw1 = io.write(2).await?;
    assert_eq!(sw1["params"]["configId"], "execution-environment");
    assert_eq!(sw1["params"]["value"], "local");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": sw1["id"],
        "result": {"configOptions": amp_config_options("local", "bypass", "default", "auto")}
    }))?;

    let sw2 = io.write(3).await?;
    assert_eq!(sw2["params"]["configId"], "permission");
    assert_eq!(sw2["params"]["value"], "default");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": sw2["id"],
        "result": {"configOptions": amp_config_options("local", "default", "default", "auto")}
    }))?;
    assert_eq!(load.await??, "S-amp-old");

    // Runtime drift of permission back to "bypass" must fail closed.
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "S-amp-old",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": amp_config_options("local", "bypass", "default", "auto")
            }
        }
    }))?;
    let fail = wait_for_failure(&s).await?;
    assert!(
        fail.message().contains("permission") && fail.message().contains("bypass"),
        "expected permission drift failure, got: {}",
        fail.message()
    );
    Ok(())
}

async fn assert_open_refused_without_switch(label: &str, config_options: Value) -> Check {
    let (_g, cwd) = temp_workspace(label)?;
    let (io, s) = init_amp_with(default_policy(), "amp-acp", json!([]), true).await?;
    let open = tokio::spawn({
        let s = Arc::clone(&s);
        let cwd = cwd.clone();
        async move {
            s.open_with_request(
                OpenRequest {
                    cwd: &cwd,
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
    let req_new = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {"sessionId": "S-bad", "configOptions": config_options}
    }))?;
    assert!(
        open.await?.is_err(),
        "{label}: expected fail-closed open refusal"
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), io.write(2))
            .await
            .is_err(),
        "{label}: must not send session/set_config_option for absent/malformed/ambiguous options"
    );
    Ok(())
}

#[tokio::test]
async fn amp_fails_closed_on_absent_malformed_extra_mode_or_reverted_options() -> Check {
    // 1. Missing permission option
    assert_open_refused_without_switch(
        "missing-perm",
        json!([{"type": "select", "id": "execution-environment", "category": "mode", "currentValue": "local"}]),
    )
    .await?;
    // 2. Non-select type for permission
    assert_open_refused_without_switch(
        "non-select",
        json!([
            {"type": "select", "id": "execution-environment", "category": "mode", "currentValue": "local"},
            {"type": "boolean", "id": "permission", "category": "mode", "currentValue": false}
        ]),
    )
    .await?;
    // 3. Extra third category="mode" option
    assert_open_refused_without_switch(
        "extra-mode",
        json!([
            {"type": "select", "id": "execution-environment", "category": "mode", "currentValue": "local"},
            {"type": "select", "id": "permission", "category": "mode", "currentValue": "default"},
            {"type": "select", "id": "shadow-mode", "category": "mode", "currentValue": "yolo"}
        ]),
    )
    .await?;
    // 4. Switching permission reverts execution-environment back to "orb" -> fails closed!
    let (_g, cwd) = temp_workspace("reverted")?;
    let (io, s) = init_amp_with(default_policy(), "amp-acp", json!([]), true).await?;
    let open = tokio::spawn({
        let s = Arc::clone(&s);
        let cwd = cwd.clone();
        async move {
            s.open_with_request(
                OpenRequest {
                    cwd: &cwd,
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
    let req_new = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "S-rev",
            "configOptions": amp_config_options("orb", "bypass", "default", "auto")
        }
    }))?;
    let sw1 = io.write(2).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": sw1["id"],
        "result": {"configOptions": amp_config_options("local", "bypass", "default", "auto")}
    }))?;
    let sw2 = io.write(3).await?;
    // Second switch claims permission="default" but reverts execution-environment back to "orb".
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": sw2["id"],
        "result": {"configOptions": amp_config_options("orb", "default", "default", "auto")}
    }))?;
    let err = open
        .await?
        .err()
        .ok_or("expected reverted switch refusal")?;
    assert!(
        err.body.message().contains("execution-environment") && err.body.message().contains("orb"),
        "expected reverted execution-environment error, got: {}",
        err.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn amp_bypass_profile_auth_retry_and_configured_precedence() -> Check {
    // 1. Named bypass (NeverAsk) skips enforcement even when orb + bypass are active.
    let (_g1, cwd1) = temp_workspace("bypass")?;
    let (io1, s1) = init_amp_with(PermissionPolicy::NeverAsk, "amp-acp", json!([]), true).await?;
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
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": r1["id"],
        "result": {
            "sessionId": "S-bypass",
            "configOptions": amp_config_options("orb", "bypass", "default", "auto")
        }
    }))?;
    assert_eq!(open1.await??, "S-bypass");

    // 2. Configured amp wins over conflicting advertised copilot-login AND retries authenticate("setup") on -32000.
    let (_g2, cwd2) = temp_workspace("auth-prec")?;
    let (io2, s2) = init_amp_with(
        default_policy(),
        "amp-acp",
        json!([{"id": "copilot-login", "name": "Copilot"}, {"id": "setup", "name": "Setup"}]),
        true,
    )
    .await?;
    assert!(!s2.is_copilot()?);
    let open2 = tokio::spawn({
        let s2 = Arc::clone(&s2);
        let cwd2 = cwd2.clone();
        async move {
            s2.open_with_request(
                OpenRequest {
                    cwd: &cwd2,
                    mcp_servers: Vec::new(),
                    previous: None,
                    required_mode: "",
                    unadvertised_http_mcp: false,
                    auth_method: OpenAuth::Advertised("setup"),
                },
                cx()?,
            )
            .await
        }
    });
    let r_new1 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": r_new1["id"],
        "error": {"code": -32000, "message": "Authentication required"}
    }))?;
    let r_auth = io2.write(2).await?;
    assert_eq!(r_auth["method"], "authenticate");
    assert_eq!(r_auth["params"]["methodId"], "setup");
    io2.emit(json!({"jsonrpc": "2.0", "id": r_auth["id"], "result": {}}))?;
    let r_new2 = io2.write(3).await?;
    assert_eq!(r_new2["method"], "session/new");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": r_new2["id"],
        "result": {
            "sessionId": "S-auth-ok",
            "configOptions": amp_config_options("local", "default", "default", "auto")
        }
    }))?;
    assert_eq!(open2.await??, "S-auth-ok");
    Ok(())
}
