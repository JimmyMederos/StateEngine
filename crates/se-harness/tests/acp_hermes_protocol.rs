//! Protocol tests for Hermes Agent (`hermes acp`) mode-mirror enforcement:
//! - exact Hermes `modes` (`default`/`accept_edits`/`dont_ask`) <->
//!   `configOptions[id="edit_approval_policy"]` (`ask`/`workspace_session`/`session`) correspondence
//! - rejects contradictory open (`default` + `session`)
//! - switches `dont_ask`/`session` -> `default` via `session/set_mode`, rejects `"session"`
//!   during switch or in first post-switch config update
//! - latches first contradiction during switch (`null` then `"ask"` fails closed)
//! - rejects replacing `edit_approval_policy` with `id = "mode"` or `configOptions: null`
//! - rejects pre-enforcement clear before `enforce_required_mode`
//! - rejects truncated >64 `availableModes` and duplicate mode entries past index 64 when enforced,
//!   while unconstrained (`mode = ""`) keeps first-wins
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
        "se-hermes-proto-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let cwd = dir.to_string_lossy().into_owned();
    Ok((TempDirGuard(dir), cwd))
}

fn hermes_modes(current: &str) -> Value {
    json!({
        "currentModeId": current,
        "availableModes": [
            {"id": "default", "name": "Default"},
            {"id": "accept_edits", "name": "Accept Edits"},
            {"id": "dont_ask", "name": "Don't Ask"}
        ]
    })
}

fn hermes_config_options(edit_policy: Value, effort: &str) -> Value {
    json!([
        {
            "id": "edit_approval_policy",
            "name": "Edits",
            "category": "mode",
            "type": "select",
            "currentValue": edit_policy,
            "options": [
                {"value": "ask", "name": "Default"},
                {"value": "workspace_session", "name": "Accept Edits"},
                {"value": "session", "name": "Don't Ask"}
            ]
        },
        {
            "id": "reasoning_effort",
            "name": "Reasoning effort",
            "category": "thought_level",
            "type": "select",
            "currentValue": effort,
            "options": [
                {"value": "default", "name": "default"},
                {"value": "low", "name": "low"},
                {"value": "medium", "name": "medium"},
                {"value": "high", "name": "high"},
                {"value": "xhigh", "name": "xhigh"}
            ]
        }
    ])
}

async fn init_hermes_session() -> Check<(Arc<FakeIo>, Arc<Session>)> {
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
            "agentCapabilities": {"loadSession": true},
            "authMethods": [
                {"id": "openrouter", "name": "openrouter runtime credentials"},
                {"id": "hermes-setup", "name": "Configure Hermes provider", "type": "terminal"}
            ]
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
                    unadvertised_http_mcp: true,
                    auth_method: OpenAuth::None,
                },
                call_cx,
            )
            .await
    }))
}

async fn wait_session_failure(session: &Session) -> Result<String, &'static str> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(obs) = session.observe()
            && let Some(f) = obs.failure
        {
            return Ok(f.message());
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    Err("expected session failure")
}

#[tokio::test]
async fn hermes_mirror_opens_switches_mode_sets_effort_and_detects_drift() -> Check {
    let (_guard, cwd) = temp_workspace("mirror")?;
    let (io, session) = init_hermes_session().await?;
    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "hermes-sess-1",
            "modes": hermes_modes("dont_ask"),
            "configOptions": hermes_config_options(json!("session"), "default")
        }
    }))?;
    let set_mode = io.write(2).await?;
    assert_eq!(set_mode["method"], "session/set_mode");
    assert_eq!(set_mode["params"]["modeId"], "default");
    io.emit(json!({"jsonrpc": "2.0", "id": set_mode["id"], "result": {}}))?;
    assert_eq!(open.await??, "hermes-sess-1");

    let effort = tokio::spawn({
        let session = session.clone();
        async move { session.set_reasoning_effort("high", cx()?).await }
    });
    let set_opt = io.write(3).await?;
    assert_eq!(set_opt["params"]["configId"], "reasoning_effort");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": set_opt["id"],
        "result": {"configOptions": hermes_config_options(json!("ask"), "high")}
    }))?;
    effort.await??;

    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "hermes-sess-1",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": hermes_config_options(json!("session"), "high")
            }
        }
    }))?;
    let msg = wait_session_failure(&session).await?;
    assert!(
        msg.contains("edit_approval_policy") && msg.contains("session"),
        "msg={msg}"
    );
    Ok(())
}

#[tokio::test]
async fn hermes_contradictory_default_with_session_policy_fails_closed() -> Check {
    let (_guard, cwd) = temp_workspace("contradict-open")?;
    let (io, session) = init_hermes_session().await?;
    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "hermes-sess-contradict",
            "modes": hermes_modes("default"),
            "configOptions": hermes_config_options(json!("session"), "default")
        }
    }))?;
    let err = open
        .await?
        .err()
        .ok_or("default+session must fail closed")?;
    assert!(
        err.body.message().contains("disagree"),
        "err={}",
        err.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn hermes_post_switch_stale_session_policy_fails_closed() -> Check {
    let (_guard, cwd) = temp_workspace("stale-post-switch")?;
    let (io, session) = init_hermes_session().await?;
    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "hermes-sess-stale",
            "modes": hermes_modes("dont_ask"),
            "configOptions": hermes_config_options(json!("session"), "default")
        }
    }))?;
    let set_mode = io.write(2).await?;
    io.emit(json!({"jsonrpc": "2.0", "id": set_mode["id"], "result": {}}))?;
    assert_eq!(open.await??, "hermes-sess-stale");

    // First post-switch update still reporting "session" must fail closed (never accepted as baseline).
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "hermes-sess-stale",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": hermes_config_options(json!("session"), "default")
            }
        }
    }))?;
    let msg = wait_session_failure(&session).await?;
    assert!(
        msg.contains("edit_approval_policy") && msg.contains("ask"),
        "msg={msg}"
    );
    Ok(())
}

#[tokio::test]
async fn null_then_ask_during_set_mode_latches_and_fails_closed() -> Check {
    let (_guard, cwd) = temp_workspace("null-then-ask")?;
    let (io, session) = init_hermes_session().await?;
    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "hermes-sess-latch",
            "modes": hermes_modes("dont_ask"),
            "configOptions": hermes_config_options(json!("session"), "default")
        }
    }))?;
    let set_mode = io.write(2).await?;
    for val in [Value::Null, json!("ask")] {
        io.emit(json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "hermes-sess-latch",
                "update": {
                    "sessionUpdate": "config_option_update",
                    "configOptions": hermes_config_options(val, "default")
                }
            }
        }))?;
    }
    io.emit(json!({"jsonrpc": "2.0", "id": set_mode["id"], "result": {}}))?;
    let err = open
        .await?
        .err()
        .ok_or("null-then-ask during switch must fail closed")?;
    assert!(
        err.body.message().contains("edit_approval_policy")
            && err.body.message().contains("No input was offered"),
        "err={}",
        err.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn replacing_mirror_with_mode_entry_and_null_config_options_fail_closed() -> Check {
    for (label, config_options) in [
        (
            "replace-id",
            json!([{"id": "mode", "category": "mode", "type": "select", "currentValue": "default"}]),
        ),
        ("null-array", Value::Null),
    ] {
        let (_guard, cwd) = temp_workspace(label)?;
        let (io, session) = init_hermes_session().await?;
        let open = spawn_open(session.clone(), cwd, "default")?;
        let new_req = io.write(1).await?;
        io.emit(json!({
            "jsonrpc": "2.0",
            "id": new_req["id"],
            "result": {
                "sessionId": "hermes-sess-evade",
                "modes": hermes_modes("default"),
                "configOptions": hermes_config_options(json!("ask"), "default")
            }
        }))?;
        assert_eq!(open.await??, "hermes-sess-evade");
        io.emit(json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "hermes-sess-evade",
                "update": {
                    "sessionUpdate": "config_option_update",
                    "configOptions": config_options
                }
            }
        }))?;
        let msg = wait_session_failure(&session).await?;
        assert!(msg.contains("edit_approval_policy"), "{label}: msg={msg}");
    }
    Ok(())
}

#[tokio::test]
async fn duplicate_mode_past_64_fails_enforced_but_allows_unconstrained() -> Check {
    let mut opts: Vec<Value> = vec![json!({
        "id": "mode",
        "category": "mode",
        "type": "select",
        "currentValue": "default"
    })];
    for i in 0..64 {
        opts.push(json!({"id": format!("extra_{i}"), "type": "select", "currentValue": "v"}));
    }
    opts.push(json!({
        "id": "shadow_mode",
        "category": "mode",
        "type": "select",
        "currentValue": "dont_ask"
    }));

    // Enforced mode must reject duplicate mode entry even at index 65.
    let (_g1, cwd1) = temp_workspace("dup-enforced")?;
    let (io1, s1) = init_hermes_session().await?;
    let open1 = spawn_open(s1.clone(), cwd1, "default")?;
    let req1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {"sessionId": "s-dup-1", "modes": hermes_modes("default"), "configOptions": opts}
    }))?;
    let err = open1
        .await?
        .err()
        .ok_or("enforced duplicate mode must fail closed")?;
    assert!(
        err.body.message().contains("duplicate mode"),
        "err={}",
        err.body.message()
    );

    // Unconstrained (mode = "") keeps first-wins so non-enforced harnesses are never broken.
    let (_g2, cwd2) = temp_workspace("dup-unconstrained")?;
    let (io2, s2) = init_hermes_session().await?;
    let open2 = spawn_open(s2.clone(), cwd2, "")?;
    let req2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req2["id"],
        "result": {"sessionId": "s-dup-2", "modes": hermes_modes("default"), "configOptions": opts}
    }))?;
    assert_eq!(open2.await??, "s-dup-2");
    Ok(())
}

#[tokio::test]
async fn pre_enforcement_mirror_clear_fails_closed() -> Check {
    let (_guard, cwd) = temp_workspace("pre-enforce-clear")?;
    let (io, session) = init_hermes_session().await?;
    let open = spawn_open(session.clone(), cwd, "default")?;
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "hermes-sess-preclear",
            "modes": hermes_modes("default"),
            "configOptions": hermes_config_options(json!("ask"), "default")
        }
    }))?;
    // Emit a clearing update right after session/new (caught during synchronize before enforce_required_mode).
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "hermes-sess-preclear",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": hermes_config_options(Value::Null, "default")
            }
        }
    }))?;
    let err = open
        .await?
        .err()
        .ok_or("pre-enforcement mirror clear must fail closed")?;
    assert!(
        err.body.message().contains("edit_approval_policy")
            && err.body.message().contains("No input was offered"),
        "err={}",
        err.body.message()
    );
    Ok(())
}
