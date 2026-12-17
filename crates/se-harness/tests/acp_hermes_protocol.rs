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

async fn init_non_hermes_session() -> Check<(Arc<FakeIo>, Arc<Session>)> {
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
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "protocolVersion": 1,
            "agentInfo": {"name": "other-agent"},
            "agentCapabilities": {"loadSession": true},
            "authMethods": [{"id": "api-key", "name": "API key"}]
        }
    }))?;
    init.await??;
    Ok((io, session))
}

#[tokio::test]
async fn edit_approval_policy_without_category_mode_fails_closed_on_open_and_drift() -> Check {
    let (_g1, cwd1) = temp_workspace("no-cat-open")?;
    let (io1, s1) = init_hermes_session().await?;
    let open1 = spawn_open(s1.clone(), cwd1, "default")?;
    let req1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {
            "sessionId": "hermes-nocat-1",
            "modes": hermes_modes("default"),
            "configOptions": [{
                "id": "edit_approval_policy",
                "type": "select",
                "currentValue": "session",
                "options": [
                    {"value": "ask"},
                    {"value": "workspace_session"},
                    {"value": "session"}
                ]
            }]
        }
    }))?;
    let err = open1
        .await?
        .err()
        .ok_or("uncategorized default+session must fail closed")?;
    assert!(
        err.body.message().contains("disagree"),
        "err={}",
        err.body.message()
    );

    let (_g2, cwd2) = temp_workspace("no-cat-drift")?;
    let (io2, s2) = init_hermes_session().await?;
    let open2 = spawn_open(s2.clone(), cwd2, "default")?;
    let req2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req2["id"],
        "result": {
            "sessionId": "hermes-nocat-2",
            "modes": hermes_modes("default"),
            "configOptions": hermes_config_options(json!("ask"), "default")
        }
    }))?;
    assert_eq!(open2.await??, "hermes-nocat-2");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "hermes-nocat-2",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": [{"id": "edit_approval_policy", "type": "select", "currentValue": "session"}]
            }
        }
    }))?;
    let msg = wait_session_failure(&s2).await?;
    assert!(
        msg.contains("edit_approval_policy") && msg.contains("session"),
        "msg={msg}"
    );
    Ok(())
}

#[tokio::test]
async fn unrelated_harness_never_gets_hermes_mirror_exception() -> Check {
    let (_guard, cwd) = temp_workspace("unrelated-harness")?;
    let (io, session) = init_non_hermes_session().await?;
    let open = spawn_open(session.clone(), cwd, "default")?;
    let req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "sessionId": "other-1",
            "modes": hermes_modes("default"),
            "configOptions": hermes_config_options(json!("ask"), "default")
        }
    }))?;
    let err = open
        .await?
        .err()
        .ok_or("non-Hermes harness must not get Hermes mirror exception")?;
    assert!(
        err.body.message().contains("disagree"),
        "err={}",
        err.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn non_mirror_enforced_harness_ignores_null_config_options() -> Check {
    let (_guard, cwd) = temp_workspace("non-mirror-null")?;
    let (io, session) = init_non_hermes_session().await?;
    let open = spawn_open(session.clone(), cwd, "default")?;
    let req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "sessionId": "other-null-1",
            "modes": {
                "currentModeId": "plan",
                "availableModes": [{"id": "plan"}, {"id": "default"}]
            }
        }
    }))?;
    let set_mode = io.write(2).await?;
    assert_eq!(set_mode["method"], "session/set_mode");
    io.emit(
        json!({"jsonrpc": "2.0", "id": set_mode["id"], "result": {"configOptions": Value::Null}}),
    )?;
    assert_eq!(open.await??, "other-null-1");
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "other-null-1",
            "update": {"sessionUpdate": "config_option_update", "configOptions": Value::Null}
        }
    }))?;
    let model = tokio::spawn({
        let session = session.clone();
        async move { session.set_model("m1", cx()?).await }
    });
    let set_m = io.write(3).await?;
    io.emit(
        json!({"jsonrpc": "2.0", "id": set_m["id"], "result": {"configOptions": Value::Null}}),
    )?;
    model.await??;
    assert!(session.observe()?.failure.is_none());
    Ok(())
}

#[tokio::test]
async fn truncated_available_modes_overlapping_mode_and_empty_array_drop_fail_closed() -> Check {
    // 1. Over-64 availableModes (all recognized IDs) blocks mirror detection even on Hermes.
    let (_g1, cwd1) = temp_workspace("trunc-modes")?;
    let (io1, s1) = init_hermes_session().await?;
    let open1 = spawn_open(s1.clone(), cwd1, "default")?;
    let req1 = io1.write(1).await?;
    let modes: Vec<Value> = (0..65).map(|_| json!({"id": "default"})).collect();
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {
            "sessionId": "hermes-trunc-1",
            "modes": {"currentModeId": "default", "availableModes": modes},
            "configOptions": hermes_config_options(json!("ask"), "default")
        }
    }))?;
    let err1 = open1
        .await?
        .err()
        .ok_or("truncated availableModes must fail closed")?;
    assert!(
        err1.body.message().contains("disagree"),
        "err={}",
        err1.body.message()
    );

    // 2. Overlapping same-namespace disagreement fails closed.
    let (_g2, cwd2) = temp_workspace("overlap-mode")?;
    let (io2, s2) = init_hermes_session().await?;
    let open2 = spawn_open(s2.clone(), cwd2, "default")?;
    let req2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req2["id"],
        "result": {
            "sessionId": "hermes-overlap-1",
            "modes": hermes_modes("default"),
            "configOptions": [{
                "id": "mode",
                "category": "mode",
                "type": "select",
                "currentValue": "dont_ask",
                "options": [{"value": "default"}, {"value": "dont_ask"}]
            }]
        }
    }))?;
    assert!(
        open2.await?.is_err(),
        "overlapping mode disagreement must fail closed"
    );

    // 3. Dropping edit_approval_policy via empty configOptions array fails closed.
    let (_g3, cwd3) = temp_workspace("empty-drop")?;
    let (io3, s3) = init_hermes_session().await?;
    let open3 = spawn_open(s3.clone(), cwd3, "default")?;
    let req3 = io3.write(1).await?;
    io3.emit(json!({
        "jsonrpc": "2.0",
        "id": req3["id"],
        "result": {
            "sessionId": "hermes-empty-1",
            "modes": hermes_modes("default"),
            "configOptions": hermes_config_options(json!("ask"), "default")
        }
    }))?;
    assert_eq!(open3.await??, "hermes-empty-1");
    io3.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "hermes-empty-1",
            "update": {"sessionUpdate": "config_option_update", "configOptions": []}
        }
    }))?;
    let msg = wait_session_failure(&s3).await?;
    assert!(msg.contains("edit_approval_policy"), "msg={msg}");
    Ok(())
}

#[tokio::test]
async fn hermes_equal_string_edit_approval_policy_cannot_bypass_mirror() -> Check {
    let (_guard, cwd) = temp_workspace("equal-str-bypass")?;
    let (io, session) = init_hermes_session().await?;
    let open = spawn_open(session.clone(), cwd, "default")?;
    let req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "sessionId": "hermes-eq-1",
            "modes": hermes_modes("default"),
            "configOptions": hermes_config_options(json!("default"), "default")
        }
    }))?;
    let err = open
        .await?
        .err()
        .ok_or("Hermes default + edit_approval_policy=default must fail closed")?;
    assert!(
        err.body.message().contains("disagree"),
        "err={}",
        err.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn hermes_config_only_open_and_late_edit_approval_policy_fail_closed() -> Check {
    // 1. Config-only open omitting `modes` with edit_approval_policy="default" must fail closed.
    let (_g1, cwd1) = temp_workspace("config-only-open")?;
    let (io1, s1) = init_hermes_session().await?;
    let open1 = spawn_open(s1.clone(), cwd1, "default")?;
    let req1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {
            "sessionId": "hermes-cfgonly-1",
            "configOptions": hermes_config_options(json!("default"), "default")
        }
    }))?;
    let err1 = open1
        .await?
        .err()
        .ok_or("Hermes config-only edit_approval_policy without modes must fail closed")?;
    assert!(
        err1.body.message().contains("edit_approval_policy")
            && err1.body.message().contains("modes.currentModeId"),
        "err={}",
        err1.body.message()
    );

    // 2. Opening with `modes` only, then receiving a late edit_approval_policy="default" update,
    //    must enforce the Hermes mirror mapping ("ask") rather than falling back to observe_mode.
    let (_g2, cwd2) = temp_workspace("late-mirror")?;
    let (io2, s2) = init_hermes_session().await?;
    let open2 = spawn_open(s2.clone(), cwd2, "default")?;
    let req2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req2["id"],
        "result": {
            "sessionId": "hermes-late-1",
            "modes": hermes_modes("default")
        }
    }))?;
    assert_eq!(open2.await??, "hermes-late-1");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "hermes-late-1",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": hermes_config_options(json!("default"), "default")
            }
        }
    }))?;
    let msg = wait_session_failure(&s2).await?;
    assert!(
        msg.contains("edit_approval_policy") && msg.contains("ask"),
        "msg={msg}"
    );
    Ok(())
}

#[tokio::test]
async fn hermes_unmapped_mode_with_late_null_and_late_activation_removal_fail_closed() -> Check {
    // 1. Unmapped required mode ("plan") + late edit_approval_policy=null must fail closed (never None == None).
    let (_g1, cwd1) = temp_workspace("unmapped-null")?;
    let (io1, s1) = init_hermes_session().await?;
    let open1 = spawn_open(s1.clone(), cwd1, "plan")?;
    let req1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {
            "sessionId": "hermes-plan-1",
            "modes": {"currentModeId": "plan", "availableModes": [{"id": "plan"}]}
        }
    }))?;
    assert_eq!(open1.await??, "hermes-plan-1");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "hermes-plan-1",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": hermes_config_options(Value::Null, "default")
            }
        }
    }))?;
    let msg1 = wait_session_failure(&s1).await?;
    assert!(
        msg1.contains("no known mapping") && msg1.contains("edit_approval_policy"),
        "msg1={msg1}"
    );

    // 2. Late valid edit_approval_policy="ask" activates mirror tracking, so subsequent removal fails closed.
    let (_g2, cwd2) = temp_workspace("late-activate-remove")?;
    let (io2, s2) = init_hermes_session().await?;
    let open2 = spawn_open(s2.clone(), cwd2, "default")?;
    let req2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req2["id"],
        "result": {
            "sessionId": "hermes-late-ok-1",
            "modes": hermes_modes("default")
        }
    }))?;
    assert_eq!(open2.await??, "hermes-late-ok-1");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "hermes-late-ok-1",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": hermes_config_options(json!("ask"), "default")
            }
        }
    }))?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "hermes-late-ok-1",
            "update": {"sessionUpdate": "config_option_update", "configOptions": []}
        }
    }))?;
    let msg2 = wait_session_failure(&s2).await?;
    assert!(
        msg2.contains("cleared or omitted") && msg2.contains("edit_approval_policy"),
        "msg2={msg2}"
    );
    Ok(())
}
