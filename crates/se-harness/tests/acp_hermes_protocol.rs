//! Protocol tests for Hermes Agent (`hermes acp`):
//! - disjoint `modes` (`default`/`accept_edits`/`dont_ask`) alongside
//!   `configOptions[id="edit_approval_policy", category="mode"]` (`ask`/`workspace_session`/`session`)
//! - `session/set_mode("default")` switch from `dont_ask` (`session`) to `default` (`ask`),
//!   followed by `session/set_config_option("reasoning_effort", "high")`
//! - fail-closed drift detection when `edit_approval_policy` silently changes mid-session
//!   or clears to `null` under `ModePolicy::Enforced`
//! - non-disjoint contradiction (`modes` vs `configOptions` sharing values) still fails closed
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

#[tokio::test]
async fn hermes_disjoint_edit_policy_opens_switches_mode_sets_effort_and_detects_drift() -> Check {
    let (_guard, cwd) = temp_workspace("disjoint")?;
    let (io, session) = init_hermes_session().await?;

    // Start in `dont_ask` / `session` (as a resumed session modified elsewhere might),
    // verify StateEngine switches it to `default` via `session/set_mode`, applies `reasoning_effort`,
    // and fails closed if `edit_approval_policy` later drifts to `session`.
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
                        required_mode: "default",
                        unadvertised_http_mcp: true,
                        auth_method: OpenAuth::None,
                    },
                    cx()?,
                )
                .await
        }
    });
    let new_req = io.write(1).await?;
    assert_eq!(new_req["method"], "session/new");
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

    // First post-switch configOptions carries `edit_approval_policy = "ask"` (baseline locked).
    let effort = tokio::spawn({
        let session = session.clone();
        async move { session.set_reasoning_effort("high", cx()?).await }
    });
    let set_opt = io.write(3).await?;
    assert_eq!(set_opt["method"], "session/set_config_option");
    assert_eq!(set_opt["params"]["configId"], "reasoning_effort");
    assert_eq!(set_opt["params"]["value"], "high");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": set_opt["id"],
        "result": {"configOptions": hermes_config_options(json!("ask"), "high")}
    }))?;
    effort.await??;

    // Silent drift on `edit_approval_policy` (`ask` -> `session`) without `current_mode_update`
    // must fail closed!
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
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut failure_msg = None;
    while tokio::time::Instant::now() < deadline {
        if let Some(f) = session.observe()?.failure {
            failure_msg = Some(f.message());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let msg = failure_msg.ok_or("expected silent edit_approval_policy drift to fail closed")?;
    assert!(
        msg.contains("edit_approval_policy") && msg.contains("session"),
        "msg={msg}"
    );
    Ok(())
}

#[tokio::test]
async fn hermes_null_disjoint_config_mode_fails_closed() -> Check {
    let (_guard, cwd) = temp_workspace("null-mode")?;
    let (io, session) = init_hermes_session().await?;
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
                        required_mode: "default",
                        unadvertised_http_mcp: true,
                        auth_method: OpenAuth::None,
                    },
                    cx()?,
                )
                .await
        }
    });
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "hermes-sess-2",
            "modes": hermes_modes("default"),
            "configOptions": hermes_config_options(Value::Null, "default")
        }
    }))?;
    let err = open
        .await?
        .err()
        .ok_or("null mode config option must fail closed")?;
    assert!(
        err.body.message().contains("disagree"),
        "err={}",
        err.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn overlapping_mode_config_disagreement_still_fails_closed() -> Check {
    let (_guard, cwd) = temp_workspace("overlap")?;
    let (io, session) = init_hermes_session().await?;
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
                        required_mode: "default",
                        unadvertised_http_mcp: true,
                        auth_method: OpenAuth::None,
                    },
                    cx()?,
                )
                .await
        }
    });
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "hermes-sess-3",
            "modes": hermes_modes("default"),
            "configOptions": [{
                "id": "mode",
                "category": "mode",
                "type": "select",
                "currentValue": "dont_ask",
                "options": [
                    {"value": "default", "name": "Default"},
                    {"value": "dont_ask", "name": "Don't Ask"}
                ]
            }]
        }
    }))?;
    let err = open
        .await?
        .err()
        .ok_or("same-namespace disagreement must fail closed")?;
    assert!(
        err.body.message().contains("disagree"),
        "err={}",
        err.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn clearing_disjoint_mode_during_set_mode_fails_closed() -> Check {
    let (_guard, cwd) = temp_workspace("clear-during-switch")?;
    let (io, session) = init_hermes_session().await?;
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
                        required_mode: "default",
                        unadvertised_http_mcp: true,
                        auth_method: OpenAuth::None,
                    },
                    cx()?,
                )
                .await
        }
    });
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "hermes-sess-4",
            "modes": hermes_modes("dont_ask"),
            "configOptions": hermes_config_options(json!("session"), "default")
        }
    }))?;
    let set_mode = io.write(2).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "hermes-sess-4",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": hermes_config_options(Value::Null, "default")
            }
        }
    }))?;
    io.emit(json!({"jsonrpc": "2.0", "id": set_mode["id"], "result": {}}))?;
    let err = open
        .await?
        .err()
        .ok_or("clearing disjoint mode during switch must fail closed")?;
    assert!(
        err.body.message().contains("cleared mode config option"),
        "err={}",
        err.body.message()
    );
    Ok(())
}

#[tokio::test]
async fn dropping_disjoint_mode_option_from_update_fails_closed() -> Check {
    let (_guard, cwd) = temp_workspace("drop-option")?;
    let (io, session) = init_hermes_session().await?;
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
                        required_mode: "default",
                        unadvertised_http_mcp: true,
                        auth_method: OpenAuth::None,
                    },
                    cx()?,
                )
                .await
        }
    });
    let new_req = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": new_req["id"],
        "result": {
            "sessionId": "hermes-sess-5",
            "modes": hermes_modes("default"),
            "configOptions": hermes_config_options(json!("ask"), "default")
        }
    }))?;
    assert_eq!(open.await??, "hermes-sess-5");
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "hermes-sess-5",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": []
            }
        }
    }))?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut failure_msg = None;
    while tokio::time::Instant::now() < deadline {
        if let Some(f) = session.observe()?.failure {
            failure_msg = Some(f.message());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let msg = failure_msg.ok_or("dropping disjoint mode option must fail closed")?;
    assert!(msg.contains("cleared mode config option"), "msg={msg}");
    Ok(())
}
