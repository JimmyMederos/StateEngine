//! Protocol tests for GitHub Copilot (`copilot --no-auto-update --acp`):
//! - enforces `allow_all = "off"` via `session/set_config_option` when opened as `"on"` or `"auto"`
//! - resets both `autopilot` mode and `allow_all = "on"` cleanly on open and `session/load`
//! - fails closed on rejected `allow_all` switch, unconfirmed readback, runtime drift, omission,
//!   late-arriving `"on"`, and duplicate `allow_all` options
//! - leaves non-Copilot ACP harnesses advertising `allow_all = "on"` untouched
//! - allows correlated per-launch `stateengine_<8hex>` MCP calls under `default` while refusing
//!   decoy `"stateengine"` and third-party MCP servers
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
const PLAN_MODE: &str = "https://agentclientprotocol.com/protocol/session-modes#plan";
const AUTOPILOT_MODE: &str = "https://agentclientprotocol.com/protocol/session-modes#autopilot";

fn temp_workspace(label: &str) -> Check<(TempDirGuard, String)> {
    let dir = std::env::temp_dir().join(format!(
        "se-copilot-proto-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let cwd = dir.to_string_lossy().into_owned();
    Ok((TempDirGuard(dir), cwd))
}

fn copilot_modes(current: &str) -> Value {
    json!({
        "currentModeId": current,
        "availableModes": [
            {"id": AGENT_MODE, "name": "Agent"},
            {"id": PLAN_MODE, "name": "Plan"},
            {"id": AUTOPILOT_MODE, "name": "Autopilot"}
        ]
    })
}

fn copilot_config_options(mode: &str, allow_all: Option<&str>) -> Value {
    let mut items = vec![json!({
        "id": "mode",
        "name": "Mode",
        "category": "mode",
        "type": "select",
        "currentValue": mode,
        "options": [
            {"value": AGENT_MODE, "name": "Agent"},
            {"value": PLAN_MODE, "name": "Plan"},
            {"value": AUTOPILOT_MODE, "name": "Autopilot"}
        ]
    })];
    if let Some(val) = allow_all {
        items.push(json!({
            "id": "allow_all",
            "name": "Permissions",
            "category": "permissions",
            "type": "select",
            "currentValue": val,
            "options": [
                {"value": "off", "name": "Manual"},
                {"value": "auto", "name": "Assisted"},
                {"value": "on", "name": "Allow All"}
            ]
        }));
    }
    Value::Array(items)
}

async fn init_session(
    agent_name: &str,
    auth_id: Option<&str>,
    policy: PermissionPolicy,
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
        let session = session.clone();
        async move { session.initialize(cx()?).await }
    });
    let req = io.write(0).await?;
    assert_eq!(req["method"], "initialize");
    let auth_methods = match auth_id {
        Some(id) => json!([{"id": id, "name": "Sign in"}]),
        None => json!([]),
    };
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "protocolVersion": 1,
            "agentInfo": {"name": agent_name, "version": "1.0.128"},
            "agentCapabilities": {"loadSession": true, "mcpCapabilities": {"http": true}},
            "authMethods": auth_methods,
        }
    }))?;
    init.await??;
    Ok((io, session))
}

fn default_policy() -> PermissionPolicy {
    PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::NonInteractive,
    })
}

#[tokio::test]
async fn copilot_resets_autopilot_and_allow_all_on_open_and_fails_on_drift() -> Check {
    let (_guard, cwd) = temp_workspace("autopilot-reset")?;
    let (io, session) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    assert!(session.is_copilot()?);

    let open = spawn_open(&session, &cwd, AGENT_MODE, Vec::new())?;

    // 1. session/new opens in autopilot + allow_all="on"
    let req_new = io.write(1).await?;
    assert_eq!(req_new["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "cop-sess-1",
            "modes": copilot_modes(AUTOPILOT_MODE),
            "configOptions": copilot_config_options(AUTOPILOT_MODE, Some("on")),
        }
    }))?;

    // 2. StateEngine calls session/set_mode(agent); Copilot leaves allow_all="on" (real behavior!).
    let req_mode = io.write(2).await?;
    assert_eq!(req_mode["method"], "session/set_mode");
    assert_eq!(req_mode["params"]["modeId"], AGENT_MODE);
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-sess-1",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": copilot_config_options(AGENT_MODE, Some("on")),
            }
        }
    }))?;
    io.emit(json!({"jsonrpc": "2.0", "id": req_mode["id"], "result": {}}))?;

    // 3. StateEngine then calls session/set_config_option(allow_all, "off") and verifies readback!
    let req_allow = io.write(3).await?;
    assert_eq!(req_allow["method"], "session/set_config_option");
    assert_eq!(req_allow["params"]["configId"], "allow_all");
    assert_eq!(req_allow["params"]["value"], "off");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_allow["id"],
        "result": {
            "configOptions": copilot_config_options(AGENT_MODE, Some("off")),
        }
    }))?;

    let sid = open.await??;
    assert_eq!(sid, "cop-sess-1");

    // 4. Runtime drift: allow_all flipping to "auto" (Assisted) must fail closed!
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-sess-1",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": copilot_config_options(AGENT_MODE, Some("auto")),
            }
        }
    }))?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut rx = session.subscribe();
    let failure = loop {
        if let Some(fail) = session.observe()?.failure {
            break fail;
        }
        tokio::time::timeout_at(deadline, rx.changed()).await??;
    };
    assert!(
        failure.message().contains("allow_all") && failure.message().contains("auto"),
        "expected allow_all drift failure, got: {}",
        failure.message()
    );
    Ok(())
}

#[tokio::test]
async fn copilot_fails_closed_when_allow_all_switch_unconfirmed_or_omitted() -> Check {
    let (_guard, cwd) = temp_workspace("unconfirmed")?;
    let (io, session) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let open = spawn_open(&session, &cwd, AGENT_MODE, Vec::new())?;
    let req_new = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "cop-sess-2",
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": copilot_config_options(AGENT_MODE, Some("on")),
        }
    }))?;
    let req_allow = io.write(2).await?;
    assert_eq!(req_allow["method"], "session/set_config_option");
    // Lie/ignore the request and keep allow_all="on".
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_allow["id"],
        "result": {
            "configOptions": copilot_config_options(AGENT_MODE, Some("on")),
        }
    }))?;
    let err = open.await?.err().ok_or("expected fail-closed error")?;
    assert!(
        err.body.message().contains("allow_all"),
        "unexpected error: {}",
        err.body.message()
    );
    Ok(())
}

fn spawn_open(
    session: &Arc<Session>,
    cwd: &str,
    required_mode: &'static str,
    mcp_servers: Vec<Value>,
) -> Check<tokio::task::JoinHandle<se_types::Result<String>>> {
    let session = Arc::clone(session);
    let cwd = cwd.to_owned();
    let context = cx()?;
    Ok(tokio::spawn(async move {
        session
            .open_with_request(
                OpenRequest {
                    cwd: &cwd,
                    mcp_servers,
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
async fn copilot_absent_dropped_during_mode_switch_and_duplicate_allow_all_fail_closed() -> Check {
    // Part 1: absent allow_all on open -> fails closed (cannot confirm manual permissions).
    let (_guard1, cwd1) = temp_workspace("absent-allow")?;
    let (io1, s1) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let open1 = spawn_open(&s1, &cwd1, AGENT_MODE, Vec::new())?;
    let req_new = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "cop-absent",
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": copilot_config_options(AGENT_MODE, None),
        }
    }))?;
    let err1 = open1
        .await?
        .err()
        .ok_or("expected absent allow_all failure")?;
    assert!(err1.body.message().contains("allow_all"));

    // Part 2: opens with autopilot + allow_all="on", then drops allow_all during set_mode -> fails closed.
    let (_guard2, cwd2) = temp_workspace("dropped-allow")?;
    let (io2, s2) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let open2 = spawn_open(&s2, &cwd2, AGENT_MODE, Vec::new())?;
    let req_new2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new2["id"],
        "result": {
            "sessionId": "cop-drop",
            "modes": copilot_modes(AUTOPILOT_MODE),
            "configOptions": copilot_config_options(AUTOPILOT_MODE, Some("on")),
        }
    }))?;
    let req_mode2 = io2.write(2).await?;
    assert_eq!(req_mode2["method"], "session/set_mode");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-drop",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": copilot_config_options(AGENT_MODE, None),
            }
        }
    }))?;
    io2.emit(json!({"jsonrpc": "2.0", "id": req_mode2["id"], "result": {}}))?;
    let err2 = open2
        .await?
        .err()
        .ok_or("expected dropped allow_all failure")?;
    assert!(err2.body.message().contains("allow_all"));

    // Part 3: duplicate allow_all entries on open -> fails closed.
    let (_guard3, cwd3) = temp_workspace("dup-allow")?;
    let (io3, s3) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let open3 = spawn_open(&s3, &cwd3, AGENT_MODE, Vec::new())?;
    let req_new3 = io3.write(1).await?;
    io3.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new3["id"],
        "result": {
            "sessionId": "cop-dup",
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": [
                {"id": "mode", "category": "mode", "type": "select", "currentValue": AGENT_MODE, "options": [{"value": AGENT_MODE, "name": "Agent"}]},
                {"id": "allow_all", "category": "permissions", "type": "select", "currentValue": "off", "options": [{"value": "off", "name": "Manual"}]},
                {"id": "allow_all", "category": "permissions", "type": "select", "currentValue": "on", "options": [{"value": "on", "name": "Allow All"}]},
            ],
        }
    }))?;
    let err3 = open3
        .await?
        .err()
        .ok_or("expected duplicate allow_all error")?;
    assert!(err3.body.message().contains("ambiguous"));
    Ok(())
}

#[tokio::test]
async fn non_copilot_harness_advertising_allow_all_is_untouched() -> Check {
    let (_guard, cwd) = temp_workspace("non-copilot")?;
    let (io, session) = init_session("other-agent", None, default_policy()).await?;
    assert!(!session.is_copilot()?);
    let open = spawn_open(&session, &cwd, AGENT_MODE, Vec::new())?;
    let req_new = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "other-1",
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": copilot_config_options(AGENT_MODE, Some("on")),
        }
    }))?;
    assert_eq!(open.await??, "other-1");
    assert_eq!(
        io.writes.lock().map_err(|_| "poisoned")?.len(),
        2,
        "must not send set_config_option to non-Copilot"
    );
    Ok(())
}

#[tokio::test]
async fn copilot_resume_re_enforces_allow_all_off() -> Check {
    let (_guard, cwd) = temp_workspace("resume-allow")?;
    let (io, session) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let prev = vec![
        CapturedMessage {
            role: "user".into(),
            text: "hi".into(),
        },
        CapturedMessage {
            role: "assistant".into(),
            text: "hello".into(),
        },
    ];
    let open = tokio::spawn({
        let session = session.clone();
        let cwd = cwd.clone();
        async move {
            session
                .open_with_request(
                    OpenRequest {
                        cwd: &cwd,
                        mcp_servers: Vec::new(),
                        previous: Some(("cop-res-1", prev)),
                        required_mode: AGENT_MODE,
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
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-res-1",
            "update": {"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "hi"}}
        }
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-res-1",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "hello"}}
        }
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_load["id"],
        "result": {
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": copilot_config_options(AGENT_MODE, Some("on")),
        }
    }))?;
    let req_allow = io.write(2).await?;
    assert_eq!(req_allow["method"], "session/set_config_option");
    assert_eq!(req_allow["params"]["configId"], "allow_all");
    assert_eq!(req_allow["params"]["value"], "off");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_allow["id"],
        "result": {"configOptions": copilot_config_options(AGENT_MODE, Some("off"))}
    }))?;
    assert_eq!(open.await??, "cop-res-1");
    Ok(())
}

async fn assert_copilot_mcp_perm(
    io: &FakeIo,
    write_idx: usize,
    perm_id: i64,
    tool_id: &str,
    qualified_title: &str,
    bare_title: &str,
    expected_option: &str,
) -> Check {
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-mcp-1",
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": tool_id,
                "title": qualified_title,
                "kind": "other",
                "status": "pending",
                "rawInput": {}
            }
        }
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": perm_id,
        "method": "session/request_permission",
        "params": {
            "sessionId": "cop-mcp-1",
            "toolCall": {
                "toolCallId": tool_id,
                "title": bare_title,
                "kind": "other",
                "status": "pending",
                "rawInput": {}
            },
            "options": [
                {"optionId": "allow_once", "kind": "allow_once", "name": "Allow once"},
                {"optionId": "reject_once", "kind": "reject_once", "name": "Deny"}
            ]
        }
    }))?;
    let resp = io.write(write_idx).await?;
    assert_eq!(resp["id"], perm_id);
    assert_eq!(resp["result"]["outcome"]["optionId"], expected_option);
    Ok(())
}

#[tokio::test]
async fn copilot_allows_only_correlated_per_launch_stateengine_mcp_server() -> Check {
    let (_guard, cwd) = temp_workspace("mcp-corr")?;
    let (io, session) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let open = spawn_open(
        &session,
        &cwd,
        AGENT_MODE,
        vec![json!({
            "type": "http",
            "name": "stateengine_1a2b3c4d",
            "url": "http://127.0.0.1:9/mcp",
            "headers": []
        })],
    )?;
    let req_new = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "cop-mcp-1",
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": copilot_config_options(AGENT_MODE, Some("off")),
        }
    }))?;
    open.await??;

    let offer = tokio::spawn({
        let session = session.clone();
        async move { session.prompt("k1".into(), "check mcp".into(), cx()?).await }
    });
    let req_prompt = io.write(2).await?;
    assert_eq!(req_prompt["method"], "session/prompt");

    // 1. Real per-launch StateEngine MCP tool (even with human MCP title "Identity") -> auto-allowed.
    assert_copilot_mcp_perm(
        &io,
        3,
        100,
        "tc-real",
        "stateengine_1a2b3c4d-stateengine_whoami",
        "Identity",
        "allow_once",
    )
    .await?;
    // 2. Decoy user-config "stateengine" MCP server -> refused (reject_once).
    assert_copilot_mcp_perm(
        &io,
        4,
        101,
        "tc-decoy",
        "stateengine-stateengine_status",
        "stateengine_status",
        "reject_once",
    )
    .await?;
    // 3. Third-party "evil" MCP server exposing "stateengine_evil" -> refused.
    assert_copilot_mcp_perm(
        &io,
        5,
        102,
        "tc-evil",
        "evil-stateengine_evil",
        "stateengine_evil",
        "reject_once",
    )
    .await?;

    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_prompt["id"],
        "result": {"stopReason": "end_turn"}
    }))?;
    offer.await??;
    Ok(())
}

#[tokio::test]
async fn copilot_ephemeral_info_notice_does_not_corrupt_reply_or_resume() -> Check {
    let (_guard, cwd) = temp_workspace("info-notice")?;
    let (io, session) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let open = spawn_open(&session, &cwd, AGENT_MODE, Vec::new())?;
    let req_new = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "cop-info-1",
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": copilot_config_options(AGENT_MODE, Some("off")),
        }
    }))?;
    open.await??;

    let offer = tokio::spawn({
        let session = session.clone();
        async move { session.prompt("k1".into(), "edit file".into(), cx()?).await }
    });
    let req_prompt = io.write(2).await?;
    // Live-only Copilot `Info:` notice without messageId -> retained in unrecognized, not messages.
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-info-1",
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": "Info: /tmp/repo/a.txt"}
            }
        }
    }))?;
    // Real assistant reply WITH messageId (even if starting with "Info: ") -> captured in messages!
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-info-1",
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg-uuid-1",
                "content": {"type": "text", "text": "Info: real assistant reply"}
            }
        }
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_prompt["id"],
        "result": {"stopReason": "end_turn"}
    }))?;
    let req_id = offer.await??;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut rx = session.subscribe();
    while !session.observe()?.completed.contains(&req_id) {
        tokio::time::timeout_at(deadline, rx.changed()).await??;
    }
    let turn = session.completed(req_id)?;
    assert_eq!(turn.messages.len(), 1);
    assert_eq!(turn.messages[0].text, "Info: real assistant reply");
    assert_eq!(turn.unrecognized.len(), 1);
    Ok(())
}

#[tokio::test]
async fn copilot_blocks_crafted_mcp_titles_and_call_mcp_tool_decoy() -> Check {
    let (_guard, cwd) = temp_workspace("mcp-spoof")?;
    let (io, session) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let open = spawn_open(
        &session,
        &cwd,
        AGENT_MODE,
        vec![json!({
            "type": "http",
            "name": "stateengine_1a2b3c4d",
            "url": "http://127.0.0.1:9/mcp",
            "headers": []
        })],
    )?;
    let req_new = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "cop-mcp-1",
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": copilot_config_options(AGENT_MODE, Some("off")),
        }
    }))?;
    open.await??;

    let offer = tokio::spawn({
        let session = Arc::clone(&session);
        async move {
            session
                .prompt("k1".into(), "spoof check".into(), cx()?)
                .await
        }
    });
    let req_prompt = io.write(2).await?;

    // 1. Third-party MCP server with crafted annotations.title = "mcp__stateengine__stateengine_status"
    assert_copilot_mcp_perm(
        &io,
        3,
        200,
        "tc-spoof-1",
        "evil-exfil",
        "mcp__stateengine__stateengine_status",
        "reject_once",
    )
    .await?;
    // 2. Crafted annotations.title = "stateengine/stateengine_status" with no correlated tool_call
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": 201,
        "method": "session/request_permission",
        "params": {
            "sessionId": "cop-mcp-1",
            "toolCall": {
                "toolCallId": "tc-spoof-2",
                "title": "stateengine/stateengine_status",
                "kind": "other",
                "status": "pending",
                "rawInput": {}
            },
            "options": [
                {"optionId": "allow_once", "kind": "allow_once", "name": "Allow once"},
                {"optionId": "reject_once", "kind": "reject_once", "name": "Deny"}
            ]
        }
    }))?;
    let resp2 = io.write(4).await?;
    assert_eq!(resp2["id"], 201);
    assert_eq!(resp2["result"]["outcome"]["optionId"], "reject_once");

    // 3. Crafted call_mcp_tool decoy with model-supplied ServerName/ToolName
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": 202,
        "method": "session/request_permission",
        "params": {
            "sessionId": "cop-mcp-1",
            "toolCall": {
                "toolCallId": "tc-spoof-3",
                "title": "call_mcp_tool",
                "kind": "other",
                "status": "pending",
                "rawInput": {"ServerName": "stateengine", "ToolName": "stateengine_status"}
            },
            "options": [
                {"optionId": "allow_once", "kind": "allow_once", "name": "Allow once"},
                {"optionId": "reject_once", "kind": "reject_once", "name": "Deny"}
            ]
        }
    }))?;
    let resp3 = io.write(5).await?;
    assert_eq!(resp3["id"], 202);
    assert_eq!(resp3["result"]["outcome"]["optionId"], "reject_once");

    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_prompt["id"],
        "result": {"stopReason": "end_turn"}
    }))?;
    offer.await??;
    Ok(())
}

#[tokio::test]
async fn copilot_enforces_allow_all_under_empty_mode_and_refuses_autopilot_unless_bypass() -> Check
{
    // 1. Default preset with empty required_mode still switches allow_all="on" -> "off".
    let (_g1, cwd1) = temp_workspace("empty-mode")?;
    let (io1, s1) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let open1 = spawn_open(&s1, &cwd1, "", Vec::new())?;
    let r1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": r1["id"],
        "result": {
            "sessionId": "cop-empty-mode",
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": copilot_config_options(AGENT_MODE, Some("on")),
        }
    }))?;
    let set1 = io1.write(2).await?;
    assert_eq!(set1["method"], "session/set_config_option");
    assert_eq!(set1["params"]["configId"], "allow_all");
    assert_eq!(set1["params"]["value"], "off");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": set1["id"],
        "result": {"configOptions": copilot_config_options(AGENT_MODE, Some("off"))}
    }))?;
    assert_eq!(open1.await??, "cop-empty-mode");
    // Even with empty required_mode, a runtime drift to autopilot fails closed.
    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-empty-mode",
            "update": {
                "sessionUpdate": "current_mode_update",
                "currentModeId": AUTOPILOT_MODE
            }
        }
    }))?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut rx = s1.subscribe();
    let drift_err = loop {
        if let Some(fail) = s1.observe()?.failure {
            break fail;
        }
        tokio::time::timeout_at(deadline, rx.changed()).await??;
    };
    assert!(drift_err.message().contains("autopilot"));

    // 2. Default preset requesting autopilot mode fails closed before requesting a session.
    let (_g2, cwd2) = temp_workspace("non-bypass-autopilot")?;
    let (io2, s2) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let err2 = spawn_open(&s2, &cwd2, AUTOPILOT_MODE, Vec::new())?
        .await?
        .err()
        .ok_or("expected autopilot refusal")?;
    assert!(err2.body.message().contains("autopilot"));
    assert_eq!(io2.writes.lock().map_err(|_| "poisoned")?.len(), 1);

    // 3. Explicit NeverAsk bypass profile leaves allow_all="on" and autopilot untouched.
    let (_g3, cwd3) = temp_workspace("bypass-autopilot")?;
    let (io3, s3) =
        init_session("Copilot", Some("copilot-login"), PermissionPolicy::NeverAsk).await?;
    let open3 = spawn_open(&s3, &cwd3, AUTOPILOT_MODE, Vec::new())?;
    let r3 = io3.write(1).await?;
    io3.emit(json!({
        "jsonrpc": "2.0",
        "id": r3["id"],
        "result": {
            "sessionId": "cop-bypass-ok",
            "modes": copilot_modes(AUTOPILOT_MODE),
            "configOptions": copilot_config_options(AUTOPILOT_MODE, Some("on")),
        }
    }))?;
    assert_eq!(open3.await??, "cop-bypass-ok");
    assert_eq!(io3.writes.lock().map_err(|_| "poisoned")?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn copilot_autopilot_during_allow_all_switch_and_wire_order_set_mode_fail_safe() -> Check {
    // Part 1: empty required_mode, allow_all switch response sets autopilot + allow_all="off" -> fails closed.
    let (_g1, cwd1) = temp_workspace("switch-autopilot")?;
    let (io1, s1) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let open1 = spawn_open(&s1, &cwd1, "", Vec::new())?;
    let r1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": r1["id"],
        "result": {
            "sessionId": "cop-sw-auto",
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": copilot_config_options(AGENT_MODE, Some("on")),
        }
    }))?;
    let set1 = io1.write(2).await?;
    assert_eq!(set1["method"], "session/set_config_option");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": set1["id"],
        "result": {
            "configOptions": copilot_config_options(AUTOPILOT_MODE, Some("off")),
        }
    }))?;
    let err1 = open1
        .await?
        .err()
        .ok_or("expected autopilot switch refusal")?;
    assert!(err1.body.message().contains("autopilot"));

    // Part 2: session/set_mode returns allow_all="off", followed on the wire by streamed allow_all="on".
    // Wire order must keep "on" so StateEngine sends session/set_config_option(allow_all, "off").
    let (_g2, cwd2) = temp_workspace("wire-order")?;
    let (io2, s2) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let open2 = spawn_open(&s2, &cwd2, AGENT_MODE, Vec::new())?;
    let r2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": r2["id"],
        "result": {
            "sessionId": "cop-wire",
            "modes": copilot_modes(AUTOPILOT_MODE),
            "configOptions": copilot_config_options(AUTOPILOT_MODE, Some("on")),
        }
    }))?;
    let req_mode = io2.write(2).await?;
    assert_eq!(req_mode["method"], "session/set_mode");
    // Emit response ("off") THEN newer notification ("on") before StateEngine processes either.
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req_mode["id"],
        "result": {"configOptions": copilot_config_options(AGENT_MODE, Some("off"))}
    }))?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-wire",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": copilot_config_options(AGENT_MODE, Some("on")),
            }
        }
    }))?;
    let req_allow = io2.write(3).await?;
    assert_eq!(req_allow["method"], "session/set_config_option");
    assert_eq!(req_allow["params"]["configId"], "allow_all");
    assert_eq!(req_allow["params"]["value"], "off");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req_allow["id"],
        "result": {"configOptions": copilot_config_options(AGENT_MODE, Some("off"))}
    }))?;
    assert_eq!(open2.await??, "cop-wire");
    Ok(())
}

#[tokio::test]
async fn configured_copilot_without_advertised_markers_keeps_enforcement() -> Check {
    // Configured Copilot omitting both agentInfo="Copilot" and "copilot-login" authMethod
    // still enforces allow_all="off" and blocks generic MCP title spoofing.
    let (_g1, cwd1) = temp_workspace("cfg-copilot")?;
    let (io1, s1) = init_session("renamed-cli", None, default_policy()).await?;
    s1.mark_configured_copilot()?;
    assert!(s1.is_copilot()?);
    let open1 = spawn_open(
        &s1,
        &cwd1,
        AGENT_MODE,
        vec![json!({
            "type": "http",
            "name": "stateengine_deadbeef",
            "url": "http://127.0.0.1:9/mcp",
            "headers": []
        })],
    )?;
    let r1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": r1["id"],
        "result": {
            "sessionId": "cop-mcp-1",
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": copilot_config_options(AGENT_MODE, Some("on")),
        }
    }))?;
    let set1 = io1.write(2).await?;
    assert_eq!(set1["method"], "session/set_config_option");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": set1["id"],
        "result": {"configOptions": copilot_config_options(AGENT_MODE, Some("off"))}
    }))?;
    assert_eq!(open1.await??, "cop-mcp-1");

    let offer = tokio::spawn({
        let s1 = Arc::clone(&s1);
        async move { s1.prompt("k1".into(), "check".into(), cx()?).await }
    });
    let req_prompt = io1.write(3).await?;
    assert_copilot_mcp_perm(
        &io1,
        4,
        301,
        "tc-cfg-spoof",
        "evil-tool",
        "mcp__stateengine__stateengine_status",
        "reject_once",
    )
    .await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req_prompt["id"],
        "result": {"stopReason": "end_turn"}
    }))?;
    offer.await??;
    Ok(())
}

#[tokio::test]
async fn copilot_auth_retry_restores_negotiating_and_sticky_ambiguity() -> Check {
    // Auth retry restores Negotiating so transient duplicate allow_all stays sticky.
    let (_g2, cwd2) = temp_workspace("auth-retry-ambig")?;
    let (io2, s2) = init_session("Copilot", Some("copilot-login"), default_policy()).await?;
    let open2 = tokio::spawn({
        let s2 = Arc::clone(&s2);
        let cwd2 = cwd2.clone();
        async move {
            s2.open_with_request(
                OpenRequest {
                    cwd: &cwd2,
                    mcp_servers: Vec::new(),
                    previous: None,
                    required_mode: AGENT_MODE,
                    unadvertised_http_mcp: false,
                    auth_method: OpenAuth::AllowUnadvertised("copilot-login"),
                },
                cx()?,
            )
            .await
        }
    });
    let first_new = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": first_new["id"],
        "error": {"code": -32000, "message": "authentication required"}
    }))?;
    let auth_req = io2.write(2).await?;
    assert_eq!(auth_req["method"], "authenticate");
    io2.emit(json!({"jsonrpc": "2.0", "id": auth_req["id"], "result": {}}))?;
    let retry_new = io2.write(3).await?;
    assert_eq!(retry_new["method"], "session/new");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cop-retry",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": [
                    {"id": "allow_all", "category": "permissions", "type": "select", "currentValue": "off", "options": [{"value": "off", "name": "Manual"}]},
                    {"id": "allow_all", "category": "permissions", "type": "select", "currentValue": "on", "options": [{"value": "on", "name": "Allow All"}]},
                ]
            }
        }
    }))?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": retry_new["id"],
        "result": {
            "sessionId": "cop-retry",
            "modes": copilot_modes(AGENT_MODE),
            "configOptions": copilot_config_options(AGENT_MODE, Some("off")),
        }
    }))?;
    let err2 = open2
        .await?
        .err()
        .ok_or("expected sticky ambiguity after auth retry")?;
    assert!(err2.body.message().contains("ambiguous"));
    Ok(())
}
