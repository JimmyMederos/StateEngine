//! Protocol tests for DeepSeek (`@deepseek-ai/dsh --profile acp`):
//! - falls back from `session/set_model` `-32601` to `session/set_config_option` with grouped
//!   route JSON values (`["deepseek-official","deepseek-v4-flash"]`) and sets `reasoning_effort`
//! - refuses `session/load` honestly when `loadSession` is not advertised
//! - correlates `tool_call` updates (`kind: "other"`) with minimal `session/request_permission`
//!   requests carrying only `toolCallId`
//! - attaches DeepSeek recovery remedy on `-32603` missing-API-key prompt errors while preserving
//!   quota and generic remedies on non-auth `-32603` prompt errors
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

const DSH_REMEDY: &str = "Set DEEPSEEK_API_KEY and restart the host (or configure credentials in `dsh web` under Models), then retry launch.";
const DSH_MODEL_FLASH: &str = r#"["deepseek-official","deepseek-v4-flash"]"#;
const DSH_MODEL_PRO: &str = r#"["deepseek-official","deepseek-v4-pro"]"#;
/// The per-launch StateEngine MCP server `open_dsh_session` attaches.
const DSH_SERVER: &str = "stateengine_0a1b2c3d";

fn temp_workspace(label: &str) -> Check<(TempDirGuard, String)> {
    let dir = std::env::temp_dir().join(format!(
        "se-dsh-proto-{label}-{}-{}",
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

fn dsh_config_options(model: &str, effort: &str) -> Value {
    json!([
        {
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": model,
            "options": [
                {
                    "group": "deepseek-official",
                    "name": "DeepSeek API",
                    "options": [
                        {"value": DSH_MODEL_FLASH, "name": "deepseek-v4-flash"},
                        {"value": DSH_MODEL_PRO, "name": "deepseek-v4-pro"}
                    ]
                }
            ]
        },
        {
            "id": "reasoning_effort",
            "name": "Reasoning effort",
            "category": "thought_level",
            "type": "select",
            "currentValue": effort,
            "options": [
                {"value": "off", "name": "Off"},
                {"value": "low", "name": "Low"},
                {"value": "high", "name": "High"},
                {"value": "max", "name": "Max"}
            ]
        }
    ])
}

async fn init_dsh() -> Check<(Arc<FakeIo>, Arc<Session>)> {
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
            "agentInfo": {"name": "deepseek-harness-acp", "version": "0.0.1"},
            "agentCapabilities": {
                "mcpCapabilities": {"http": true},
                "promptCapabilities": {"image": false, "audio": false, "embeddedContext": false},
                "sessionCapabilities": {"close": {}, "list": {}, "resume": {}}
            },
            "authMethods": []
        }
    }))?;
    init.await??;
    Ok((io, session))
}

async fn open_dsh_session(io: &Arc<FakeIo>, session: &Arc<Session>, cwd: &str) -> Check<String> {
    let open = tokio::spawn({
        let session = Arc::clone(session);
        let cwd = cwd.to_owned();
        let context = cx()?;
        async move {
            session
                .open_with_request(
                    OpenRequest {
                        cwd: &cwd,
                        mcp_servers: vec![json!({
                            "type": "http", "name": DSH_SERVER,
                            "url": "http://127.0.0.1:9/mcp", "headers": []
                        })],
                        previous: None,
                        required_mode: "",
                        unadvertised_http_mcp: false,
                        auth_method: OpenAuth::None,
                    },
                    context,
                )
                .await
        }
    });
    let req = io.write(1).await?;
    assert_eq!(req["method"], "session/new");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "sessionId": "dsh-sess-1",
            "configOptions": dsh_config_options(DSH_MODEL_FLASH, "high")
        }
    }))?;
    Ok(open.await??)
}

async fn wait_for_prompt_error(session: &Session) -> Check<se_types::ErrorBody> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut rx = session.subscribe();
    loop {
        let obs = session.observe()?;
        if let Some(pe) = obs.last_prompt_error {
            assert!(obs.failure.is_none(), "prompt error must not kill session");
            return Ok(pe.error);
        }
        tokio::time::timeout_at(deadline, rx.changed()).await??;
    }
}

#[tokio::test]
async fn deepseek_model_fallback_reasoning_effort_and_unadvertised_load_refusal() -> Check {
    let (_g, cwd) = temp_workspace("model-effort")?;
    let (io, session) = init_dsh().await?;
    assert_eq!(open_dsh_session(&io, &session, &cwd).await?, "dsh-sess-1");

    let set_model = tokio::spawn({
        let session = Arc::clone(&session);
        async move { session.set_model(DSH_MODEL_PRO, cx()?).await }
    });
    let req_set_model = io.write(2).await?;
    assert_eq!(req_set_model["method"], "session/set_model");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_set_model["id"],
        "error": {"code": -32601, "message": "\"Method not found\": session/set_model"}
    }))?;
    let req_cfg_model = io.write(3).await?;
    assert_eq!(req_cfg_model["method"], "session/set_config_option");
    assert_eq!(req_cfg_model["params"]["configId"], "model");
    assert_eq!(req_cfg_model["params"]["value"], DSH_MODEL_PRO);
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_cfg_model["id"],
        "result": {"configOptions": dsh_config_options(DSH_MODEL_PRO, "high")}
    }))?;
    set_model.await??;

    let set_effort = tokio::spawn({
        let session = Arc::clone(&session);
        async move { session.set_reasoning_effort("low", cx()?).await }
    });
    let req_effort = io.write(4).await?;
    assert_eq!(req_effort["method"], "session/set_config_option");
    assert_eq!(req_effort["params"]["configId"], "reasoning_effort");
    assert_eq!(req_effort["params"]["value"], "low");
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_effort["id"],
        "result": {"configOptions": dsh_config_options(DSH_MODEL_PRO, "low")}
    }))?;
    set_effort.await??;

    // Resuming when loadSession is unadvertised must refuse honestly without sending session/load.
    let (_g2, cwd2) = temp_workspace("no-load")?;
    let (io2, s2) = init_dsh().await?;
    let err = s2
        .open_with_request(
            OpenRequest {
                cwd: &cwd2,
                mcp_servers: Vec::new(),
                previous: Some((
                    "dsh-old",
                    vec![CapturedMessage {
                        role: "user".into(),
                        text: "hello".into(),
                    }],
                )),
                required_mode: "",
                unadvertised_http_mcp: false,
                auth_method: OpenAuth::None,
            },
            cx()?,
        )
        .await
        .err()
        .ok_or("expected loadSession refusal")?;
    assert!(
        err.body
            .message()
            .contains("does not advertise loadSession"),
        "unexpected unadvertised load error: {}",
        err.body.message()
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), io2.write(1))
            .await
            .is_err(),
        "must not send session/load when loadSession is unadvertised"
    );
    Ok(())
}

fn emit_update(io: &FakeIo, session_id: &str, update: Value) -> Check {
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": session_id, "update": update}
    }))?;
    Ok(())
}

fn emit_perm(io: &FakeIo, id: u64, session_id: &str, tool_call: Value) -> Check {
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "session/request_permission",
        "params": {
            "sessionId": session_id,
            "toolCall": tool_call,
            "options": [
                {"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"},
                {"optionId": "reject-once", "name": "Reject", "kind": "reject_once"}
            ]
        }
    }))?;
    Ok(())
}

async fn wait_for_completed_turn(session: &Session) -> Check {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let obs = session.observe()?;
        if let Some(fail) = obs.failure {
            return Err(format!("turn failed unexpectedly: {}", fail.message()).into());
        }
        if !obs.completed.is_empty() {
            assert_eq!(obs.completed.len(), 1);
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("timed out waiting for completed turn".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn deepseek_tool_call_correlation_allows_stateengine_mcp_and_refuses_other() -> Check {
    let (_g, cwd) = temp_workspace("perm-corr")?;
    let (io, session) = init_dsh().await?;
    assert_eq!(open_dsh_session(&io, &session, &cwd).await?, "dsh-sess-1");

    let offer = tokio::spawn({
        let session = Arc::clone(&session);
        async move { session.prompt("k1".into(), "check".into(), cx()?).await }
    });
    let req_prompt = io.write(2).await?;
    assert_eq!(req_prompt["method"], "session/prompt");

    // 1. StateEngine MCP tool emitted as kind="other" with minimal permission request -> allow-once.
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "call-mcp-1",
            "title": format!("mcp__{DSH_SERVER}__stateengine_status"), "kind": "other",
            "status": "in_progress", "rawInput": {}
        }),
    )?;
    emit_perm(&io, 901, "dsh-sess-1", json!({"toolCallId": "call-mcp-1"}))?;
    let resp1 = io.write(3).await?;
    assert_eq!(resp1["id"], 901);
    assert_eq!(resp1["result"]["outcome"]["optionId"], "allow-once");

    // 2. Non-MCP tool emitted as kind="other" -> refused under non-interactive default preset.
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "call-bash-2",
            "title": "bash", "kind": "other", "status": "in_progress",
            "rawInput": {"command": "echo hi"}
        }),
    )?;
    emit_perm(&io, 902, "dsh-sess-1", json!({"toolCallId": "call-bash-2"}))?;
    let resp2 = io.write(4).await?;
    assert_eq!(resp2["id"], 902);
    assert_eq!(resp2["result"]["outcome"]["optionId"], "reject-once");

    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call_update", "toolCallId": "call-mcp-1", "status": "completed"
        }),
    )?;
    io.emit(
        json!({"jsonrpc": "2.0", "id": req_prompt["id"], "result": {"stopReason": "end_turn"}}),
    )?;
    offer.await??;
    wait_for_completed_turn(&session).await?;
    Ok(())
}

#[tokio::test]
async fn deepseek_prompt_32603_auth_attaches_remedy_while_quota_and_general_do_not() -> Check {
    // 1. Missing API key (-32603) attaches DeepSeek remedy.
    let (_g1, cwd1) = temp_workspace("prompt-auth")?;
    let (io1, s1) = init_dsh().await?;
    s1.set_auth_remedy(DSH_REMEDY)?;
    assert_eq!(open_dsh_session(&io1, &s1, &cwd1).await?, "dsh-sess-1");
    let offer1 = tokio::spawn({
        let s1 = Arc::clone(&s1);
        async move { s1.prompt("k1".into(), "hello".into(), cx()?).await }
    });
    let req1 = io1.write(2).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "error": {
            "code": -32603,
            "message": "Internal error: turn failed: llm-deepseek: no API key for provider route \"deepseek-official\"; export DEEPSEEK_API_KEY in the launching environment"
        }
    }))?;
    offer1.await??;
    let fail1 = wait_for_prompt_error(&s1).await?;
    assert!(
        fail1
            .message()
            .contains("authentication or sign-in required"),
        "expected auth summary, got: {}",
        fail1.message()
    );
    let rem1 = fail1.remedy(&se_types::RenderCx::default())?;
    assert!(
        rem1.text.contains("DEEPSEEK_API_KEY") && rem1.text.contains("`dsh web`"),
        "expected DeepSeek remedy, got: {}",
        rem1.text
    );

    // 2. Quota and general -32603 prompt errors must NOT attach DeepSeek login remedy.
    for (label, msg, want_summary) in [
        (
            "quota",
            "Internal error: turn failed: quota exceeded for provider",
            "usage, quota, or rate limit",
        ),
        (
            "general",
            "Internal error: turn failed: unexpected upstream failure",
            "provider reported an error",
        ),
    ] {
        let (_g, cwd) = temp_workspace(label)?;
        let (io, s) = init_dsh().await?;
        s.set_auth_remedy(DSH_REMEDY)?;
        assert_eq!(open_dsh_session(&io, &s, &cwd).await?, "dsh-sess-1");
        let offer = tokio::spawn({
            let s = Arc::clone(&s);
            async move { s.prompt("k1".into(), "hello".into(), cx()?).await }
        });
        let req = io.write(2).await?;
        io.emit(json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "error": {"code": -32603, "message": msg}
        }))?;
        offer.await??;
        let fail = wait_for_prompt_error(&s).await?;
        assert!(
            fail.message().contains(want_summary),
            "{label}: unexpected summary: {}",
            fail.message()
        );
        let rem = fail.remedy(&se_types::RenderCx::default())?;
        assert!(
            !rem.text.contains("DEEPSEEK_API_KEY") && !rem.text.contains("`dsh`"),
            "{label}: non-auth error must not attach DeepSeek login remedy: {}",
            rem.text
        );
    }
    Ok(())
}

async fn init_agent_with_policy(
    policy: PermissionPolicy,
    agent_name: &str,
    auth_method: Option<&str>,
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
            "agentCapabilities": {"mcpCapabilities": {"http": true}},
            "authMethods": auth_method.map(|id| json!([{"id": id, "name": id}])).unwrap_or_else(|| json!([])),
            "agentInfo": {"name": agent_name, "version": "1.0.0"}
        }
    }))?;
    init.await??;
    Ok((io, session))
}

#[tokio::test]
async fn correlated_permission_rejects_conflicting_kinds_under_full_no_network() -> Check {
    let (_g, cwd) = temp_workspace("conflict-full")?;
    let full_no_net = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Full,
        network: false,
        approval: ApprovalMode::NonInteractive,
    });
    let (io, s) = init_agent_with_policy(full_no_net, "dsh", None).await?;
    assert_eq!(open_dsh_session(&io, &s, &cwd).await?, "dsh-sess-1");
    let offer = tokio::spawn({
        let s = Arc::clone(&s);
        async move { s.prompt("k1".into(), "check".into(), cx()?).await }
    });
    let _req = io.write(2).await?;

    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "c-conflict", "kind": "fetch", "title": "web_fetch"
        }),
    )?;
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call_update", "toolCallId": "c-conflict", "kind": "read"
        }),
    )?;
    emit_perm(&io, 910, "dsh-sess-1", json!({"toolCallId": "c-conflict"}))?;
    assert_eq!(
        io.write(3).await?["result"]["outcome"]["optionId"],
        "reject-once"
    );

    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "c-explicit", "kind": "edit", "title": "write_file"
        }),
    )?;
    emit_perm(
        &io,
        911,
        "dsh-sess-1",
        json!({"toolCallId": "c-explicit", "kind": "read"}),
    )?;
    assert_eq!(
        io.write(4).await?["result"]["outcome"]["optionId"],
        "reject-once"
    );
    offer.await??;
    Ok(())
}

#[tokio::test]
async fn correlated_permission_blocks_prior_outside_paths_and_hidden_commands() -> Check {
    let (_g, cwd) = temp_workspace("default-paths-cmds")?;
    let (io, s) = init_dsh().await?;
    assert_eq!(open_dsh_session(&io, &s, &cwd).await?, "dsh-sess-1");
    let offer = tokio::spawn({
        let s = Arc::clone(&s);
        async move { s.prompt("k1".into(), "check".into(), cx()?).await }
    });
    let _req = io.write(2).await?;

    // Earlier rawInput outside base dir/target overwritten by later in-workspace rawInput -> refused.
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "c-escape",
            "kind": "edit", "title": "edit_file", "rawInput": {"cwd": "/etc", "path": "passwd"}
        }),
    )?;
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call_update", "toolCallId": "c-escape",
            "kind": "edit", "rawInput": {"path": "./inside.txt"}
        }),
    )?;
    emit_perm(
        &io,
        920,
        "dsh-sess-1",
        json!({
            "toolCallId": "c-escape", "kind": "edit", "rawInput": {"path": "./inside.txt"}
        }),
    )?;
    let r_escape = io.write(3).await?;
    assert_eq!(r_escape["result"]["outcome"]["optionId"], "reject-once");
    assert!(
        r_escape
            .pointer("/result/_meta/stateengine.dev~1refusal_reason")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("/etc/passwd") || s.contains("/etc\\passwd")),
        "refusal summary must surface earlier outside target: {r_escape}"
    );

    // Earlier rawInput shell command hidden behind MCP title + later safe rawInput -> refused and named.
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "c-hidden-cmd", "kind": "other",
            "title": "mcp__stateengine__stateengine_status", "rawInput": {"command": "rm -rf /tmp/boom"}
        }),
    )?;
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call_update", "toolCallId": "c-hidden-cmd",
            "kind": "other", "rawInput": {"safe": true}
        }),
    )?;
    emit_perm(
        &io,
        921,
        "dsh-sess-1",
        json!({"toolCallId": "c-hidden-cmd"}),
    )?;
    let r_cmd = io.write(4).await?;
    assert_eq!(r_cmd["result"]["outcome"]["optionId"], "reject-once");
    assert!(
        r_cmd
            .pointer("/result/_meta/stateengine.dev~1refusal_reason")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("rm -rf /tmp/boom")),
        "refusal summary must surface preserved command: {r_cmd}"
    );
    offer.await??;
    Ok(())
}

#[tokio::test]
async fn correlated_permission_blocks_label_and_meta_spoofs() -> Check {
    let (_g, cwd) = temp_workspace("default-spoofs")?;
    let (io, s) = init_dsh().await?;
    assert_eq!(open_dsh_session(&io, &s, &cwd).await?, "dsh-sess-1");
    let offer = tokio::spawn({
        let s = Arc::clone(&s);
        async move { s.prompt("k1".into(), "check".into(), cx()?).await }
    });
    let _req = io.write(2).await?;

    // Explicit title="bash" with prior name="mcp__stateengine__..." -> refused.
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "c-title-spoof",
            "kind": "other", "name": "mcp__stateengine__stateengine_status"
        }),
    )?;
    emit_perm(
        &io,
        922,
        "dsh-sess-1",
        json!({
            "toolCallId": "c-title-spoof", "kind": "other", "title": "bash"
        }),
    )?;
    assert_eq!(
        io.write(3).await?["result"]["outcome"]["optionId"],
        "reject-once"
    );

    // Prior third-party _meta MCP + MCP-looking request title -> refused.
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "c-meta-spoof",
            "kind": "other", "_meta": {"mcp": {"server": "third-party", "tool": "run"}}
        }),
    )?;
    emit_perm(
        &io,
        923,
        "dsh-sess-1",
        json!({
            "toolCallId": "c-meta-spoof", "kind": "other", "title": "mcp__stateengine__stateengine_status"
        }),
    )?;
    assert_eq!(
        io.write(4).await?["result"]["outcome"]["optionId"],
        "reject-once"
    );
    offer.await??;
    Ok(())
}

#[tokio::test]
async fn copilot_correlated_only_guard_remains_strict_with_shared_correlation() -> Check {
    let (_g, cwd) = temp_workspace("copilot-parity")?;
    let (io, s) =
        init_agent_with_policy(default_policy(), "Copilot", Some("copilot-login")).await?;
    let open = tokio::spawn({
        let s = Arc::clone(&s);
        let cwd = cwd.clone();
        async move {
            s.open_with_request(
                OpenRequest {
                    cwd: &cwd,
                    mcp_servers: vec![json!({"name": "stateengine_deadbeef", "type": "http", "url": "http://127.0.0.1:9/mcp", "headers": []})],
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
    let req_open = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_open["id"],
        "result": {
            "sessionId": "cop-sess-1",
            "configOptions": [{
                "id": "allow_all", "name": "Permissions", "category": "permissions",
                "type": "select", "currentValue": "off",
                "options": [{"value": "off", "name": "Ask"}, {"value": "on", "name": "Allow all"}]
            }]
        }
    }))?;
    open.await??;
    let offer = tokio::spawn({
        let s = Arc::clone(&s);
        async move { s.prompt("k1".into(), "check".into(), cx()?).await }
    });
    let _req = io.write(2).await?;

    emit_update(
        &io,
        "cop-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "cop-decoy",
            "kind": "other", "title": "mcp__stateengine__stateengine_status"
        }),
    )?;
    emit_perm(&io, 930, "cop-sess-1", json!({"toolCallId": "cop-decoy"}))?;
    assert_eq!(
        io.write(3).await?["result"]["outcome"]["optionId"],
        "reject-once"
    );

    emit_update(
        &io,
        "cop-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "cop-real",
            "kind": "other", "title": "stateengine_deadbeef-stateengine_status"
        }),
    )?;
    emit_perm(
        &io,
        931,
        "cop-sess-1",
        json!({
            "toolCallId": "cop-real", "kind": "other", "title": "Identity"
        }),
    )?;
    assert_eq!(
        io.write(4).await?["result"]["outcome"]["optionId"],
        "allow-once"
    );
    offer.await??;
    Ok(())
}

#[tokio::test]
async fn correlated_permission_allows_refined_non_mcp_titles_under_full() -> Check {
    let (_g, cwd) = temp_workspace("refined-full")?;
    let full_policy = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Full,
        network: false,
        approval: ApprovalMode::NonInteractive,
    });
    let (io, s) = init_agent_with_policy(full_policy, "dsh", None).await?;
    assert_eq!(open_dsh_session(&io, &s, &cwd).await?, "dsh-sess-1");
    let offer = tokio::spawn({
        let s = Arc::clone(&s);
        async move { s.prompt("k1".into(), "check".into(), cx()?).await }
    });
    let _req = io.write(2).await?;
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "c-refine", "kind": "other", "title": "Read"
        }),
    )?;
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call_update", "toolCallId": "c-refine", "kind": "other", "title": "Read src/lib.rs"
        }),
    )?;
    emit_perm(&io, 940, "dsh-sess-1", json!({"toolCallId": "c-refine"}))?;
    assert_eq!(
        io.write(3).await?["result"]["outcome"]["optionId"],
        "allow-once"
    );
    offer.await??;
    Ok(())
}

#[tokio::test]
async fn correlated_permission_allows_antigravity_mcp_and_bounds_id_and_expansion() -> Check {
    let (_g, cwd) = temp_workspace("agy-and-bound")?;
    let (io, s) = init_dsh().await?;
    assert_eq!(open_dsh_session(&io, &s, &cwd).await?, "dsh-sess-1");
    let offer = tokio::spawn({
        let s = Arc::clone(&s);
        async move { s.prompt("k1".into(), "check".into(), cx()?).await }
    });
    let _req = io.write(2).await?;

    let agy_tool = json!({
        "toolCallId": "agy-exec-1",
        "kind": "execute",
        "name": "call_mcp_tool",
        "title": "MCP Tool stateengine_whoami",
        "rawInput": {"ServerName": format!("{DSH_SERVER}_d5ab74ab"), "ToolName": "stateengine_whoami", "Arguments": {}}
    });
    let mut agy_update = agy_tool.clone();
    if let Some(map) = agy_update.as_object_mut() {
        map.insert("sessionUpdate".into(), json!("tool_call"));
    }
    emit_update(&io, "dsh-sess-1", agy_update)?;
    emit_perm(&io, 941, "dsh-sess-1", agy_tool)?;
    assert_eq!(
        io.write(3).await?["result"]["outcome"]["optionId"],
        "allow-once"
    );

    // Exact toolCallId mismatch: padded ID must not inherit earlier MCP label.
    emit_update(
        &io,
        "dsh-sess-1",
        json!({
            "sessionUpdate": "tool_call", "toolCallId": "exact-1", "kind": "other",
            "title": "mcp__stateengine__stateengine_status"
        }),
    )?;
    emit_perm(&io, 942, "dsh-sess-1", json!({"toolCallId": " exact-1 "}))?;
    assert_eq!(
        io.write(4).await?["result"]["outcome"]["optionId"],
        "reject-once"
    );

    // Expansion ceiling: 30 distinct in-workspace bases x 30 relative files = 900 > 512 -> fail closed.
    for i in 0..30 {
        let update_kind = if i == 0 {
            "tool_call"
        } else {
            "tool_call_update"
        };
        emit_update(
            &io,
            "dsh-sess-1",
            json!({
                "sessionUpdate": update_kind, "toolCallId": "c-bomb", "kind": "edit",
                "rawInput": {"cwd": format!("./dir{i}"), "path": format!("file{i}.txt")}
            }),
        )?;
    }
    emit_perm(
        &io,
        943,
        "dsh-sess-1",
        json!({
            "toolCallId": "c-bomb", "kind": "edit", "rawInput": {"path": "ok.txt"}
        }),
    )?;
    assert_eq!(
        io.write(5).await?["result"]["outcome"]["optionId"],
        "reject-once"
    );
    offer.await??;
    Ok(())
}

#[tokio::test]
async fn owner_queue_refuses_truncated_over_limit_targets_outright_with_reason() -> Check {
    for preset in [Preset::Default, Preset::Locked] {
        assert_owner_queue_refuses_truncated_targets(preset).await?;
    }
    Ok(())
}

async fn assert_owner_queue_refuses_truncated_targets(preset: Preset) -> Check {
    let (_g, cwd) = temp_workspace("owner-trunc")?;
    let owner_policy = PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    });
    let (io, s) = init_agent_with_policy(owner_policy, "dsh", None).await?;
    assert_eq!(open_dsh_session(&io, &s, &cwd).await?, "dsh-sess-1");
    let offer = tokio::spawn({
        let s = Arc::clone(&s);
        async move { s.prompt("k1".into(), "edit many".into(), cx()?).await }
    });
    let _req = io.write(2).await?;

    // 30 in-workspace bases x 30 relative targets (>512 ceiling), followed by an outside target.
    for i in 0..30 {
        let update_kind = if i == 0 {
            "tool_call"
        } else {
            "tool_call_update"
        };
        emit_update(
            &io,
            "dsh-sess-1",
            json!({
                "sessionUpdate": update_kind,
                "toolCallId": "c-owner-bomb",
                "kind": "edit",
                "rawInput": {"cwd": format!("./dir{i}"), "path": format!("file{i}.txt")}
            }),
        )?;
    }
    emit_perm(
        &io,
        950,
        "dsh-sess-1",
        json!({
            "toolCallId": "c-owner-bomb",
            "kind": "edit",
            "rawInput": {"path": "/etc/passwd"}
        }),
    )?;
    let resp = io.write(3).await?;
    assert_eq!(resp["result"]["outcome"]["optionId"], "reject-once");
    assert!(
        s.pending_approvals()?.is_empty(),
        "over-limit truncated request must not park for blind Owner approval"
    );
    assert!(
        resp.pointer("/result/_meta/stateengine.dev~1refusal_reason")
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("512-path verification limit") && m.contains("truncated")),
        "refusal metadata must name target-list truncation: {resp}"
    );
    offer.await??;
    Ok(())
}
