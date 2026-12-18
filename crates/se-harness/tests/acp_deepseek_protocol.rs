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

const DSH_REMEDY: &str = "Set DEEPSEEK_API_KEY and restart the host (or store it via `dsh` in your own terminal), then retry launch.";
const DSH_MODEL_FLASH: &str = r#"["deepseek-official","deepseek-v4-flash"]"#;
const DSH_MODEL_PRO: &str = r#"["deepseek-official","deepseek-v4-pro"]"#;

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
                        mcp_servers: Vec::new(),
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
        err.body.message().contains("load") || err.body.message().contains("resume"),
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
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "dsh-sess-1",
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": "call-mcp-1",
                "title": "mcp__stateengine__stateengine_status",
                "kind": "other",
                "status": "in_progress",
                "rawInput": {}
            }
        }
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": 901,
        "method": "session/request_permission",
        "params": {
            "sessionId": "dsh-sess-1",
            "toolCall": {"toolCallId": "call-mcp-1"},
            "options": [
                {"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"},
                {"optionId": "reject-once", "name": "Reject", "kind": "reject_once"}
            ]
        }
    }))?;
    let resp1 = io.write(3).await?;
    assert_eq!(resp1["id"], 901);
    assert_eq!(resp1["result"]["outcome"]["optionId"], "allow-once");

    // 2. Non-MCP tool emitted as kind="other" -> refused under non-interactive default preset.
    io.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "dsh-sess-1",
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": "call-bash-2",
                "title": "bash",
                "kind": "other",
                "status": "in_progress",
                "rawInput": {"command": "echo hi"}
            }
        }
    }))?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": 902,
        "method": "session/request_permission",
        "params": {
            "sessionId": "dsh-sess-1",
            "toolCall": {"toolCallId": "call-bash-2"},
            "options": [
                {"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"},
                {"optionId": "reject-once", "name": "Reject", "kind": "reject_once"}
            ]
        }
    }))?;
    let resp2 = io.write(4).await?;
    assert_eq!(resp2["id"], 902);
    assert_eq!(resp2["result"]["outcome"]["optionId"], "reject-once");

    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_prompt["id"],
        "result": {"stopReason": "end_turn"}
    }))?;
    offer.await??;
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
    let fail1 = wait_for_failure(&s1).await?;
    assert!(
        fail1
            .message()
            .contains("authentication or sign-in required"),
        "expected auth summary, got: {}",
        fail1.message()
    );
    let rem1 = fail1.remedy(&se_types::RenderCx::default())?;
    assert!(
        rem1.text.contains("DEEPSEEK_API_KEY") && rem1.text.contains("`dsh`"),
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
        let fail = wait_for_failure(&s).await?;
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
