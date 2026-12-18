//! Protocol tests for Cline (`cline --acp --auto-approve false`):
//! - enforces `auto_approve = "false"` via `session/set_config_option` on open and `session/load`
//!   under non-bypass profiles, and fails closed on absent, ambiguous, non-boolean, rejected, or
//!   runtime-drifting `auto_approve`
//! - enforces `act` mode and fails closed on runtime drift
//! - leaves `auto_approve: true` untouched under explicit `NeverAsk` bypass
//! - keeps enforcement when marked as configured Cline even without advertised Cline markers
//! - never applies Cline's `auto_approve` rule to unrelated ACP harnesses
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
        "se-cline-proto-{label}-{}-{}",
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

fn cline_modes(current: &str) -> Value {
    json!({
        "currentModeId": current,
        "availableModes": [
            {"id": "plan", "name": "Plan"},
            {"id": "act", "name": "Act"}
        ]
    })
}

fn cline_config_options(mode: &str, auto_approve: Value) -> Value {
    json!([
        {
            "type": "select",
            "id": "provider",
            "name": "Provider",
            "category": "_provider",
            "currentValue": "cline",
            "options": [{"value": "cline", "name": "Cline"}]
        },
        {
            "type": "select",
            "id": "model",
            "name": "Model",
            "category": "model",
            "currentValue": "openai/gpt-6.3-astra",
            "options": [{"value": "openai/gpt-6.3-astra", "name": "GPT-6.3 Astra"}]
        },
        {
            "type": "select",
            "id": "mode",
            "name": "Session Mode",
            "category": "mode",
            "currentValue": mode,
            "options": [
                {"value": "plan", "name": "Plan"},
                {"value": "act", "name": "Act"}
            ]
        },
        {
            "type": "boolean",
            "id": "auto_approve",
            "name": "Auto-approve tools",
            "currentValue": auto_approve
        }
    ])
}

async fn init_agent(
    policy: PermissionPolicy,
    agent_info: Value,
    auth_methods: Value,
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
            "agentInfo": agent_info,
            "agentCapabilities": {"loadSession": true},
            "authMethods": auth_methods,
        }
    }))?;
    init.await??;
    Ok((io, session))
}

async fn init_cline(policy: PermissionPolicy) -> Check<(Arc<FakeIo>, Arc<Session>)> {
    init_agent(
        policy,
        json!({"name": "cline", "version": "3.0.77"}),
        json!([
            {"id": "cline", "name": "Sign in with Cline"},
            {"id": "cline-pass", "name": "Sign in with ClinePass"}
        ]),
    )
    .await
}

fn spawn_open(
    session: &Arc<Session>,
    cwd: &str,
    required_mode: &str,
    previous: Option<(String, Vec<CapturedMessage>)>,
) -> Check<tokio::task::JoinHandle<se_types::Result<String>>> {
    let session = Arc::clone(session);
    let cwd = cwd.to_owned();
    let required_mode = required_mode.to_owned();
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
                    required_mode: &required_mode,
                    unadvertised_http_mcp: false,
                    auth_method: OpenAuth::None,
                },
                context,
            )
            .await
    }))
}

async fn wait_for_failure(session: &Arc<Session>) -> Check<se_types::ErrorBody> {
    let mut sub = session.subscribe();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Some(fail) = session.observe()?.failure {
            return Ok(fail);
        }
        tokio::time::timeout_at(deadline, sub.changed()).await??;
    }
}

#[tokio::test]
async fn cline_switches_auto_approve_to_false_on_open_and_load_and_sets_model() -> Check {
    let (_g1, cwd1) = temp_workspace("open-switch")?;
    let (io1, s1) = init_cline(default_policy()).await?;
    let open1 = spawn_open(&s1, &cwd1, "act", None)?;
    let req_new = io1.write(1).await?;
    assert_eq!(req_new["method"], "session/new");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "cline-s1",
            "modes": cline_modes("plan"),
            "configOptions": cline_config_options("plan", json!(true)),
        }
    }))?;
    let req_mode = io1.write(2).await?;
    assert_eq!(req_mode["method"], "session/set_mode");
    assert_eq!(req_mode["params"]["modeId"], "act");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "cline-s1", "update": {"sessionUpdate": "current_mode_update", "currentModeId": "act"}}
    }))?;
    io1.emit(json!({"jsonrpc": "2.0", "id": req_mode["id"], "result": {}}))?;
    let req_opt = io1.write(3).await?;
    assert_eq!(req_opt["method"], "session/set_config_option");
    assert_eq!(req_opt["params"]["configId"], "auto_approve");
    assert_eq!(req_opt["params"]["value"], "false");
    let updated = cline_config_options("act", json!(false));
    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "cline-s1", "update": {"sessionUpdate": "config_option_update", "configOptions": updated}}
    }))?;
    io1.emit(json!({"jsonrpc": "2.0", "id": req_opt["id"], "result": {"configOptions": updated}}))?;
    assert_eq!(open1.await??, "cline-s1");

    // Verify set_model succeeds natively via session/set_model.
    let set_m = tokio::spawn({
        let s1 = Arc::clone(&s1);
        async move { s1.set_model("openai/gpt-6.3-astra", cx()?).await }
    });
    let req_m = io1.write(4).await?;
    assert_eq!(req_m["method"], "session/set_model");
    assert_eq!(req_m["params"]["modelId"], "openai/gpt-6.3-astra");
    io1.emit(json!({"jsonrpc": "2.0", "id": req_m["id"], "result": {}}))?;
    set_m.await??;

    // Runtime drift of auto_approve to true fails the session closed.
    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "cline-s1",
            "update": {
                "sessionUpdate": "config_option_update",
                "configOptions": cline_config_options("act", json!(true))
            }
        }
    }))?;
    let fail = wait_for_failure(&s1).await?;
    assert!(
        fail.message().contains("auto_approve"),
        "expected auto_approve drift failure, got: {}",
        fail.message()
    );

    // Resume via session/load also resets auto_approve=true -> "false".
    let (_g2, cwd2) = temp_workspace("load-switch")?;
    let (io2, s2) = init_cline(default_policy()).await?;
    let open2 = spawn_open(
        &s2,
        &cwd2,
        "act",
        Some((
            "cline-s1".into(),
            vec![CapturedMessage {
                role: "user".into(),
                text: "hi".into(),
            }],
        )),
    )?;
    let req_load = io2.write(1).await?;
    assert_eq!(req_load["method"], "session/load");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "cline-s1", "update": {"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "hi"}}}
    }))?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req_load["id"],
        "result": {
            "modes": cline_modes("act"),
            "configOptions": cline_config_options("act", json!(true)),
        }
    }))?;
    let req_opt2 = io2.write(2).await?;
    assert_eq!(req_opt2["method"], "session/set_config_option");
    assert_eq!(req_opt2["params"]["configId"], "auto_approve");
    assert_eq!(req_opt2["params"]["value"], "false");
    let updated2 = cline_config_options("act", json!(false));
    io2.emit(
        json!({"jsonrpc": "2.0", "id": req_opt2["id"], "result": {"configOptions": updated2}}),
    )?;
    assert_eq!(open2.await??, "cline-s1");
    Ok(())
}

#[tokio::test]
async fn cline_auto_approve_fails_closed_when_absent_ambiguous_or_rejected() -> Check {
    // 1. Absent auto_approve fails closed.
    let (_g1, cwd1) = temp_workspace("absent")?;
    let (io1, s1) = init_cline(default_policy()).await?;
    let open1 = spawn_open(&s1, &cwd1, "act", None)?;
    let req1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {
            "sessionId": "c-abs",
            "modes": cline_modes("act"),
            "configOptions": [{"type": "select", "id": "mode", "category": "mode", "currentValue": "act", "options": [{"value": "act", "name": "Act"}]}],
        }
    }))?;
    let Err(err1) = open1.await? else {
        return Err("absent auto_approve must fail closed".into());
    };
    assert!(err1.body.message().contains("auto_approve"));

    // 2. Duplicate auto_approve fails closed.
    let (_g2, cwd2) = temp_workspace("dup")?;
    let (io2, s2) = init_cline(default_policy()).await?;
    let open2 = spawn_open(&s2, &cwd2, "act", None)?;
    let req2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req2["id"],
        "result": {
            "sessionId": "c-dup",
            "modes": cline_modes("act"),
            "configOptions": [
                {"type": "boolean", "id": "auto_approve", "currentValue": false},
                {"type": "boolean", "id": "auto_approve", "currentValue": true}
            ],
        }
    }))?;
    let Err(err2) = open2.await? else {
        return Err("duplicate auto_approve must fail closed".into());
    };
    assert!(err2.body.message().contains("ambiguous"));

    // 4. Switch rejected fails closed.
    let (_g4, cwd4) = temp_workspace("rej")?;
    let (io4, s4) = init_cline(default_policy()).await?;
    let open4 = spawn_open(&s4, &cwd4, "act", None)?;
    let req4 = io4.write(1).await?;
    io4.emit(json!({
        "jsonrpc": "2.0",
        "id": req4["id"],
        "result": {
            "sessionId": "c-rej",
            "modes": cline_modes("act"),
            "configOptions": cline_config_options("act", json!(true)),
        }
    }))?;
    let set4 = io4.write(2).await?;
    io4.emit(json!({
        "jsonrpc": "2.0",
        "id": set4["id"],
        "error": {"code": -32602, "message": "rejected"}
    }))?;
    let Err(err4) = open4.await? else {
        return Err("rejected auto_approve switch must fail closed".into());
    };
    assert!(err4.body.message().contains("refused setting"));
    Ok(())
}

#[tokio::test]
async fn cline_bypass_configured_marker_and_unrelated_harness_scoping() -> Check {
    // 1. Explicit NeverAsk bypass leaves auto_approve=true untouched.
    let (_g1, cwd1) = temp_workspace("bypass")?;
    let (io1, s1) = init_cline(PermissionPolicy::NeverAsk).await?;
    let open1 = spawn_open(&s1, &cwd1, "act", None)?;
    let req1 = io1.write(1).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req1["id"],
        "result": {
            "sessionId": "c-byp",
            "modes": cline_modes("act"),
            "configOptions": cline_config_options("act", json!(true)),
        }
    }))?;
    assert_eq!(open1.await??, "c-byp");

    // 2. Configured Cline without advertised markers still enforces auto_approve="false".
    let (_g2, cwd2) = temp_workspace("cfg-cline")?;
    let (io2, s2) = init_agent(
        default_policy(),
        json!({"name": "custom-agent", "version": "1.0"}),
        json!([]),
    )
    .await?;
    s2.mark_configured_cline()?;
    let open2 = spawn_open(&s2, &cwd2, "", None)?;
    let req2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req2["id"],
        "result": {
            "sessionId": "c-cfg",
            "configOptions": [{"type": "boolean", "id": "auto_approve", "currentValue": true}],
        }
    }))?;
    let set2 = io2.write(2).await?;
    assert_eq!(set2["method"], "session/set_config_option");
    assert_eq!(set2["params"]["configId"], "auto_approve");
    assert_eq!(set2["params"]["value"], "false");
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": set2["id"],
        "result": {"configOptions": [{"type": "boolean", "id": "auto_approve", "currentValue": false}]}
    }))?;
    assert_eq!(open2.await??, "c-cfg");

    // 2b. Configured Cline advertising conflicting copilot-login + allow_all="off" + auto_approve=true
    //     MUST still enforce Cline's auto_approve="false" (configured identity takes precedence).
    let (_g2b, cwd2b) = temp_workspace("conflict-id")?;
    let (io2b, s2b) = init_agent(
        default_policy(),
        json!({"name": "copilot", "version": "1.0"}),
        json!([{"id": "copilot-login", "name": "Copilot"}]),
    )
    .await?;
    s2b.mark_configured_cline()?;
    let open2b = spawn_open(&s2b, &cwd2b, "", None)?;
    let req2b = io2b.write(1).await?;
    io2b.emit(json!({
        "jsonrpc": "2.0",
        "id": req2b["id"],
        "result": {
            "sessionId": "c-conflict",
            "configOptions": [
                {"type": "select", "id": "allow_all", "currentValue": "off", "options": [{"value": "off", "name": "Manual"}]},
                {"type": "boolean", "id": "auto_approve", "currentValue": true}
            ],
        }
    }))?;
    let set2b = io2b.write(2).await?;
    assert_eq!(set2b["method"], "session/set_config_option");
    assert_eq!(set2b["params"]["configId"], "auto_approve");
    assert_eq!(set2b["params"]["value"], "false");
    io2b.emit(json!({
        "jsonrpc": "2.0",
        "id": set2b["id"],
        "result": {"configOptions": [{"type": "boolean", "id": "auto_approve", "currentValue": false}]}
    }))?;
    assert_eq!(open2b.await??, "c-conflict");

    // 3. Unrelated ACP harness advertising auto_approve=true is unaffected.
    let (_g3, cwd3) = temp_workspace("unrelated")?;
    let (io3, s3) = init_agent(
        default_policy(),
        json!({"name": "other-agent", "version": "1.0"}),
        json!([]),
    )
    .await?;
    let open3 = spawn_open(&s3, &cwd3, "", None)?;
    let req3 = io3.write(1).await?;
    io3.emit(json!({
        "jsonrpc": "2.0",
        "id": req3["id"],
        "result": {
            "sessionId": "other-1",
            "configOptions": [{"type": "boolean", "id": "auto_approve", "currentValue": true}],
        }
    }))?;
    assert_eq!(open3.await??, "other-1");
    Ok(())
}

#[tokio::test]
async fn cline_malformed_auto_approve_fails_closed_without_switching() -> Check {
    // 3. Missing type, non-boolean type, non-bool currentValue, and extra permissions category
    //    all fail closed immediately without attempting session/set_config_option.
    for (label, opts) in [
        (
            "bad-type",
            json!([{"type": "select", "id": "auto_approve", "currentValue": "false"}]),
        ),
        (
            "missing-type",
            json!([{"id": "auto_approve", "currentValue": false}]),
        ),
        (
            "string-val",
            json!([{"type": "boolean", "id": "auto_approve", "currentValue": "false"}]),
        ),
        (
            "null-val",
            json!([{"type": "boolean", "id": "auto_approve", "currentValue": null}]),
        ),
        (
            "extra-perm",
            json!([
                {"type": "boolean", "id": "auto_approve", "currentValue": false},
                {"type": "select", "id": "other_perm", "category": "permissions", "currentValue": "on"}
            ]),
        ),
        (
            "nameless-perm",
            json!([
                {"type": "boolean", "id": "auto_approve", "currentValue": false},
                {"category": "permissions", "currentValue": true}
            ]),
        ),
    ] {
        let (_g, cwd) = temp_workspace(label)?;
        let (io, s) = init_cline(default_policy()).await?;
        let open = spawn_open(&s, &cwd, "act", None)?;
        let req = io.write(1).await?;
        io.emit(json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {
                "sessionId": format!("c-{label}"),
                "modes": cline_modes("act"),
                "configOptions": opts,
            }
        }))?;
        let Err(err) = open.await? else {
            return Err(format!("{label}: malformed auto_approve must fail closed").into());
        };
        assert!(
            err.body.message().contains("ambiguous"),
            "{label}: expected ambiguous failure, got: {}",
            err.body.message()
        );
    }

    Ok(())
}
