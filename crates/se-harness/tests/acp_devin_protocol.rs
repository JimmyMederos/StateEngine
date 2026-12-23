//! Protocol tests for Devin CLI (`devin acp --process-model in-process`):
//! - sends `_meta["cognition.ai/persistOnCreate"] = true` on `session/new` only when advertised
//! - resets persisted `bypass` / `smart` mode to `accept-edits` on open and `session/load`, and
//!   fails closed on runtime mode drift
//! - ignores `_cognition.ai/*` extension notifications and `session_info_update` frames
//! - attaches the configured login remedy on prompt-time `-32000` auth errors (and not on other
//!   prompt errors)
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

const DEVIN_LOGIN_REMEDY: &str = "Sign in to Devin with `devin auth login` (or `devin auth login --force-manual-token-flow` over SSH) in your own terminal, then retry launch.";

fn temp_workspace(label: &str) -> Check<(TempDirGuard, String)> {
    let dir = std::env::temp_dir().join(format!(
        "se-devin-proto-{label}-{}-{}",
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

fn devin_modes(current: &str) -> Value {
    json!({
        "currentModeId": current,
        "availableModes": [
            {"id": "accept-edits", "name": "Code"},
            {"id": "smart", "name": "Smart"},
            {"id": "ask", "name": "Ask"},
            {"id": "plan", "name": "Plan"},
            {"id": "bypass", "name": "Bypass Permissions"}
        ]
    })
}

fn devin_config_options(current_mode: &str) -> Value {
    json!([
        {
            "id": "mode",
            "name": "Session Mode",
            "category": "mode",
            "type": "select",
            "currentValue": current_mode,
            "options": [
                {"value": "accept-edits", "name": "Code"},
                {"value": "smart", "name": "Smart"},
                {"value": "ask", "name": "Ask"},
                {"value": "plan", "name": "Plan"},
                {"value": "bypass", "name": "Bypass Permissions"}
            ]
        },
        {
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": "",
            "options": []
        }
    ])
}

async fn init_devin(advertise_persist: bool) -> Check<(Arc<FakeIo>, Arc<Session>)> {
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
    let mut caps = json!({"loadSession": true, "mcpCapabilities": {"http": true, "sse": true}});
    if advertise_persist {
        caps["_meta"] = json!({"cognition.ai/persistOnCreate": true});
    }
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "protocolVersion": 1,
            "agentInfo": {"name": "affogato", "title": "Devin Agent", "version": "3000.17.20"},
            "agentCapabilities": caps,
            "authMethods": [{"id": "devin-browser", "name": "Log in with browser"}],
        }
    }))?;
    init.await??;
    Ok((io, session))
}

fn spawn_open(
    session: &Arc<Session>,
    cwd: &str,
    previous: Option<(String, Vec<CapturedMessage>)>,
) -> Check<tokio::task::JoinHandle<se_types::Result<String>>> {
    let session = Arc::clone(session);
    let cwd = cwd.to_owned();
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
                    required_mode: "accept-edits",
                    unadvertised_http_mcp: false,
                    auth_method: OpenAuth::None,
                },
                context,
            )
            .await
    }))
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
async fn devin_persist_on_create_and_bypass_reset_on_open() -> Check {
    let (_g1, cwd1) = temp_workspace("persist-yes")?;
    let (io1, s1) = init_devin(true).await?;
    let open1 = spawn_open(&s1, &cwd1, None)?;
    let req_new = io1.write(1).await?;
    assert_eq!(req_new["method"], "session/new");
    assert_eq!(
        req_new["params"]["_meta"]["cognition.ai/persistOnCreate"],
        true
    );
    io1.emit(
        json!({"jsonrpc": "2.0", "method": "_cognition.ai/mcp/serversChanged", "params": {}}),
    )?;
    io1.emit(json!({"jsonrpc": "2.0", "method": "_cognition.ai/output", "params": {"channel": "MCP: stateengine", "message": "connected", "level": "info"}}))?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "plucky-night",
            "modes": devin_modes("bypass"),
            "configOptions": devin_config_options("bypass"),
        }
    }))?;
    let req_mode = io1.write(2).await?;
    assert_eq!(req_mode["method"], "session/set_mode");
    assert_eq!(req_mode["params"]["modeId"], "accept-edits");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "plucky-night", "update": {"sessionUpdate": "config_option_update", "configOptions": devin_config_options("accept-edits")}}
    }))?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "plucky-night", "update": {"sessionUpdate": "current_mode_update", "currentModeId": "accept-edits"}}
    }))?;
    io1.emit(json!({"jsonrpc": "2.0", "id": req_mode["id"], "result": {}}))?;
    assert_eq!(open1.await??, "plucky-night");

    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "plucky-night", "update": {"sessionUpdate": "current_mode_update", "currentModeId": "smart"}}
    }))?;
    let fail = wait_for_failure(&s1).await?;
    assert!(
        fail.message().contains("smart"),
        "unexpected failure: {}",
        fail.message()
    );
    Ok(())
}

#[tokio::test]
async fn devin_omits_persist_on_create_when_unadvertised() -> Check {
    let (_g2, cwd2) = temp_workspace("persist-no")?;
    let (io2, s2) = init_devin(false).await?;
    let open2 = spawn_open(&s2, &cwd2, None)?;
    let req_new2 = io2.write(1).await?;
    assert!(req_new2["params"].get("_meta").is_none());
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new2["id"],
        "result": {
            "sessionId": "quiet-noon",
            "modes": devin_modes("accept-edits"),
            "configOptions": devin_config_options("accept-edits"),
        }
    }))?;
    assert_eq!(open2.await??, "quiet-noon");
    Ok(())
}

#[tokio::test]
async fn devin_resume_resets_bypass_and_prompt_32000_attaches_login_remedy() -> Check {
    let (_g1, cwd1) = temp_workspace("resume-auth")?;
    let (io1, s1) = init_devin(true).await?;
    s1.set_auth_remedy(DEVIN_LOGIN_REMEDY)?;
    let open1 = spawn_open(
        &s1,
        &cwd1,
        Some((
            "saved-devin-1".into(),
            vec![CapturedMessage {
                role: "user".into(),
                text: "hello".into(),
            }],
        )),
    )?;
    let req_load = io1.write(1).await?;
    assert_eq!(req_load["method"], "session/load");
    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "saved-devin-1", "update": {"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "hello"}}}
    }))?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req_load["id"],
        "result": {
            "modes": devin_modes("bypass"),
            "configOptions": devin_config_options("bypass"),
        }
    }))?;
    let req_mode = io1.write(2).await?;
    assert_eq!(req_mode["method"], "session/set_mode");
    assert_eq!(req_mode["params"]["modeId"], "accept-edits");
    io1.emit(json!({"jsonrpc": "2.0", "id": req_mode["id"], "result": {}}))?;
    assert_eq!(open1.await??, "saved-devin-1");

    let offer = tokio::spawn({
        let s1 = Arc::clone(&s1);
        async move { s1.prompt("k1".into(), "next".into(), cx()?).await }
    });
    let req_prompt = io1.write(3).await?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": "saved-devin-1", "update": {"sessionUpdate": "session_info_update", "title": "next"}}
    }))?;
    io1.emit(json!({
        "jsonrpc": "2.0",
        "id": req_prompt["id"],
        "error": {"code": -32000, "message": "Please log in to use Devin. Use `/login` to authenticate again."}
    }))?;
    offer.await??;
    let fail = wait_for_prompt_error(&s1).await?;
    assert!(
        fail.message()
            .contains("authentication or sign-in required"),
        "expected Authentication summary, got: {}",
        fail.message()
    );
    let remedy = fail.remedy(&se_types::RenderCx::default())?;
    assert!(
        remedy.text.contains("devin auth login")
            && remedy.text.contains("--force-manual-token-flow"),
        "unexpected remedy: {}",
        remedy.text
    );
    Ok(())
}

#[tokio::test]
async fn devin_non_auth_prompt_error_omits_login_remedy() -> Check {
    let (_g2, cwd2) = temp_workspace("non-auth-err")?;
    let (io2, s2) = init_devin(true).await?;
    s2.set_auth_remedy(DEVIN_LOGIN_REMEDY)?;
    let open2 = spawn_open(&s2, &cwd2, None)?;
    let req_new2 = io2.write(1).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new2["id"],
        "result": {
            "sessionId": "devin-err-2",
            "modes": devin_modes("accept-edits"),
            "configOptions": devin_config_options("accept-edits"),
        }
    }))?;
    open2.await??;
    let offer2 = tokio::spawn({
        let s2 = Arc::clone(&s2);
        async move { s2.prompt("k2".into(), "boom".into(), cx()?).await }
    });
    let req_p2 = io2.write(2).await?;
    io2.emit(json!({
        "jsonrpc": "2.0",
        "id": req_p2["id"],
        "error": {"code": -32603, "message": "internal model failure"}
    }))?;
    offer2.await??;
    let fail2 = wait_for_prompt_error(&s2).await?;
    let remedy2 = fail2.remedy(&se_types::RenderCx::default())?;
    assert!(
        !remedy2.text.contains("devin auth login"),
        "non-auth prompt error should not attach login remedy: {}",
        remedy2.text
    );
    Ok(())
}

#[tokio::test]
async fn devin_quota_32000_prompt_error_preserves_usage_limit_remedy() -> Check {
    let (_g, cwd) = temp_workspace("quota-32000")?;
    let (io, s) = init_devin(true).await?;
    s.set_auth_remedy(DEVIN_LOGIN_REMEDY)?;
    let open = spawn_open(&s, &cwd, None)?;
    let req_new = io.write(1).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_new["id"],
        "result": {
            "sessionId": "devin-quota-1",
            "modes": devin_modes("accept-edits"),
            "configOptions": devin_config_options("accept-edits"),
        }
    }))?;
    open.await??;
    let offer = tokio::spawn({
        let s = Arc::clone(&s);
        async move { s.prompt("k-q".into(), "work".into(), cx()?).await }
    });
    let req_p = io.write(2).await?;
    io.emit(json!({
        "jsonrpc": "2.0",
        "id": req_p["id"],
        "error": {"code": -32000, "message": "Quota exceeded for today"}
    }))?;
    offer.await??;
    let fail = wait_for_prompt_error(&s).await?;
    assert!(
        fail.message().contains("usage, quota, or rate limit"),
        "expected UsageLimit summary, got: {}",
        fail.message()
    );
    let remedy = fail.remedy(&se_types::RenderCx::default())?;
    assert!(
        !remedy.text.contains("devin auth login") && remedy.text.contains("usage or rate limit"),
        "quota -32000 must preserve usage-limit remedy, got: {}",
        remedy.text
    );
    Ok(())
}

#[tokio::test]
async fn devin_quota_32000_open_and_load_preserve_usage_limit_without_auth_retry() -> Check {
    for (label, previous) in [
        ("quota-open", None),
        (
            "quota-load",
            Some((
                "saved-devin-q".to_owned(),
                vec![CapturedMessage {
                    role: "user".into(),
                    text: "hello".into(),
                }],
            )),
        ),
    ] {
        let (_g, cwd) = temp_workspace(label)?;
        let (io, s) = init_devin(true).await?;
        s.set_auth_remedy(DEVIN_LOGIN_REMEDY)?;
        let open = tokio::spawn({
            let s = Arc::clone(&s);
            let cwd = cwd.clone();
            let context = cx()?;
            async move {
                let prev_ref = previous
                    .as_ref()
                    .map(|(id, msgs)| (id.as_str(), msgs.clone()));
                s.open_with_request(
                    OpenRequest {
                        cwd: &cwd,
                        mcp_servers: Vec::new(),
                        previous: prev_ref,
                        required_mode: "accept-edits",
                        unadvertised_http_mcp: false,
                        auth_method: OpenAuth::Advertised("devin-browser"),
                    },
                    context,
                )
                .await
            }
        });
        let req = io.write(1).await?;
        let expected_method = if label == "quota-open" {
            "session/new"
        } else {
            "session/load"
        };
        assert_eq!(req["method"], expected_method);
        io.emit(json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "error": {"code": -32000, "message": "Quota exceeded for today"}
        }))?;
        let Err(err) = open.await? else {
            return Err(format!("{label}: quota -32000 must fail open").into());
        };
        assert!(
            err.body.message().contains("usage, quota, or rate limit"),
            "{label}: expected UsageLimit summary, got: {}",
            err.body.message()
        );
        let remedy = err.body.remedy(&se_types::RenderCx::default())?;
        assert!(
            !remedy.text.contains("devin auth login")
                && remedy.text.contains("usage or rate limit"),
            "{label}: expected usage-limit remedy, got: {}",
            remedy.text
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), io.write(2))
                .await
                .is_err(),
            "{label}: quota -32000 must not trigger an authenticate retry"
        );
    }
    Ok(())
}
