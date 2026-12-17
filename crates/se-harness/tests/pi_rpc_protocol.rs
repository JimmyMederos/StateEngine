//! Protocol tests for native Pi RPC (`pi --mode rpc`):
//! - strict LF-only JSONL framing (preserving U+2028/U+2029 inside JSON strings)
//! - streaming `message_update` preview, `tool_execution_*` capture, and `agent_settled`
//! - `guard_tag` workspace containment: auto-approve inside, Owner queue outside, cancel non-guard dialogs
//! - `locked` preset refusal and `cancel()` unblocking parked UI dialogs before `abort`
//! - positive `get_commands` guard witness, thinking-level readback, terminal errors after partial text,
//!   unsettled permissions on settlement, stdin close on `finish_input`, and >1 MiB `get_messages` replay
#![cfg(feature = "listener")]

#[path = "support/acp_fake_io.rs"]
mod acp_fake_io;

use acp_fake_io::{Check, FakeIo, TempDirGuard, cx};
use se_config::config_policy::{
    Approval, ApprovalMode, ConfigFile, EffectiveSandbox, LaunchPermissions, Preset,
    ResolvedProfile,
};
use se_harness::{
    HarnessRequest, ProviderTransport, SessionIdentity,
    acp::{CapturedMessage, PermissionPolicy, WorkspaceAccess},
    harness::binding::ApprovalDecision,
    pi_rpc::{
        Connection, OpenRequest, Session, append_invocation_args, guard_command,
        guard_extension_plan, guard_tag, normalize_thinking_level, validate_session_id,
    },
};
use se_types::{
    AgentId, Body, Generation, IdempotencyKey, NativePath, ProjectId, Provider, Read, Secret,
    SessionId,
};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};

fn temp_workspace(label: &str) -> Check<(TempDirGuard, String)> {
    let dir = std::env::temp_dir().join(format!(
        "se-pi-proto-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir)?;
    let cwd = dir.to_string_lossy().into_owned();
    Ok((TempDirGuard(dir), cwd))
}

fn pi_state_response(
    id: &Value,
    session_id: &str,
    provider: &str,
    model: &str,
    thinking: &str,
) -> Value {
    json!({
        "id": id,
        "type": "response",
        "command": "get_state",
        "success": true,
        "data": {
            "sessionId": session_id,
            "sessionFile": format!("/tmp/sessions/{session_id}.jsonl"),
            "thinkingLevel": thinking,
            "isStreaming": false,
            "model": {
                "id": model,
                "name": model,
                "provider": provider,
                "contextWindow": 128000,
                "maxTokens": 8192
            }
        }
    })
}

fn pi_commands_response(id: &Value, cmd_name: &str) -> Value {
    json!({
        "id": id,
        "type": "response",
        "command": "get_commands",
        "success": true,
        "data": {
            "commands": [
                {"name": cmd_name, "description": "StateEngine guard witness", "source": "extension"}
            ]
        }
    })
}

async fn open_session(
    policy: PermissionPolicy,
    access: WorkspaceAccess,
    cwd: String,
    tag: &str,
    cmd: &str,
    session_id: &str,
) -> Check<(Arc<FakeIo>, Arc<Session>)> {
    let io = FakeIo::new();
    let (conn, incoming) = Connection::open(
        io.clone(),
        ProviderTransport::console(),
        Generation::new(1)?,
    )
    .await;
    let session = Session::retain(
        conn,
        incoming,
        policy,
        access,
        tag.into(),
        cmd.into(),
        Arc::new(|| Box::pin(async { false })),
    )
    .await;
    let open = tokio::spawn({
        let session = session.clone();
        async move {
            session
                .open(
                    OpenRequest {
                        cwd: &cwd,
                        previous: None,
                        thinking_level: None,
                    },
                    cx()?,
                )
                .await
        }
    });
    let r0 = io.write(0).await?;
    assert_eq!(r0["type"], "get_state");
    io.emit(pi_state_response(
        &r0["id"],
        session_id,
        "anthropic",
        "claude-sonnet",
        "medium",
    ))?;
    let r1 = io.write(1).await?;
    assert_eq!(r1["type"], "get_commands");
    io.emit(pi_commands_response(&r1["id"], cmd))?;
    assert_eq!(open.await??, session_id);
    Ok((io, session))
}

#[tokio::test]
async fn pi_rpc_streaming_turn_with_unicode_separators_and_tool_capture() -> Check {
    let (_guard, cwd) = temp_workspace("stream")?;
    let policy = PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    });
    let (io, session) = open_session(
        policy,
        WorkspaceAccess::ReadWrite,
        cwd,
        "se.tool_permission/v1:tag1",
        "se-guard-tag1",
        "pi-sess-1",
    )
    .await?;
    let prompt_task = tokio::spawn({
        let session = session.clone();
        async move { session.prompt("k1".into(), "say hello".into(), cx()?).await }
    });
    let req = io.write(2).await?;
    assert_eq!(req["type"], "prompt");
    assert_eq!(req["message"], "say hello");
    io.emit(json!({"id": req["id"], "type": "response", "command": "prompt", "success": true, "data": {"disposition": "started"}}))?;
    let req_num = prompt_task.await??;

    let text_with_seps = "Hello\u{2028}Line2\u{2029}End";
    io.emit(json!({
        "type": "message_update",
        "usage": {"input": 1000, "cacheRead": 250},
        "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": text_with_seps}
    }))?;
    io.emit(json!({"type": "tool_execution_start", "toolCallId": "tc1", "toolName": "read", "args": {"path": "README.md"}}))?;
    io.emit(json!({"type": "tool_execution_end", "toolCallId": "tc1", "toolName": "read", "result": {"content": [{"type": "text", "text": "ok"}]}, "isError": false}))?;
    io.emit(json!({
        "type": "message_end",
        "message": {"role": "assistant", "content": [{"type": "text", "text": text_with_seps}], "stopReason": "stop"}
    }))?;
    io.emit(json!({"type": "agent_settled", "aborted": false}))?;

    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            if session.observe()?.completed.contains(&req_num) {
                break Ok::<(), Box<dyn std::error::Error>>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await??;

    let completed = session.completed(req_num)?;
    assert_eq!(completed.messages.len(), 1);
    assert_eq!(completed.messages[0].text, text_with_seps);
    assert_eq!(completed.tools.len(), 2);
    assert_eq!(
        session.context()?.map(|c| (c.used, c.window)),
        Some((1250, Some(128000)))
    );
    session.finish_input(cx()?).await?;
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_workspace_guard_approves_inside_parks_outside_and_cancels_non_guard() -> Check {
    let (guard, cwd) = temp_workspace("guard")?;
    let inside = guard.0.join("src.txt");
    std::fs::write(&inside, "ok")?;
    let outside = std::env::temp_dir().join(format!("se-pi-outside-{}.txt", std::process::id()));
    let tag = "se.tool_permission/v1:deadbeef";
    let policy = PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    });
    let (io, session) = open_session(
        policy,
        WorkspaceAccess::ReadWrite,
        cwd,
        tag,
        "se-guard-deadbeef",
        "pi-sess-2",
    )
    .await?;
    let p = tokio::spawn({
        let s = session.clone();
        async move { s.prompt("k2".into(), "edit files".into(), cx()?).await }
    });
    let req = io.write(2).await?;
    io.emit(json!({"id": req["id"], "type": "response", "command": "prompt", "success": true, "data": {"disposition": "started"}}))?;
    let _ = p.await??;

    let in_msg = serde_json::to_string(
        &json!({"toolName": "edit", "toolCallId": "c1", "input": {"path": inside.display().to_string()}}),
    )?;
    io.emit(json!({"type": "extension_ui_request", "id": "ui-in", "method": "confirm", "title": tag, "message": in_msg}))?;
    assert_eq!(
        io.write(3).await?,
        json!({"type": "extension_ui_response", "id": "ui-in", "confirmed": true})
    );

    io.emit(json!({"type": "extension_ui_request", "id": "ui-other", "method": "select", "title": "Pick one", "options": ["A", "B"]}))?;
    assert_eq!(
        io.write(4).await?,
        json!({"type": "extension_ui_response", "id": "ui-other", "cancelled": true})
    );

    let out_msg = serde_json::to_string(
        &json!({"toolName": "write", "toolCallId": "c2", "input": {"path": outside.display().to_string(), "content": "hi"}}),
    )?;
    io.emit(json!({"type": "extension_ui_request", "id": "ui-out", "method": "confirm", "title": tag, "message": out_msg}))?;
    let pending = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let list = session.pending_approvals()?;
            if !list.is_empty() {
                break Ok::<_, Box<dyn std::error::Error>>(list);
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await??;
    assert_eq!(pending.len(), 1);
    assert!(pending[0].summary.contains("se-pi-outside-"));

    session
        .resolve_approval(
            &pending[0].harness_request_id,
            ApprovalDecision::Approve,
            Some("ok"),
            cx()?,
        )
        .await?;
    assert_eq!(
        io.write(5).await?,
        json!({"type": "extension_ui_response", "id": "ui-out", "confirmed": true})
    );
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_locked_refuses_shell_and_cancel_unblocks_parked_dialog() -> Check {
    let (_guard, cwd) = temp_workspace("locked")?;
    let tag = "se.tool_permission/v1:lockedtag";
    let locked_policy = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Locked,
        network: false,
        approval: ApprovalMode::NonInteractive,
    });
    let (io, session) = open_session(
        locked_policy,
        WorkspaceAccess::ReadOnly,
        cwd.clone(),
        tag,
        "se-guard-locked",
        "pi-locked",
    )
    .await?;
    let p1 = tokio::spawn({
        let s = session.clone();
        async move { s.prompt("kl".into(), "run".into(), cx()?).await }
    });
    let r = io.write(2).await?;
    io.emit(json!({"id": r["id"], "type": "response", "command": "prompt", "success": true, "data": {"disposition": "started"}}))?;
    let _ = p1.await??;
    let msg = serde_json::to_string(
        &json!({"toolName": "bash", "toolCallId": "b1", "input": {"command": "rm -rf /"}}),
    )?;
    io.emit(json!({"type": "extension_ui_request", "id": "ui-bash", "method": "confirm", "title": tag, "message": msg}))?;
    assert_eq!(
        io.write(3).await?,
        json!({"type": "extension_ui_response", "id": "ui-bash", "confirmed": false})
    );
    session.close(cx()?).await?;

    let queue_policy = PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Locked,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    });
    let (io2, session2) = open_session(
        queue_policy,
        WorkspaceAccess::ReadOnly,
        cwd,
        tag,
        "se-guard-locked",
        "pi-cancel",
    )
    .await?;
    let p2 = tokio::spawn({
        let s = session2.clone();
        async move { s.prompt("kc".into(), "run".into(), cx()?).await }
    });
    let req = io2.write(2).await?;
    io2.emit(json!({"id": req["id"], "type": "response", "command": "prompt", "success": true, "data": {"disposition": "started"}}))?;
    let _ = p2.await??;
    io2.emit(json!({"type": "extension_ui_request", "id": "ui-park", "method": "confirm", "title": tag, "message": msg}))?;
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while session2.pending_approvals()?.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })
    .await??;
    let cancel_task = tokio::spawn({
        let s = session2.clone();
        async move { s.cancel(cx()?).await }
    });
    assert_eq!(
        io2.write(3).await?,
        json!({"type": "extension_ui_response", "id": "ui-park", "cancelled": true})
    );
    let abort_req = io2.write(4).await?;
    assert_eq!(abort_req["type"], "abort");
    io2.emit(
        json!({"id": abort_req["id"], "type": "response", "command": "abort", "success": true}),
    )?;
    cancel_task.await??;
    session2.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_auth_refusal_on_unknown_model() -> Check {
    let (_guard, cwd) = temp_workspace("auth")?;
    let policy = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::NonInteractive,
    });
    let io = FakeIo::new();
    let (conn, incoming) = Connection::open(
        io.clone(),
        ProviderTransport::console(),
        Generation::new(1)?,
    )
    .await;
    let session = Session::retain(
        conn,
        incoming,
        policy,
        WorkspaceAccess::ReadWrite,
        "t".into(),
        "se-guard-x".into(),
        Arc::new(|| Box::pin(async { false })),
    )
    .await;
    let open = tokio::spawn({
        let s = session.clone();
        async move {
            s.open(
                OpenRequest {
                    cwd: &cwd,
                    previous: None,
                    thinking_level: None,
                },
                cx()?,
            )
            .await
        }
    });
    let req = io.write(0).await?;
    io.emit(pi_state_response(
        &req["id"],
        "pi-unauth",
        "unknown",
        "unknown",
        "off",
    ))?;
    let Err(err) = open.await? else {
        return Err("unknown model must fail closed".into());
    };
    assert!(err.body.message().contains("no configured provider"));
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_missing_guard_witness_fails_closed() -> Check {
    let (_guard, cwd) = temp_workspace("noguard")?;
    let policy = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::NonInteractive,
    });
    let io = FakeIo::new();
    let (conn, incoming) = Connection::open(
        io.clone(),
        ProviderTransport::console(),
        Generation::new(1)?,
    )
    .await;
    let session = Session::retain(
        conn,
        incoming,
        policy,
        WorkspaceAccess::ReadWrite,
        "t".into(),
        "se-guard-expected".into(),
        Arc::new(|| Box::pin(async { false })),
    )
    .await;
    let open = tokio::spawn({
        let s = session.clone();
        async move {
            s.open(
                OpenRequest {
                    cwd: &cwd,
                    previous: None,
                    thinking_level: None,
                },
                cx()?,
            )
            .await
        }
    });
    let r0 = io.write(0).await?;
    io.emit(pi_state_response(
        &r0["id"],
        "pi-noguard",
        "anthropic",
        "claude-sonnet",
        "medium",
    ))?;
    let r1 = io.write(1).await?;
    io.emit(json!({"id": r1["id"], "type": "response", "command": "get_commands", "success": true, "data": {"commands": []}}))?;
    let Err(guard_err) = open.await? else {
        return Err("missing guard command must fail closed".into());
    };
    assert!(
        guard_err
            .body
            .message()
            .contains("did not register StateEngine's permission guard")
    );
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_large_replay_succeeds_and_mismatch_or_thinking_drift_fail_closed() -> Check {
    let (_guard, cwd) = temp_workspace("replay")?;
    let policy = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::NonInteractive,
    });
    // 1. >1 MiB get_messages replay succeeds and thinking_level readback mismatch fails closed.
    let io = FakeIo::new();
    let (c, i) = Connection::open(
        io.clone(),
        ProviderTransport::console(),
        Generation::new(1)?,
    )
    .await;
    let s = Session::retain(
        c,
        i,
        policy,
        WorkspaceAccess::ReadWrite,
        "t".into(),
        "se-guard-r".into(),
        Arc::new(|| Box::pin(async { false })),
    )
    .await;
    let big_reply = "A".repeat(1_200_000);
    let open = tokio::spawn({
        let s = s.clone();
        let cwd = cwd.clone();
        let big = big_reply.clone();
        async move {
            s.open(
                OpenRequest {
                    cwd: &cwd,
                    previous: Some((
                        "pi-big",
                        vec![
                            CapturedMessage {
                                role: "user".into(),
                                text: "orig".into(),
                            },
                            CapturedMessage {
                                role: "assistant".into(),
                                text: big,
                            },
                        ],
                    )),
                    thinking_level: Some("high"),
                },
                cx()?,
            )
            .await
        }
    });
    let r0 = io.write(0).await?;
    io.emit(pi_state_response(
        &r0["id"],
        "pi-big",
        "anthropic",
        "claude-sonnet",
        "low",
    ))?;
    let r1 = io.write(1).await?;
    io.emit(pi_commands_response(&r1["id"], "se-guard-r"))?;
    let r2 = io.write(2).await?;
    assert_eq!(r2["type"], "get_messages");
    io.emit(json!({"id": r2["id"], "type": "response", "command": "get_messages", "success": true, "data": {
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "orig"}]},
            {"role": "assistant", "content": [{"type": "text", "text": big_reply}]}
        ]
    }}))?;
    let r3 = io.write(3).await?;
    assert_eq!(r3["type"], "set_thinking_level");
    io.emit(json!({"id": r3["id"], "type": "response", "command": "set_thinking_level", "success": true}))?;
    let r4 = io.write(4).await?;
    assert_eq!(r4["type"], "get_state");
    // Simulate provider ignoring set_thinking_level (still reports "low") -> must fail closed!
    io.emit(pi_state_response(
        &r4["id"],
        "pi-big",
        "anthropic",
        "claude-sonnet",
        "low",
    ))?;
    let Err(err) = open.await? else {
        return Err("unapplied thinking level must fail closed".into());
    };
    assert!(
        err.body
            .message()
            .contains("did not apply requested thinking level")
    );
    s.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_terminal_error_after_partial_text_fails_session() -> Check {
    let (_guard, cwd) = temp_workspace("partial-err")?;
    let policy = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::NonInteractive,
    });
    let (io, session) = open_session(
        policy,
        WorkspaceAccess::ReadWrite,
        cwd,
        "se.tool_permission/v1:pe",
        "se-guard-pe",
        "pi-pe",
    )
    .await?;
    let p = tokio::spawn({
        let s = session.clone();
        async move { s.prompt("kp".into(), "work".into(), cx()?).await }
    });
    let r = io.write(2).await?;
    io.emit(json!({"id": r["id"], "type": "response", "command": "prompt", "success": true, "data": {"disposition": "started"}}))?;
    let _ = p.await??;
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "partial answer"}], "stopReason": "toolUse"}}))?;
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [], "stopReason": "error", "errorMessage": "rate limit exceeded"}}))?;
    io.emit(json!({"type": "agent_settled", "aborted": false}))?;
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while session.observe()?.failure.is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })
    .await??;
    let obs = session.observe()?;
    assert!(
        obs.completed.is_empty(),
        "terminal error must not seal a completed turn"
    );
    assert!(
        obs.failure
            .as_ref()
            .is_some_and(|f| f.message().contains("rate limit exceeded")),
        "expected terminal error"
    );
    session.close(cx()?).await?;
    Ok(())
}

#[test]
fn pi_rpc_extension_plan_validation_and_config_rules() -> Check {
    assert!(validate_session_id("01a2844f-38e3_7038").is_ok());
    assert!(validate_session_id("../evil").is_err());
    assert_eq!(normalize_thinking_level("HIGH")?, "high");
    assert!(normalize_thinking_level("turbo").is_err());

    let cfg: ConfigFile = toml::from_str(
        "version = 1\n[harnesses.pi]\ndriver = \"pi-rpc\"\ncommand = \"node\"\narguments = [\"--mode\", \"rpc\"]\n[harnesses.pi.permissions.default]\nmode = \"default\"\n",
    )?;
    assert!(cfg.validate().is_err());

    let home = std::env::temp_dir().join("se-pi-plan-test");
    let req = HarnessRequest {
        permissions: LaunchPermissions {
            preset: Preset::Locked,
            network: false,
            approval: ApprovalMode::NonInteractive,
        },
        identity: SessionIdentity {
            project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            agent: AgentId::from_parts(1_700_000_000_000, [2; 10])?,
            session: SessionId::from_parts(1_700_000_000_000, [3; 10])?,
        },
        executable: NativePath::from_local(PathBuf::from("/usr/bin/node"))?,
        cwd: NativePath::from_local(home.clone())?,
        profile: se_store::Profile {
            provider: Provider::Acp.into(),
            named_profile: "locked".into(),
            harness: Some("pi".into()),
            permission: se_store::PermissionProfile::ReadOnly,
            external: false,
            model: None,
            effort: Some("high".into()),
            provider_settings: Default::default(),
        },
        policy: se_proc::LaunchPolicy {
            containment: se_proc::ContainmentRequirement::BestAvailable,
            writes: se_proc::WritePolicy::ReadOnly {
                scratch: home.clone(),
            },
            network: se_proc::NetworkPolicy::Allow,
            hardening: se_proc::OptionalHardening::Off,
        },
        mode: se_proc::LaunchMode::Headless,
        resume: Read::Absent {
            checked: "none".into(),
        },
        transcript_roots: Vec::new(),
        replay: None,
        initial_input: Body::new("hello".to_owned())?,
        launch_credential: Secret::new(b"sec1.test-launch-pin".to_vec())?,
        mcp_bearer: Secret::new(b"sels-test-bearer".to_vec())?,
        key: IdempotencyKey::new("k1")?,
        sign_in: None,
        project_instructions: None,
    };
    let resolved = ResolvedProfile {
        name: "locked".into(),
        preset: Preset::Locked,
        sandbox: EffectiveSandbox::ReadOnly,
        approval: Approval::OnRequest,
        network: false,
        bypass: false,
    };
    let plan = guard_extension_plan(&home, &PathBuf::from("/usr/bin/se"), 4321, &req, &resolved)?;
    let js = std::str::from_utf8(plan.ephemeral_files[0].contents.expose())?;
    assert!(js.contains("pi.registerMcpServer(\"stateengine\""));
    assert!(js.contains("Bearer sels-test-bearer"));
    assert!(!js.contains("sec1.test-launch-pin"));
    assert!(js.contains("const READ_ONLY = true;"));
    assert!(js.contains(&guard_tag(&req.launch_credential)));
    assert!(js.contains(&guard_command(&req.launch_credential)));

    let mut args = Vec::new();
    append_invocation_args(&mut args, &home, &req, Some("high"))?;
    let strs: Vec<String> = args
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(strs.windows(2).any(|w| w == ["-e", "builtin:mcp"]));
    assert!(strs.windows(2).any(|w| w == ["--thinking", "high"]));
    Ok(())
}
