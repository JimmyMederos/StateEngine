//! Protocol, containment, replay, and failure-boundary tests for native Pi RPC.
#![cfg(feature = "listener")]

#[path = "support/pi_rpc_fake_io.rs"]
mod pi_rpc_fake_io;

use pi_rpc_fake_io::{
    Check, cmds_resp, cx, emit_confirm, open_pi, retain_pi, retain_pi_policy, start_prompt,
    state_resp, temp_workspace, wait_until_cond,
};
use se_config::config_policy::{ApprovalMode, LaunchPermissions, Preset};
use se_harness::{
    CallContext,
    acp::{CapturedMessage, PermissionPolicy},
    harness::binding::ApprovalDecision,
    pi_rpc::OpenRequest,
};
use se_types::Generation;
use serde_json::json;
use std::{path::PathBuf, time::Duration};

#[tokio::test]
async fn pi_rpc_open_transcript_path_workspace_approval_and_finish_input() -> Check {
    let (_g, cwd, sessions) = temp_workspace("basic")?;
    let inside = PathBuf::from(&cwd).join("src.rs");
    let outside = std::env::temp_dir().join("outside-pi-proto.txt");
    let session_file = sessions.join("2026-12-17_pi-sess-1.jsonl");
    std::fs::write(&session_file, "")?;
    let sf = session_file.display().to_string();
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:test",
        "se-guard-test",
        "pi-sess-1",
        Some(&sf),
    )
    .await?;

    let recorded = session
        .observe()?
        .transcript_path
        .ok_or("missing transcript_path")?
        .to_local()?;
    assert_eq!(recorded, std::fs::canonicalize(&session_file)?);

    let req_id = start_prompt(&io, &session, 2, "k1", "edit files").await?;

    // Inside workspace with leading `@` auto-approves.
    emit_confirm(
        &io,
        "se-pi-guard:test",
        "ui-in",
        "edit",
        "c1",
        json!({"path": format!("@{}", inside.display())}),
    )?;
    let w3 = io.write(3).await?;
    assert_eq!(w3["id"], "ui-in");
    assert_eq!(w3["confirmed"], true);

    // Outside workspace pauses for Owner approval.
    emit_confirm(
        &io,
        "se-pi-guard:test",
        "ui-out",
        "write",
        "c2",
        json!({"path": outside.display().to_string(), "content": "x"}),
    )?;
    wait_until_cond(|| Ok(!session.pending_approvals()?.is_empty())).await?;
    let pending = session.pending_approvals()?;
    assert!(pending[0].summary.contains("outside-pi-proto.txt"));

    // Expired call bound (completed_bytes = 0) preserves pending approval for retry.
    let zero_cx = CallContext::new(Generation::new(1)?, Duration::ZERO);
    assert!(
        session
            .resolve_approval(
                &pending[0].harness_request_id,
                ApprovalDecision::Approve,
                None,
                zero_cx
            )
            .await
            .is_err()
    );
    assert_eq!(session.pending_approvals()?.len(), 1);

    session
        .resolve_approval(
            &pending[0].harness_request_id,
            ApprovalDecision::Approve,
            Some("ok"),
            cx()?,
        )
        .await?;
    let w4 = io.write(4).await?;
    assert_eq!(w4["id"], "ui-out");
    assert_eq!(w4["confirmed"], true);

    io.emit(json!({"type": "message_update", "message": {"usage": {"input": 100, "cacheRead": 50}}, "assistantMessageEvent": {"type": "text_delta", "delta": "done"}}))?;
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "done"}], "stopReason": "stop"}}))?;
    io.emit(json!({"type": "agent_settled", "aborted": false}))?;
    wait_until_cond(|| Ok(!session.observe()?.completed.is_empty())).await?;
    assert_eq!(session.completed(req_id)?.messages[0].text, "done");
    assert!(session.context()?.is_some());
    session.acknowledge(req_id)?;

    session.finish_input(cx()?).await?;
    assert!(io.is_finished());
    io.eof();
    session.drain_stream(&cx()?).await?;
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_at_prefix_tilde_file_url_and_cancel_audit() -> Check {
    let (_g, cwd, sessions) = temp_workspace("atpath")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:at",
        "se-guard-at",
        "pi-at",
        None,
    )
    .await?;
    start_prompt(&io, &session, 2, "k1", "check paths").await?;

    for (idx, bad) in [
        "@/etc/passwd",
        "@~/.bashrc",
        "@../escape.txt",
        "file:///etc/passwd",
        "@file:///etc/shadow",
    ]
    .iter()
    .enumerate()
    {
        emit_confirm(
            &io,
            "se-pi-guard:at",
            &format!("ui-bad-{idx}"),
            "write",
            &format!("c-{idx}"),
            json!({"path": bad, "content": "x"}),
        )?;
    }
    wait_until_cond(|| Ok(session.pending_approvals()?.len() == 5)).await?;
    assert!(
        session.pending_approvals()?[0]
            .summary
            .contains("/etc/passwd")
    );

    // Cancelling records refusal facts for every parked approval before sending abort.
    let cancel = tokio::spawn({
        let s = session.clone();
        async move { s.cancel(cx()?).await }
    });
    for i in 0..5 {
        let w = io.write(3 + i).await?;
        assert_eq!(w["type"], "extension_ui_response");
        assert_eq!(w["cancelled"], true);
    }
    let abort_w = io.write(8).await?;
    assert_eq!(abort_w["type"], "abort");
    io.emit(json!({"id": abort_w["id"], "type": "response", "command": "abort", "success": true}))?;
    cancel.await??;
    io.emit(json!({"type": "agent_settled", "aborted": true}))?;
    wait_until_cond(|| Ok(!session.observe()?.completed.is_empty())).await?;
    let req_id = session.observe()?.completed[0];
    assert_eq!(session.completed(req_id)?.refusals.len(), 5);
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_oversized_ignored_events_skipped_and_resume_limit_guides_recovery() -> Check {
    let (_g, cwd, sessions) = temp_workspace("oversized")?;
    let (io, session) = open_pi(&cwd, sessions.clone(), "t", "se-guard-ov", "pi-ov", None).await?;
    let req_id = start_prompt(&io, &session, 2, "k1", "read big image").await?;

    let huge = "X".repeat(1_250_000);
    // Real Pi wire order: `"type"` first + nested `content:[{"type":"text",...}]`.
    io.emit_raw(format!("{{\"type\":\"message_update\",\"message\":{{\"role\":\"assistant\",\"content\":[{{\"type\":\"text\",\"text\":\"{huge}\"}}]}}}}\n").into_bytes());
    io.emit_raw(format!("{{\"type\":\"tool_execution_end\",\"toolCallId\":\"t1\",\"toolName\":\"read\",\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{huge}\"}}]}}}}\n").into_bytes());
    io.emit_raw(format!("{{\"type\":\"message_end\",\"message\":{{\"role\":\"toolResult\",\"content\":[{{\"type\":\"image\",\"data\":\"{huge}\"}}]}}}}\n").into_bytes());
    io.emit_raw(format!("{{\"type\":\"turn_end\",\"toolResults\":[{{\"content\":[{{\"type\":\"text\",\"text\":\"{huge}\"}}]}}]}}\n").into_bytes());
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "survived oversized events"}], "stopReason": "stop"}}))?;
    io.emit_raw(format!("{{\"type\":\"agent_end\",\"messages\":[{{\"role\":\"assistant\",\"content\":[{{\"type\":\"text\",\"text\":\"{huge}\"}}]}}]}}\n").into_bytes());
    io.emit(json!({"type": "agent_settled", "aborted": false}))?;
    wait_until_cond(|| Ok(!session.observe()?.completed.is_empty())).await?;
    assert_eq!(
        session.completed(req_id)?.messages[0].text,
        "survived oversized events"
    );
    session.close(cx()?).await?;

    // >16 MiB get_messages resume response surfaces actionable `--resume` recovery guidance.
    let (io2, s2) = retain_pi("t", "se-guard-ov2", sessions).await?;
    let open2 = tokio::spawn({
        let (s, cwd) = (s2.clone(), cwd.clone());
        async move {
            s.open(
                OpenRequest {
                    cwd: &cwd,
                    previous: Some((
                        "pi-huge",
                        vec![CapturedMessage {
                            role: "user".into(),
                            text: "hi".into(),
                        }],
                    )),
                    thinking_level: None,
                },
                cx()?,
            )
            .await
        }
    });
    let w0 = io2.write(0).await?;
    io2.emit(state_resp(
        &w0["id"],
        "pi-huge",
        None,
        "anthropic",
        "claude-sonnet",
        "medium",
    ))?;
    let w1 = io2.write(1).await?;
    io2.emit(cmds_resp(&w1["id"], "se-guard-ov2"))?;
    let w2 = io2.write(2).await?;
    let mut over16 = format!("{{\"id\":{},\"type\":\"response\",\"command\":\"get_messages\",\"success\":true,\"data\":\"", w2["id"]).into_bytes();
    over16.resize(16 * 1024 * 1024 + 128, b'a');
    over16.extend_from_slice(b"\"}\n");
    io2.emit_raw(over16);
    let Err(err) = open2.await? else {
        return Err("expected >16 MiB resume failure".into());
    };
    assert!(
        err.body.message().contains("omit --resume"),
        "got: {}",
        err.body.message()
    );
    s2.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_retried_error_recovers_and_terminal_error_preserves_partial_reply() -> Check {
    let (_g, cwd, sessions) = temp_workspace("retry")?;
    let (io, session) = open_pi(&cwd, sessions, "t", "se-guard-ret", "pi-ret", None).await?;

    // 1) Transient rate-limit error followed by successful retry completes cleanly.
    let req1 = start_prompt(&io, &session, 2, "k1", "retry me").await?;
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [], "stopReason": "error", "errorMessage": "429 rate limited"}}))?;
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "recovered answer"}], "stopReason": "stop"}}))?;
    io.emit(json!({"type": "agent_settled", "aborted": false}))?;
    wait_until_cond(|| Ok(!session.observe()?.completed.is_empty())).await?;
    assert_eq!(
        session.completed(req1)?.messages[0].text,
        "recovered answer"
    );
    assert!(session.observe()?.failure.is_none());
    session.acknowledge(req1)?;

    // 2) Unrecovered terminal error preserves user input + partial answer in interrupted_prefix.
    start_prompt(&io, &session, 3, "k2", "do failing work").await?;
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "partial answer"}], "stopReason": "toolUse"}}))?;
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [], "stopReason": "error", "errorMessage": "rate limit exceeded"}}))?;
    io.emit(json!({"type": "agent_settled", "aborted": false}))?;
    wait_until_cond(|| Ok(session.observe()?.failure.is_some())).await?;
    io.eof();
    session.drain_stream(&cx()?).await?;
    let (key, prefix) = session
        .interrupted_prefix()?
        .ok_or("missing interrupted_prefix")?;
    assert_eq!(key, "k2");
    assert_eq!(prefix["input"], "do failing work");
    assert_eq!(prefix["messages"][0]["text"], "partial answer");
    assert!(prefix["failure"].is_object());
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_pump_error_drains_and_partial_approval_write_marks_uncertain() -> Check {
    let (_g, cwd, sessions) = temp_workspace("pump-uncertain")?;

    // 1) Pump error followed by queued frames + EOF never deadlocks drain_stream or close.
    let (io1, s1) = open_pi(
        &cwd,
        sessions.clone(),
        "se-pi-guard:pd",
        "se-guard-pd",
        "pi-pd",
        None,
    )
    .await?;
    emit_confirm(
        &io1,
        "se-pi-guard:pd",
        "ui-orphan",
        "bash",
        "c0",
        json!({"command": "ls"}),
    )?;
    io1.emit(json!({"type": "thinking_level_changed", "level": "high"}))?;
    io1.emit(json!({"type": "agent_settled", "aborted": false}))?;
    io1.eof();
    s1.drain_stream(&cx()?).await?;
    assert!(s1.observe()?.failure.is_some());
    s1.close(cx()?).await?;

    // 2) Partial approval write marks response_uncertain and preserves turn in interrupted_prefix.
    let outside = std::env::temp_dir().join("outside-partial-pi.txt");
    let (io2, s2) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:pa",
        "se-guard-pa",
        "pi-pa",
        None,
    )
    .await?;
    start_prompt(&io2, &s2, 2, "k1", "write outside").await?;
    emit_confirm(
        &io2,
        "se-pi-guard:pa",
        "ui-partial",
        "write",
        "c1",
        json!({"path": outside.display().to_string(), "content": "x"}),
    )?;
    wait_until_cond(|| Ok(!s2.pending_approvals()?.is_empty())).await?;
    let req_id = s2.pending_approvals()?[0].harness_request_id.clone();
    io2.fail_next_write(4, "partial pipe write");
    assert!(
        s2.resolve_approval(&req_id, ApprovalDecision::Approve, None, cx()?)
            .await
            .is_err()
    );
    assert!(s2.observe()?.failure.is_some());
    assert!(s2.pending_approvals()?.is_empty());
    io2.eof();
    s2.drain_stream(&cx()?).await?;
    let (key, prefix) = s2
        .interrupted_prefix()?
        .ok_or("uncertain write must preserve turn")?;
    assert_eq!(key, "k1");
    assert_eq!(prefix["permissions"][0]["response_uncertain"], true);
    assert!(prefix["approvals"].as_array().is_some_and(Vec::is_empty));
    s2.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_resume_rejects_history_mismatch_and_escaped_session_file() -> Check {
    let (_g, cwd, sessions) = temp_workspace("resume-mm")?;
    let (io1, s1) = retain_pi("t", "se-guard-r1", sessions.clone()).await?;
    let open1 = tokio::spawn({
        let (s, cwd) = (s1.clone(), cwd.clone());
        async move {
            s.open(
                OpenRequest {
                    cwd: &cwd,
                    previous: Some((
                        "pi-mm",
                        vec![
                            CapturedMessage {
                                role: "user".into(),
                                text: "expected prompt".into(),
                            },
                            CapturedMessage {
                                role: "assistant".into(),
                                text: "expected reply".into(),
                            },
                        ],
                    )),
                    thinking_level: None,
                },
                cx()?,
            )
            .await
        }
    });
    let r0 = io1.write(0).await?;
    io1.emit(state_resp(
        &r0["id"],
        "pi-mm",
        None,
        "anthropic",
        "claude-sonnet",
        "medium",
    ))?;
    let r1 = io1.write(1).await?;
    io1.emit(cmds_resp(&r1["id"], "se-guard-r1"))?;
    let r2 = io1.write(2).await?;
    io1.emit(json!({"id": r2["id"], "type": "response", "command": "get_messages", "success": true, "data": {
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "expected prompt"}]},
            {"role": "assistant", "content": [{"type": "text", "text": "DIFFERENT reply"}]}
        ]
    }}))?;
    let Err(mm_err) = open1.await? else {
        return Err("expected mismatch failure".into());
    };
    assert!(mm_err.body.message().contains("does not match"));
    s1.close(cx()?).await?;

    let (io3, s3) = retain_pi("t", "se-guard-r3", sessions.clone()).await?;
    let open3 = tokio::spawn({
        let (s, cwd) = (s3.clone(), cwd.clone());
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
    let escaped_file = sessions.parent().ok_or("parent")?.join("escaped.jsonl");
    std::fs::write(&escaped_file, "")?;
    let escaped_str = escaped_file.display().to_string();
    let z0 = io3.write(0).await?;
    io3.emit(state_resp(
        &z0["id"],
        "pi-esc",
        Some(&escaped_str),
        "anthropic",
        "claude-sonnet",
        "medium",
    ))?;
    let Err(esc_err) = open3.await? else {
        return Err("expected outside sessionFile failure".into());
    };
    assert!(
        esc_err
            .body
            .message()
            .contains("outside StateEngine's session directory")
    );
    s3.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_large_replay_succeeds_and_thinking_drift_fails_closed() -> Check {
    let (_g, cwd, sessions) = temp_workspace("resume-big")?;
    let (io2, s2) = retain_pi("t", "se-guard-r2", sessions).await?;
    let big_reply = "A".repeat(1_200_000);
    let open2 = tokio::spawn({
        let (s, cwd, big) = (s2.clone(), cwd.clone(), big_reply.clone());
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
    let w0 = io2.write(0).await?;
    io2.emit(state_resp(
        &w0["id"],
        "pi-big",
        None,
        "anthropic",
        "claude-sonnet",
        "low",
    ))?;
    let w1 = io2.write(1).await?;
    io2.emit(cmds_resp(&w1["id"], "se-guard-r2"))?;
    let w2 = io2.write(2).await?;
    io2.emit(json!({"id": w2["id"], "type": "response", "command": "get_messages", "success": true, "data": {
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "orig"}]},
            {"role": "assistant", "content": [{"type": "text", "text": big_reply}]}
        ]
    }}))?;
    let w3 = io2.write(3).await?;
    io2.emit(json!({"id": w3["id"], "type": "response", "command": "set_thinking_level", "success": true}))?;
    let w4 = io2.write(4).await?;
    io2.emit(state_resp(
        &w4["id"],
        "pi-big",
        None,
        "anthropic",
        "claude-sonnet",
        "low",
    ))?;
    let Err(drift_err) = open2.await? else {
        return Err("expected thinking drift failure".into());
    };
    assert!(
        drift_err
            .body
            .message()
            .contains("did not apply requested thinking level")
    );
    s2.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_missing_guard_witness_and_unknown_model_fail_closed() -> Check {
    let (_g, cwd, sessions) = temp_workspace("failopen")?;
    let (io1, s1) = retain_pi("t", "se-guard-1", sessions.clone()).await?;
    let open1 = tokio::spawn({
        let (s, cwd) = (s1.clone(), cwd.clone());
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
    let r0 = io1.write(0).await?;
    io1.emit(state_resp(
        &r0["id"],
        "pi-unauth",
        None,
        "unknown",
        "unknown",
        "off",
    ))?;
    let Err(e1) = open1.await? else {
        return Err("expected unknown model failure".into());
    };
    assert!(e1.body.message().contains("no configured provider"));
    s1.close(cx()?).await?;

    let (io2, s2) = retain_pi("t", "se-guard-expected", sessions).await?;
    let open2 = tokio::spawn({
        let (s, cwd) = (s2.clone(), cwd.clone());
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
    let w0 = io2.write(0).await?;
    io2.emit(state_resp(
        &w0["id"],
        "pi-noguard",
        None,
        "anthropic",
        "claude-sonnet",
        "medium",
    ))?;
    let w1 = io2.write(1).await?;
    io2.emit(json!({"id": w1["id"], "type": "response", "command": "get_commands", "success": true, "data": {"commands": []}}))?;
    let Err(e2) = open2.await? else {
        return Err("expected missing guard failure".into());
    };
    assert!(
        e2.body
            .message()
            .contains("did not register StateEngine's permission guard")
    );
    s2.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_decoy_mcp_pauses_and_failed_cancel_retries() -> Check {
    let (_g, cwd, sessions) = temp_workspace("decoy-cancel")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:dc",
        "se-guard-dc",
        "pi-dc",
        None,
    )
    .await?;
    start_prompt(&io, &session, 2, "k1", "check mcp").await?;

    // Owned per-launch MCP server tool auto-approves.
    emit_confirm(
        &io,
        "se-pi-guard:dc",
        "ui-owned",
        "mcp__se_0123456789abcdef__stateengine_status",
        "m1",
        json!({}),
    )?;
    let w3 = io.write(3).await?;
    assert_eq!(w3["id"], "ui-owned");
    assert_eq!(w3["confirmed"], true);

    // Decoy static `mcp__stateengine__stateengine_status` MUST pause for Owner approval!
    emit_confirm(
        &io,
        "se-pi-guard:dc",
        "ui-decoy",
        "mcp__stateengine__stateengine_status",
        "m2",
        json!({}),
    )?;
    wait_until_cond(|| Ok(session.pending_approvals()?.len() == 1)).await?;

    // Failed abort during cancel resets `cancelling` so retry succeeds!
    let c1 = tokio::spawn({
        let s = session.clone();
        async move { s.cancel(cx()?).await }
    });
    let w4 = io.write(4).await?;
    assert_eq!(w4["id"], "ui-decoy");
    assert_eq!(w4["cancelled"], true);
    let w5 = io.write(5).await?;
    assert_eq!(w5["type"], "abort");
    io.emit(json!({"id": w5["id"], "type": "response", "command": "abort", "success": false, "error": "busy"}))?;
    assert!(c1.await?.is_err());

    let c2 = tokio::spawn({
        let s = session.clone();
        async move { s.cancel(cx()?).await }
    });
    let w6 = io.write(6).await?;
    assert_eq!(w6["type"], "abort");
    io.emit(json!({"id": w6["id"], "type": "response", "command": "abort", "success": true}))?;
    c2.await??;
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_full_allows_external_mcp_and_reader_failure_keeps_queued_reply() -> Check {
    let (_g, cwd, sessions) = temp_workspace("full-order")?;
    let full = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Full,
        network: false,
        approval: ApprovalMode::NonInteractive,
    });
    let (io, session) = retain_pi_policy(full, "se-pi-guard:fo", "se-guard-fo", sessions).await?;
    let open = tokio::spawn({
        let (s, cwd) = (session.clone(), cwd.clone());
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
    io.emit(state_resp(
        &r0["id"],
        "pi-fo",
        None,
        "anthropic",
        "claude-sonnet",
        "medium",
    ))?;
    let r1 = io.write(1).await?;
    io.emit(cmds_resp(&r1["id"], "se-guard-fo"))?;
    open.await??;

    start_prompt(&io, &session, 2, "k1", "call github mcp").await?;
    emit_confirm(
        &io,
        "se-pi-guard:fo",
        "ui-gh",
        "mcp__github__list_issues",
        "g1",
        json!({}),
    )?;
    let w3 = io.write(3).await?;
    assert_eq!(w3["id"], "ui-gh");
    assert_eq!(w3["confirmed"], true);

    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "queued before reader crash"}], "stopReason": "toolUse"}}))?;
    io.emit_raw(b"{not-valid-json\n".to_vec());
    io.eof();
    session.drain_stream(&cx()?).await?;
    let (key, prefix) = session
        .interrupted_prefix()?
        .ok_or("missing interrupted_prefix")?;
    assert_eq!(key, "k1");
    assert_eq!(prefix["messages"][0]["text"], "queued before reader crash");
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_unacked_prompt_crash_preserves_queued_reply() -> Check {
    let (_g, cwd, sessions) = temp_workspace("unacked-crash")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:test",
        "se-guard-test",
        "pi-sid",
        None,
    )
    .await?;
    let offer = tokio::spawn({
        let s = session.clone();
        async move { s.prompt("k-unacked".into(), "hello".into(), cx()?).await }
    });
    let req = io.write(2).await?;
    assert_eq!(req["type"], "prompt");
    // Emit assistant reply followed immediately by malformed JSON BEFORE prompt ack.
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "reply before unacked crash"}], "stopReason": "toolUse"}}))?;
    io.emit_raw(b"{broken-json\n".to_vec());
    io.eof();
    assert!(offer.await?.is_err());
    session.drain_stream(&cx()?).await?;
    let (key, prefix) = session
        .interrupted_prefix()?
        .ok_or("missing interrupted_prefix")?;
    assert_eq!(key, "k-unacked");
    assert_eq!(prefix["messages"][0]["text"], "reply before unacked crash");
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_fast_settlement_during_approval_write_commits_audit() -> Check {
    let (_g, cwd, sessions) = temp_workspace("fast-settle")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:test",
        "se-guard-test",
        "pi-sid",
        None,
    )
    .await?;
    let req_id = start_prompt(&io, &session, 2, "k-fast", "edit outside").await?;
    let outside = PathBuf::from(&cwd).join("../outside-fast.txt");
    emit_confirm(
        &io,
        "se-pi-guard:test",
        "ui-fast",
        "write",
        "c-fast",
        json!({"path": outside.to_string_lossy()}),
    )?;
    wait_until_cond(|| Ok(session.pending_approvals()?.len() == 1)).await?;

    // Pause FakeIo after delivering extension_ui_response so Pi can emit agent_settled
    // before resolve_approval regains control.
    let gate = io.hold_next_write();
    let resolve = tokio::spawn({
        let s = session.clone();
        async move {
            s.resolve_approval("1", ApprovalDecision::Approve, Some("fast pi"), cx()?)
                .await
        }
    });
    let w3 = io.write(3).await?;
    assert_eq!(w3["id"], "ui-fast");
    assert_eq!(w3["confirmed"], true);

    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "done fast"}], "stopReason": "stop"}}))?;
    io.emit(json!({"type": "agent_settled", "aborted": false}))?;
    wait_until_cond(|| Ok(session.completed(req_id).is_ok())).await?;
    let done = session.completed(req_id)?;
    assert_eq!(done.stop_reason, "end_turn");
    assert!(done.approvals.iter().any(|a| a.contains("fast pi")));

    gate.notify_one();
    resolve.await??;
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_admission_reserves_audit_capacity_so_cancel_never_strands_at_limit() -> Check {
    let (_g, cwd, sessions) = temp_workspace("cap-cancel")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:test",
        "se-guard-test",
        "pi-sid",
        None,
    )
    .await?;
    let req1 = start_prompt(&io, &session, 2, "k-cap", "fill turn").await?;
    // Fill 2,046 items (MAX_TURN_ITEMS = 2048), leaving room for exactly 2 pending approvals.
    for i in 0..2046 {
        io.emit(json!({
            "type": "tool_execution_start",
            "toolCallId": format!("tc-{i}"),
            "toolName": "read",
            "args": {}
        }))?;
    }
    let outside = PathBuf::from(&cwd).join("../outside-cap.txt");
    emit_confirm(
        &io,
        "se-pi-guard:test",
        "ui-cap-1",
        "write",
        "c1",
        json!({"path": outside.to_string_lossy()}),
    )?;
    emit_confirm(
        &io,
        "se-pi-guard:test",
        "ui-cap-2",
        "write",
        "c2",
        json!({"path": outside.to_string_lossy()}),
    )?;
    wait_until_cond(|| Ok(session.pending_approvals()?.len() == 2)).await?;

    // Both pending approvals already hold reserved AuditSlots, so cancel must deliver both
    // UI cancellations and the abort RPC cleanly without hitting the 2,048-item ceiling.
    let cancel = tokio::spawn({
        let s = session.clone();
        async move { s.cancel(cx()?).await }
    });
    let w3 = io.write(3).await?;
    assert_eq!(w3["cancelled"], true);
    let w4 = io.write(4).await?;
    assert_eq!(w4["cancelled"], true);
    let w5 = io.write(5).await?;
    assert_eq!(w5["type"], "abort");
    io.emit(json!({"type": "response", "id": w5["id"], "command": "abort", "success": true}))?;
    cancel.await??;

    io.emit(json!({"type": "agent_settled", "aborted": true}))?;
    wait_until_cond(|| Ok(session.completed(req1).is_ok())).await?;
    let done = session.completed(req1)?;
    assert_eq!(done.stop_reason, "cancelled");
    assert_eq!(done.refusals.len(), 2);
    session.acknowledge(req1)?;

    // Turn 2: once all 2,048 items are already consumed, admitting a new pending approval
    // must fail closed at admission instead of stranding an unresolvable approval.
    start_prompt(&io, &session, 6, "k-cap-overflow", "overflow turn").await?;
    for i in 0..2048 {
        io.emit(json!({
            "type": "tool_execution_start",
            "toolCallId": format!("tc2-{i}"),
            "toolName": "read",
            "args": {}
        }))?;
    }
    emit_confirm(
        &io,
        "se-pi-guard:test",
        "ui-cap-over",
        "write",
        "c-over",
        json!({"path": outside.to_string_lossy()}),
    )?;
    wait_until_cond(|| Ok(session.observe()?.failure.is_some())).await?;
    assert!(session.pending_approvals()?.is_empty());
    session.close(cx()?).await?;
    Ok(())
}
