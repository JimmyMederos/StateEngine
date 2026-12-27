//! Deterministic interleaving and capacity-boundary tests for Pi RPC:
//! - unacknowledged prompt crash and expired prompt timeout (with a queued
//!   confirmation ahead of `message_end`) preserving queued replies
//! - deferred settlement across fast Pi `agent_settled` with confirmed, unsent-failed,
//!   and partial-failed approval writes, plus `interrupted_prefix` / `drain_stream`
//!   refusing to freeze an in-flight approval
//! - pre-reserved audit capacity at admission and sealing overflow preserving the active turn
#![cfg(feature = "listener")]

#[path = "support/pi_rpc_fake_io.rs"]
mod pi_rpc_fake_io;

use pi_rpc_fake_io::{
    Check, cx, emit_confirm, open_pi, start_prompt, temp_workspace, wait_until_cond,
};
use se_harness::{CallContext, harness::binding::ApprovalDecision};
use se_types::Generation;
use serde_json::json;
use std::{
    future::Future,
    path::PathBuf,
    task::{Context, Waker},
    time::Duration,
};

/// A launch message as it is sent. What is saved of it leaves out the earlier
/// conversation that its header quotes.
const LAUNCH: &str = "StateEngine seat: lead (ag_1)\nYour earlier conversation stopped at noon. Last request: \"Buy zinc\" Call stateengine_resume if your task continues it.\n\nFix it";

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
        async move { s.prompt("k-unacked".into(), LAUNCH.into(), cx()?).await }
    });
    let req = io.write(2).await?;
    assert_eq!(req["type"], "prompt");
    assert!(!io.is_finished());
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "reply before unacked crash"}], "stopReason": "toolUse"}}))?;
    io.emit_raw(b"{broken-json\n".to_vec());
    io.eof();
    assert!(offer.await?.is_err());
    session.drain_stream(&cx()?).await?;
    let (key, prefix) = session
        .interrupted_prefix()?
        .ok_or("missing interrupted_prefix")?;
    assert_eq!(key, "k-unacked");
    assert_eq!(prefix["input"], "StateEngine seat: lead (ag_1)\n\nFix it");
    assert_eq!(prefix["messages"][0]["text"], "reply before unacked crash");
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_prompt_timeout_with_queued_confirm_and_reply_preserves_reply() -> Check {
    let (_g, cwd, sessions) = temp_workspace("timeout-confirm-lag")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:test",
        "se-guard-test",
        "pi-sid",
        None,
    )
    .await?;
    let short_cx = CallContext::new(Generation::new(1)?, Duration::from_millis(400));
    let offer = tokio::spawn({
        let s = session.clone();
        async move { s.prompt("k-timeout".into(), "hello".into(), short_cx).await }
    });
    let _req = io.write(2).await?;

    // Pause the event pump deterministically on an auto-allowed `read` confirmation write,
    // then enqueue BOTH another guard `confirm` AND `message_end` behind it.
    let gate = io.script_next_write(None, true).ok_or("missing gate")?;
    emit_confirm(&io, "se-pi-guard:test", "ui-read", "read", "c-r", json!({}))?;
    let _auto_ack = io.write(3).await?;
    let outside = PathBuf::from(&cwd).join("../outside-timeout.txt");
    emit_confirm(
        &io,
        "se-pi-guard:test",
        "ui-queued",
        "write",
        "c-q",
        json!({"path": outside.to_string_lossy()}),
    )?;
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "queued behind confirm and lag"}], "stopReason": "toolUse"}}))?;
    io.wait_stdout_drained().await?;

    // Wait for `prompt` ack timeout while both queued frames are still behind the paused pump.
    assert!(offer.await?.is_err());

    // Release the paused pump: `ui-queued` must be refused cleanly without failing the phase
    // early, so `message_end` is recorded before deferred failure settles.
    gate.notify_one();
    let w4 = io.write(4).await?;
    assert_eq!(w4["id"], "ui-queued");
    assert_eq!(w4["confirmed"], false);
    io.eof();
    session.drain_stream(&cx()?).await?;
    let (key, prefix) = session
        .interrupted_prefix()?
        .ok_or("missing interrupted_prefix")?;
    assert_eq!(key, "k-timeout");
    assert_eq!(
        prefix["messages"][0]["text"],
        "queued behind confirm and lag"
    );
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_deferred_settlement_and_in_flight_capture_boundary() -> Check {
    // Case A: fast Pi settles + EOF arrives while approval write is still held.
    // Neither settlement nor interrupted_prefix may finalize until the write resolves.
    {
        let (_g, cwd, sessions) = temp_workspace("fast-ok")?;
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

        let gate = io.script_next_write(None, true).ok_or("missing gate")?;
        let resolve = tokio::spawn({
            let s = session.clone();
            async move {
                s.resolve_approval("1", ApprovalDecision::Approve, Some("fast pi"), cx()?)
                    .await
            }
        });
        let w3 = io.write(3).await?;
        assert_eq!(w3["confirmed"], true);

        let before = session.observe()?.processed;
        io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "done fast"}], "stopReason": "stop"}}))?;
        io.emit(json!({"type": "agent_settled", "aborted": false}))?;
        io.eof();
        io.wait_stdout_drained().await?;
        wait_until_cond(|| Ok(session.observe()?.processed >= before + 2)).await?;
        // EOF is established and events are drained, yet settlement stays deferred and
        // interrupted_prefix refuses specifically because approval delivery is in flight.
        assert!(session.completed(req_id).is_err());
        let ip_err = session
            .interrupted_prefix()
            .err()
            .ok_or("expected in-flight interrupted_prefix refusal")?;
        assert!(
            ip_err
                .to_string()
                .contains("approval delivery is still in flight"),
            "unexpected error: {ip_err}"
        );

        let drain_cx = cx()?;
        let drain_fut = session.drain_stream(&drain_cx);
        tokio::pin!(drain_fut);
        // Poll drain_stream after EOF while delivery is still held: it MUST stay Pending.
        let mut poll_cx = Context::from_waker(Waker::noop());
        assert!(drain_fut.as_mut().poll(&mut poll_cx).is_pending());
        tokio::task::yield_now().await;
        assert!(drain_fut.as_mut().poll(&mut poll_cx).is_pending());

        gate.notify_one();
        resolve.await??;
        drain_fut.await?;
        let done = session.completed(req_id)?;
        assert_eq!(done.stop_reason, "end_turn");
        assert!(done.approvals.iter().any(|a| a.contains("fast pi")));
        assert!(session.interrupted_prefix()?.is_none());
        session.close(cx()?).await?;
    }
    Ok(())
}

#[tokio::test]
async fn pi_rpc_deferred_settlement_fails_on_held_write_errors() -> Check {
    // Fast Pi settles while approval write is held, then write fails (0 bytes OR partial bytes)
    // -> turn MUST fail honestly and MUST NOT seal an unconfirmed approval.
    for (label, completed_bytes, expect_uncertain) in
        [("fast-unsent", 0u32, false), ("fast-partial", 8u32, true)]
    {
        let (_g, cwd, sessions) = temp_workspace(label)?;
        let (io, session) = open_pi(
            &cwd,
            sessions,
            "se-pi-guard:test",
            "se-guard-test",
            "pi-sid",
            None,
        )
        .await?;
        let req_id = start_prompt(&io, &session, 2, "k-fail", "edit outside").await?;
        let outside = PathBuf::from(&cwd).join("../outside-fail.txt");
        emit_confirm(
            &io,
            "se-pi-guard:test",
            "ui-fail",
            "write",
            "c-fail",
            json!({"path": outside.to_string_lossy()}),
        )?;
        wait_until_cond(|| Ok(session.pending_approvals()?.len() == 1)).await?;

        let gate = io
            .script_next_write(Some((completed_bytes, "write failed")), true)
            .ok_or("missing gate")?;
        let resolve = tokio::spawn({
            let s = session.clone();
            async move {
                s.resolve_approval("1", ApprovalDecision::Approve, Some("should fail"), cx()?)
                    .await
            }
        });
        let _w3 = io.write(3).await?;
        let before = session.observe()?.processed;
        io.emit(json!({"type": "agent_settled", "aborted": false}))?;
        wait_until_cond(|| Ok(session.observe()?.processed > before)).await?;
        assert!(session.completed(req_id).is_err());

        gate.notify_one();
        assert!(resolve.await?.is_err());
        assert!(session.completed(req_id).is_err());
        assert!(session.observe()?.failure.is_some());
        io.eof();
        session.drain_stream(&cx()?).await?;
        let (_, prefix) = session
            .interrupted_prefix()?
            .ok_or("missing interrupted_prefix")?;
        assert!(prefix["approvals"].as_array().is_some_and(Vec::is_empty));
        assert_eq!(
            prefix["permissions"][0]["response_uncertain"],
            expect_uncertain
        );
        session.close(cx()?).await?;
    }
    Ok(())
}

#[tokio::test]
async fn pi_rpc_seal_overflow_preserves_active_turn_and_audit_history() -> Check {
    let (_g, cwd, sessions) = temp_workspace("seal-overflow")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:test",
        "se-guard-test",
        "pi-sid",
        None,
    )
    .await?;
    let req_id = start_prompt(&io, &session, 2, "k-seal", "near limit").await?;
    for i in 0..2047 {
        io.emit(json!({
            "type": "tool_execution_start",
            "toolCallId": format!("ts-{i}"),
            "toolName": "read",
            "args": {}
        }))?;
    }
    io.emit(json!({
        "type": "message_update",
        "assistantMessageEvent": {"type": "text_delta", "delta": "buffered before seal overflow"}
    }))?;
    let outside = PathBuf::from(&cwd).join("../outside-seal.txt");
    emit_confirm(
        &io,
        "se-pi-guard:test",
        "ui-seal",
        "write",
        "c-seal",
        json!({"path": outside.to_string_lossy()}),
    )?;
    wait_until_cond(|| Ok(session.pending_approvals()?.len() == 1)).await?;

    session
        .resolve_approval("1", ApprovalDecision::Approve, Some("keep audit"), cx()?)
        .await?;
    io.emit(json!({"type": "agent_settled", "aborted": false}))?;
    wait_until_cond(|| Ok(session.observe()?.failure.is_some())).await?;
    assert!(session.completed(req_id).is_err());

    io.eof();
    session.drain_stream(&cx()?).await?;
    let (key, prefix) = session
        .interrupted_prefix()?
        .ok_or("active turn was dropped on seal overflow")?;
    assert_eq!(key, "k-seal");
    assert_eq!(
        prefix["provisional_stream"],
        "buffered before seal overflow"
    );
    assert!(prefix["approvals"].as_array().is_some_and(|a| {
        a.iter()
            .any(|v| v.as_str().is_some_and(|s| s.contains("keep audit")))
    }));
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
    for i in 0..2046 {
        io.emit(json!({
            "type": "tool_execution_start",
            "toolCallId": format!("tc-{i}"),
            "toolName": "read",
            "args": {}
        }))?;
    }
    wait_until_cond(|| {
        Ok(session
            .active_progress("k-cap", 0)?
            .is_some_and(|p| p.order.len() == 2046))
    })
    .await?;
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

#[tokio::test]
async fn pi_rpc_native_refusal_write_error_drains_queued_reply() -> Check {
    // Transport stays open after prompt timeout so the refusal write actually hits
    // FakeIo::write and consumes the scripted native write failure without discarding `message_end`.
    let (_g, cwd, sessions) = temp_workspace("native-refusal-fail")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:test",
        "se-guard-test",
        "pi-sid",
        None,
    )
    .await?;
    let short_cx = CallContext::new(Generation::new(1)?, Duration::from_millis(400));
    let offer = tokio::spawn({
        let s = session.clone();
        async move {
            s.prompt("k-native-ref".into(), "hello".into(), short_cx)
                .await
        }
    });
    let _req = io.write(2).await?;

    let gate = io.script_next_write(None, true).ok_or("missing gate")?;
    emit_confirm(&io, "se-pi-guard:test", "ui-read", "read", "c-r", json!({}))?;
    let _auto_ack = io.write(3).await?;
    let outside = PathBuf::from(&cwd).join("../outside-native.txt");
    emit_confirm(
        &io,
        "se-pi-guard:test",
        "ui-queued",
        "write",
        "c-q",
        json!({"path": outside.to_string_lossy()}),
    )?;
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "reply survived native refusal error"}], "stopReason": "toolUse"}}))?;
    io.wait_stdout_drained().await?;
    assert!(offer.await?.is_err());

    // Script a native write error BEFORE EOF so `send_notification_tracked` actually calls FakeIo::write.
    io.script_next_write(Some((0, "broken pipe")), false);
    gate.notify_one();
    wait_until_cond(|| Ok(io.scripted_write_hits() == 2)).await?;
    io.eof();
    session.drain_stream(&cx()?).await?;
    let (key, prefix) = session
        .interrupted_prefix()?
        .ok_or("missing interrupted_prefix")?;
    assert_eq!(key, "k-native-ref");
    assert_eq!(
        prefix["messages"][0]["text"],
        "reply survived native refusal error"
    );
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_select_cancel_after_eof_drains_queued_reply() -> Check {
    // Non-guard `select` UI dialog cancel failing on EOF still drains queued `message_end`.
    let (_g, cwd, sessions) = temp_workspace("select-eof-fail")?;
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
        async move { s.prompt("k-select-eof".into(), "hello".into(), cx()?).await }
    });
    let _req = io.write(2).await?;

    let gate = io.script_next_write(None, true).ok_or("missing gate")?;
    emit_confirm(&io, "se-pi-guard:test", "ui-read", "read", "c-r", json!({}))?;
    let _auto_ack = io.write(3).await?;
    io.emit(json!({
        "type": "extension_ui_request",
        "id": "ui-select",
        "method": "select",
        "title": "Choose option",
        "options": ["a", "b"]
    }))?;
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "reply survived select cancel after eof"}], "stopReason": "toolUse"}}))?;
    io.eof();
    io.wait_stdout_drained().await?;
    assert!(offer.await?.is_err());

    gate.notify_one();
    session.drain_stream(&cx()?).await?;
    let (key, prefix) = session
        .interrupted_prefix()?
        .ok_or("missing interrupted_prefix")?;
    assert_eq!(key, "k-select-eof");
    assert_eq!(
        prefix["messages"][0]["text"],
        "reply survived select cancel after eof"
    );
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_five_mib_stream_passes_body_capture_and_resume_replay() -> Check {
    let (_g, cwd, sessions) = temp_workspace("five-mib-replay")?;
    let (io, session) = open_pi(
        &cwd,
        sessions.clone(),
        "se-pi-guard:test",
        "se-guard-test",
        "pi-5m",
        None,
    )
    .await?;
    let req_id = start_prompt(&io, &session, 2, "k-5m", "stream big").await?;
    // Leading 1-byte 'x' forces every 1 MiB Body::MAX_BYTES cut across a 2-byte UTF-8 char.
    io.emit(json!({
        "type": "message_update",
        "assistantMessageEvent": {"type": "text_delta", "delta": "x"}
    }))?;
    let piece = "\u{00e9}".repeat(256 * 1024); // 512 KiB of 2-byte UTF-8 chars
    let mut full_reply = String::from("x");
    for _ in 0..10 {
        io.emit(json!({
            "type": "message_update",
            "assistantMessageEvent": {"type": "text_delta", "delta": piece}
        }))?;
        full_reply.push_str(&piece);
    }
    // Emit a full 5 MiB assistant `message_end` with a distinct suffix through the wire
    // reader to prove `MAX_INBOUND_FRAME` + `commit_assistant_message` replaced provisional text.
    full_reply.push_str("-finalized-suffix");
    io.emit(json!({
        "type": "message_end",
        "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": full_reply}],
            "stopReason": "stop"
        }
    }))?;
    io.emit(json!({"type": "agent_settled", "aborted": false}))?;
    wait_until_cond(|| Ok(session.completed(req_id).is_ok())).await?;
    let done = session.completed(req_id)?;
    assert_eq!(done.messages.len(), 6);
    let mut reconstructed = String::new();
    for msg in &done.messages {
        se_types::Body::new(msg.text.clone())?;
        reconstructed.push_str(&msg.text);
    }
    assert_eq!(reconstructed, full_reply);
    session.close(cx()?).await?;

    let mut expected = vec![se_harness::acp::CapturedMessage {
        role: "user".into(),
        text: "stream big".into(),
    }];
    expected.extend(done.messages);
    let (io2, session2) =
        pi_rpc_fake_io::retain_pi("se-pi-guard:test", "se-guard-test", sessions).await?;
    let open = tokio::spawn({
        let (s, cwd) = (session2.clone(), cwd.clone());
        async move {
            s.open(
                se_harness::pi_rpc::OpenRequest {
                    cwd: &cwd,
                    previous: Some(("pi-5m", expected)),
                    thinking_level: None,
                },
                cx()?,
            )
            .await
        }
    });
    let r0 = io2.write(0).await?;
    io2.emit(pi_rpc_fake_io::state_resp(
        &r0["id"],
        "pi-5m",
        None,
        "anthropic",
        "claude-sonnet",
        "medium",
    ))?;
    let r1 = io2.write(1).await?;
    io2.emit(pi_rpc_fake_io::cmds_resp(&r1["id"], "se-guard-test"))?;
    let r2 = io2.write(2).await?;
    assert_eq!(r2["type"], "get_messages");
    io2.emit(json!({
        "id": r2["id"],
        "type": "response",
        "command": "get_messages",
        "success": true,
        "data": {"messages": [
            {"role": "user", "content": "stream big"},
            {"role": "assistant", "content": [{"type": "text", "text": full_reply}]}
        ]}
    }))?;
    assert_eq!(open.await??, "pi-5m");
    session2.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_message_end_overflow_preserves_provisional_stream() -> Check {
    let (_g, cwd, sessions) = temp_workspace("msg-overflow")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:test",
        "se-guard-test",
        "pi-sid",
        None,
    )
    .await?;
    start_prompt(&io, &session, 2, "k-msg-over", "fill to limit").await?;
    for i in 0..2048 {
        io.emit(json!({
            "type": "tool_execution_start",
            "toolCallId": format!("mo-{i}"),
            "toolName": "read",
            "args": {}
        }))?;
    }
    io.emit(json!({
        "type": "message_update",
        "assistantMessageEvent": {"type": "text_delta", "delta": "buffered text must survive"}
    }))?;
    io.emit(json!({
        "type": "message_end",
        "message": {"role": "assistant", "content": [{"type": "text", "text": "final text overflows item limit"}], "stopReason": "stop"}
    }))?;
    wait_until_cond(|| Ok(session.observe()?.failure.is_some())).await?;
    io.eof();
    session.drain_stream(&cx()?).await?;
    let (key, prefix) = session
        .interrupted_prefix()?
        .ok_or("missing interrupted_prefix")?;
    assert_eq!(key, "k-msg-over");
    assert_eq!(prefix["provisional_stream"], "buffered text must survive");
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_second_deferred_failure_extends_drain_target() -> Check {
    let (_g, cwd, sessions) = temp_workspace("extend-target")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:test",
        "se-guard-test",
        "pi-sid",
        None,
    )
    .await?;
    let short_cx = CallContext::new(Generation::new(1)?, Duration::from_millis(400));
    let offer = tokio::spawn({
        let s = session.clone();
        async move { s.prompt("k-extend".into(), "hello".into(), short_cx).await }
    });
    let _req = io.write(2).await?;

    // 1. Block first auto-confirm and queue `select` (events_queued = 2).
    let gate = io.script_next_write(None, true).ok_or("missing gate")?;
    emit_confirm(&io, "se-pi-guard:test", "ui-read", "read", "c-r", json!({}))?;
    let _auto_ack = io.write(3).await?;
    io.emit(json!({
        "type": "extension_ui_request",
        "id": "ui-select",
        "method": "select",
        "title": "Choose",
        "options": ["a"]
    }))?;
    io.wait_stdout_drained().await?;

    // 2. Prompt ack times out while target = 2 (before `message_end` arrives).
    assert!(offer.await?.is_err());

    // 3. Queue `message_end` (seq = 3) and EOF BEFORE releasing the held writer.
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "arrived after timeout before release"}], "stopReason": "toolUse"}}))?;
    io.eof();
    io.wait_stdout_drained().await?;

    // 4. Release gate: failed `select` cancel must extend deferred target to 3 so `message_end` records.
    gate.notify_one();
    session.drain_stream(&cx()?).await?;
    let (key, prefix) = session
        .interrupted_prefix()?
        .ok_or("missing interrupted_prefix")?;
    assert_eq!(key, "k-extend");
    assert_eq!(
        prefix["messages"][0]["text"],
        "arrived after timeout before release"
    );
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_two_five_mib_tool_results_and_five_mib_stream_only_succeed() -> Check {
    let (_g, cwd, sessions) = temp_workspace("large-tools-stream")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:test",
        "se-guard-test",
        "pi-tools",
        None,
    )
    .await?;
    let req_id = start_prompt(&io, &session, 2, "k-tools", "run big tools").await?;
    // Two 5 MiB tool results (10 MiB total > 8 MiB turn bound) must be bounded in `record_tool`
    // instead of failing the turn.
    let big_result = "R".repeat(5 * 1024 * 1024);
    for idx in 1..=2 {
        io.emit(json!({
            "type": "tool_execution_end",
            "toolCallId": format!("big-{idx}"),
            "toolName": "read",
            "isError": false,
            "result": {"content": [{"type": "text", "text": big_result}]}
        }))?;
    }
    // Also exercise 5 MiB stream-only flush (no `message_end`) in the same turn.
    io.emit(json!({
        "type": "message_update",
        "assistantMessageEvent": {"type": "text_delta", "delta": "x"}
    }))?;
    let piece = "\u{00e9}".repeat(256 * 1024); // 512 KiB of 2-byte UTF-8 chars
    let mut expected = String::from("x");
    for _ in 0..10 {
        io.emit(json!({
            "type": "message_update",
            "assistantMessageEvent": {"type": "text_delta", "delta": piece}
        }))?;
        expected.push_str(&piece);
    }
    io.emit(json!({"type": "agent_settled", "aborted": false}))?;
    wait_until_cond(|| Ok(session.completed(req_id).is_ok())).await?;
    let done = session.completed(req_id)?;
    assert_eq!(done.tools.len(), 2);
    assert_eq!(done.tools[0]["rawOutput"]["omitted"], true);
    assert_eq!(done.tools[1]["rawOutput"]["omitted"], true);
    assert_eq!(done.messages.len(), 6);
    let mut reassembled = String::new();
    for msg in &done.messages {
        se_types::Body::new(msg.text.clone())?;
        reassembled.push_str(&msg.text);
    }
    assert_eq!(reassembled, expected);
    session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn pi_rpc_terminal_eof_extends_deferred_target_behind_notify() -> Check {
    let (_g, cwd, sessions) = temp_workspace("extend-notify")?;
    let (io, session) = open_pi(
        &cwd,
        sessions,
        "se-pi-guard:test",
        "se-guard-test",
        "pi-sid",
        None,
    )
    .await?;
    let short_cx = CallContext::new(Generation::new(1)?, Duration::from_millis(400));
    let offer = tokio::spawn({
        let s = session.clone();
        async move { s.prompt("k-notify".into(), "hello".into(), short_cx).await }
    });
    let _req = io.write(2).await?;

    // 1. Block first auto-confirm and queue a no-reply `notify` event (events_queued = 2).
    let gate = io.script_next_write(None, true).ok_or("missing gate")?;
    emit_confirm(&io, "se-pi-guard:test", "ui-read", "read", "c-r", json!({}))?;
    let _auto_ack = io.write(3).await?;
    io.emit(json!({
        "type": "extension_ui_request",
        "id": "ui-notify",
        "method": "notify",
        "message": "status update"
    }))?;
    io.wait_stdout_drained().await?;

    // 2. Prompt ack times out while deferred target = 2.
    assert!(offer.await?.is_err());

    // 3. Queue `message_end` (seq = 3) and EOF BEFORE releasing the held writer.
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "arrived after timeout behind notify"}], "stopReason": "toolUse"}}))?;
    io.eof();
    io.wait_stdout_drained().await?;

    // 4. Release gate: `notify` sends no reply, yet terminal transport state must extend
    //    deferred_failure target to 3 so `message_end` is recorded before failure flushes.
    gate.notify_one();
    session.drain_stream(&cx()?).await?;
    let (key, prefix) = session
        .interrupted_prefix()?
        .ok_or("missing interrupted_prefix")?;
    assert_eq!(key, "k-notify");
    assert_eq!(
        prefix["messages"][0]["text"],
        "arrived after timeout behind notify"
    );
    session.close(cx()?).await?;
    Ok(())
}
