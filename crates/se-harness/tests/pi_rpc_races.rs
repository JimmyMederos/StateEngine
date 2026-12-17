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
use std::{path::PathBuf, time::Duration};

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
    let short_cx = CallContext::new(Generation::new(1)?, Duration::from_millis(120));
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
        wait_until_cond(|| Ok(session.observe()?.processed >= before + 2)).await?;
        // Settlement is deferred AND interrupted_prefix refuses to snapshot an in-flight approval.
        assert!(session.completed(req_id).is_err());
        assert!(session.interrupted_prefix().is_err());

        let drain = tokio::spawn({
            let s = session.clone();
            async move { s.drain_stream(&cx()?).await }
        });
        gate.notify_one();
        resolve.await??;
        drain.await??;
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
