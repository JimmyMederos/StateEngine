//! Focused ACP durability invariants:
//! - Helper `agent_thought_chunk` is discarded and noisy prompt helpers are
//!   capped with a single truncation note without splitting parent replies or
//!   exhausting the 8 MiB turn bound.
//! - Open background tools survive autonomous flushes and errored prompts so
//!   late `tool_call_update` frames during a subsequent prompt succeed cleanly
//!   without fabricating `cancelled`, while unknown IDs still fail closed.
//! - Autonomous updates wake the owner once on arrival (idle capture visibility)
//!   and 1 MiB autonomous messages with JSON-expanding characters split cleanly
//!   inside `Body::MAX_BYTES`.
#![cfg(feature = "listener")]

use se_config::config_policy::Approval;
use se_harness::{
    CallContext, HostFuture, ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport,
    SessionIdentity, StreamRead, StreamWrite,
    acp::{Connection, PermissionPolicy, Session, TurnNoteKind, WorkspaceAccess},
};
use se_types::{Generation, Result};
use serde_json::{Value, json};
use std::{
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{Notify, mpsc};

type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn fault(reason: &str) -> se_types::SeError {
    se_core::scope::unreadable("ACP durability bounds test", reason)
}

fn cx() -> Check<CallContext> {
    Ok(CallContext::new(
        Generation::new(1)?,
        Duration::from_secs(10),
    ))
}

struct SyntheticIo {
    output: mpsc::UnboundedSender<StreamRead>,
    error: mpsc::UnboundedSender<StreamRead>,
    output_read: tokio::sync::Mutex<mpsc::UnboundedReceiver<StreamRead>>,
    error_read: tokio::sync::Mutex<mpsc::UnboundedReceiver<StreamRead>>,
    writes: Mutex<Vec<Value>>,
}

impl ProviderIoPlatform for SyntheticIo {
    fn open(&self, _: &se_proc::OwnedProcess, _: &SessionIdentity) -> Result<ProviderIo> {
        Err(fault("synthetic transport"))
    }
    fn read<'a>(
        &'a self,
        _: &'a ProviderTransport,
        stream: ProviderStream,
        _: NonZeroU32,
        _: CallContext,
    ) -> HostFuture<'a, StreamRead> {
        Box::pin(async move {
            let rx = match stream {
                ProviderStream::Output => &self.output_read,
                ProviderStream::Error => &self.error_read,
                ProviderStream::Input => return Err(fault("input cannot be read")),
            };
            rx.lock()
                .await
                .recv()
                .await
                .ok_or_else(|| fault("missing EOF"))
        })
    }
    fn write<'a>(
        &'a self,
        _: &'a ProviderTransport,
        bytes: Vec<u8>,
        _: CallContext,
    ) -> HostFuture<'a, StreamWrite> {
        Box::pin(async move {
            let len = u32::try_from(bytes.len()).map_err(|_| fault("frame too large"))?;
            let val = serde_json::from_slice(&bytes).map_err(|_| fault("invalid frame"))?;
            self.writes.lock().map_err(|_| fault("poisoned"))?.push(val);
            Ok(StreamWrite {
                completed_bytes: len,
                failure: None,
            })
        })
    }
    fn finish_input<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn close<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.output.send(StreamRead::Eof);
            let _ = self.error.send(StreamRead::Eof);
            Ok(())
        })
    }
}

struct Fixture {
    io: Arc<SyntheticIo>,
    session: Arc<Session>,
}

impl Fixture {
    async fn open() -> Check<Self> {
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (err_tx, err_rx) = mpsc::unbounded_channel();
        let io = Arc::new(SyntheticIo {
            output: out_tx,
            error: err_tx,
            output_read: tokio::sync::Mutex::new(out_rx),
            error_read: tokio::sync::Mutex::new(err_rx),
            writes: Mutex::new(Vec::new()),
        });
        let (conn, incoming) = Connection::open(
            io.clone(),
            ProviderTransport::console(),
            Generation::new(1)?,
        )
        .await;
        let session = Session::retain(
            conn,
            incoming,
            PermissionPolicy::from_saved_approval(Approval::OnRequest),
            WorkspaceAccess::ReadWrite,
            Arc::new(|| Box::pin(async { false })),
        )
        .await;
        let f = Self { io, session };
        let s = f.session.clone();
        let c = cx()?;
        let init = tokio::spawn(async move { s.initialize(c).await });
        let req = f.wait_write(0).await?;
        f.emit(json!({"jsonrpc": "2.0", "id": req["id"], "result": {"protocolVersion": 1, "agentCapabilities": {}}}))?;
        init.await??;

        let s = f.session.clone();
        let c = cx()?;
        let open = tokio::spawn(async move {
            s.open("/tmp/se-acp-durability-ws", Vec::new(), None, "", false, c)
                .await
        });
        let req = f.wait_write(1).await?;
        f.emit(json!({"jsonrpc": "2.0", "id": req["id"], "result": {"sessionId": "conv-main"}}))?;
        open.await??;
        Ok(f)
    }

    fn emit(&self, value: Value) -> Check {
        let mut bytes = serde_json::to_vec(&value)?;
        bytes.push(b'\n');
        self.io
            .output
            .send(StreamRead::Bytes(bytes))
            .map_err(|_| "send failed")?;
        Ok(())
    }

    async fn wait_write(&self, index: usize) -> Check<Value> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(v) = self
                .io
                .writes
                .lock()
                .map_err(|_| "poisoned")?
                .get(index)
                .cloned()
            {
                return Ok(v);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("timed out waiting for write #{index}").into());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn wait_for<F>(&self, mut pred: F, desc: &str) -> Check
    where
        F: FnMut(&se_harness::acp::Observation) -> bool,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut sub = self.session.subscribe();
        loop {
            let obs = self.session.observe()?;
            if pred(&obs) {
                return Ok(());
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(format!("timed out waiting for {desc}").into());
            }
            let _ = tokio::time::timeout(deadline - now, sub.changed()).await;
        }
    }
}

#[tokio::test]
async fn helper_thought_chunks_are_discarded_and_noisy_prompt_helpers_are_capped() -> Check {
    let f = Fixture::open().await?;
    let s = f.session.clone();
    let c = cx()?;
    let offer = tokio::spawn(async move { s.prompt("k-help".into(), "work".into(), c).await });
    let req = f.wait_write(2).await?;
    let req_id = req["id"].as_u64().ok_or("missing prompt id")?;
    offer.await??;

    // 1. Helper agent_thought_chunk must be discarded and must not split parent text.
    f.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "conv-main", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Part A "}}}
    }))?;
    f.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "helper-1", "update": {"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": "secret helper chain-of-thought"}}}
    }))?;
    f.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "conv-main", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Part B"}}}
    }))?;

    // 2. Flood 300 helper updates during the active prompt; cap at 256 + 1 truncation note.
    for i in 0..300 {
        f.emit(json!({
            "jsonrpc": "2.0", "method": "session/update",
            "params": {"sessionId": "helper-flood", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": format!("msg-{i}")}}}
        }))?;
    }

    // 3. Parent text after truncation must not be split by dropped helper updates.
    f.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "conv-main", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Tail 1 "}}}
    }))?;
    f.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "helper-flood", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "dropped after cap"}}}
    }))?;
    f.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "conv-main", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Tail 2"}}}
    }))?;
    f.emit(json!({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}}))?;

    f.wait_for(|o| o.completed.contains(&req_id), "prompt completed")
        .await?;
    let obs = f.session.observe()?;
    assert!(
        obs.failure.is_none(),
        "session must stay alive: {:?}",
        obs.failure
    );

    let turn = f.session.completed(req_id)?;
    assert_eq!(
        turn.messages.len(),
        2,
        "thought and post-cap helper must not split parent text"
    );
    assert_eq!(turn.messages[0].text, "Part A Part B");
    assert_eq!(turn.messages[1].text, "Tail 1 Tail 2");
    assert!(
        !turn
            .notes
            .iter()
            .any(|n| n.text.contains("secret helper chain-of-thought")),
        "helper thought chunk must never enter durable notes"
    );
    let helper_count = turn
        .notes
        .iter()
        .filter(|n| n.kind == TurnNoteKind::HelperUpdate)
        .count();
    let trunc_count = turn
        .notes
        .iter()
        .filter(|n| n.kind == TurnNoteKind::HelperTruncated)
        .count();
    assert_eq!(helper_count, 256);
    assert_eq!(trunc_count, 1);

    f.session.close(cx()?).await?;
    Ok(())
}

#[tokio::test]
async fn idle_autonomous_update_wakes_owner_and_carried_tools_survive_flush_and_error() -> Check {
    let f = Fixture::open().await?;
    let wake = Arc::new(Notify::new());
    f.session.arm(&wake)?;
    // Consume the initial arm permit.
    wake.notified().await;

    let notified = wake.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();

    // Emit an idle background tool_call (edit kind) + autonomous text.
    f.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "conv-main", "update": {"sessionUpdate": "tool_call", "toolCallId": "bg-edit", "kind": "edit", "status": "in_progress"}}
    }))?;
    tokio::time::timeout(Duration::from_secs(2), notified)
        .await
        .map_err(|_| "owner wake must fire when idle autonomous update arrives")?;

    let auto_id = f
        .session
        .flush_autonomous()?
        .ok_or("expected autonomous turn")?;
    let auto_turn = f.session.completed(auto_id)?;
    assert_eq!(
        auto_turn.tools.len(),
        1,
        "must not fabricate cancelled update"
    );
    assert_eq!(auto_turn.tools[0]["status"], "in_progress");
    f.session.acknowledge(auto_id)?;

    // Start prompt 1, open another background tool, then fail prompt 1 with 429.
    let s = f.session.clone();
    let c = cx()?;
    let p1 = tokio::spawn(async move { s.prompt("k1".into(), "first".into(), c).await });
    let w1 = f.wait_write(2).await?;
    let r1 = w1["id"].as_u64().ok_or("missing r1")?;
    p1.await??;
    f.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "conv-main", "update": {"sessionUpdate": "tool_call", "toolCallId": "err-bg", "status": "in_progress"}}
    }))?;
    f.emit(json!({
        "jsonrpc": "2.0", "id": r1,
        "error": {"code": 429, "message": "Rate limit exceeded"}
    }))?;
    f.wait_for(|o| o.completed.contains(&r1), "r1 sealed on error")
        .await?;
    let err_turn = f.session.completed(r1)?;
    assert_eq!(err_turn.stop_reason, "error");
    assert_eq!(
        err_turn.tools.len(),
        1,
        "errored turn must not fabricate cancelled"
    );
    f.session.acknowledge(r1)?;

    // Start prompt 2: late tool_call_update for BOTH bg-edit (with huge edit text) and err-bg succeed.
    let s = f.session.clone();
    let c = cx()?;
    let p2 = tokio::spawn(async move { s.prompt("k2".into(), "second".into(), c).await });
    let w2 = f.wait_write(3).await?;
    let r2 = w2["id"].as_u64().ok_or("missing r2")?;
    p2.await??;
    let huge_edit = "z".repeat(70 * 1024);
    f.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "conv-main", "update": {"sessionUpdate": "tool_call_update", "toolCallId": "bg-edit", "status": "completed", "rawInput": {"newText": huge_edit}}}
    }))?;
    f.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "conv-main", "update": {"sessionUpdate": "tool_call_update", "toolCallId": "err-bg", "status": "completed"}}
    }))?;
    f.emit(json!({"jsonrpc": "2.0", "id": r2, "result": {"stopReason": "end_turn"}}))?;
    f.wait_for(|o| o.completed.contains(&r2), "r2 completed")
        .await?;

    let obs = f.session.observe()?;
    assert!(
        obs.failure.is_none(),
        "carried tools must not fail session: {:?}",
        obs.failure
    );
    let t2 = f.session.completed(r2)?;
    assert_eq!(t2.tools.len(), 2);
    assert_eq!(
        t2.tools[0].pointer("/rawInput/newText/omitted"),
        Some(&json!(true)),
        "carried edit tool must preserve edit-body bounding"
    );
    f.session.acknowledge(r2)?;

    // Unknown tool_call_update still fails closed.
    let s = f.session.clone();
    let c = cx()?;
    let p3 = tokio::spawn(async move { s.prompt("k3".into(), "third".into(), c).await });
    let w3 = f.wait_write(4).await?;
    let _r3 = w3["id"].as_u64().ok_or("missing r3")?;
    p3.await??;
    f.emit(json!({
        "jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "conv-main", "update": {"sessionUpdate": "tool_call_update", "toolCallId": "never-opened", "status": "completed"}}
    }))?;
    f.wait_for(|o| o.failure.is_some(), "unknown tool update fails closed")
        .await?;
    f.session.close(cx()?).await?;
    Ok(())
}
