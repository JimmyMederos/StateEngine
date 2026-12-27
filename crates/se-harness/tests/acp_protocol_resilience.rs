//! Author checks: an ACP v1 session tolerates blank lines and `"error": null`,
//! keeps non-text content blocks instead of failing, settles tool calls a
//! cancelled prompt left open, and keeps draining stdout while its reply to the
//! agent is slow to write. Synthetic stdio drives the production connection.
#![cfg(feature = "listener")]
use se_harness::{
    CallContext, HostFuture, ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport,
    SessionIdentity, StreamRead, StreamWrite,
    acp::{Connection, PermissionPolicy, Session, WorkspaceAccess},
};
use se_types::{Generation, Result};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    num::NonZeroU32,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::mpsc;
type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Io {
    output: mpsc::UnboundedSender<StreamRead>,
    error: mpsc::UnboundedSender<StreamRead>,
    output_read: tokio::sync::Mutex<mpsc::UnboundedReceiver<StreamRead>>,
    error_read: tokio::sync::Mutex<mpsc::UnboundedReceiver<StreamRead>>,
    /// Stdout reads the connection has taken so far.
    reads: AtomicU64,
    writes: Mutex<Vec<Value>>,
    /// Per write, in order: complete it only once this many stdout reads were
    /// taken, as an agent blocked writing stdout reads no stdin until then.
    plans: Mutex<VecDeque<u64>>,
    /// While set, every write waits: the agent reads no stdin at all.
    hold: AtomicBool,
}
fn fault(reason: &str) -> se_types::SeError {
    se_core::scope::unreadable("synthetic resilience I/O", reason)
}
impl ProviderIoPlatform for Io {
    fn open(&self, _: &se_proc::OwnedProcess, _: &SessionIdentity) -> Result<ProviderIo> {
        Err(fault("no native process in protocol control"))
    }
    fn read<'a>(
        &'a self,
        _: &'a ProviderTransport,
        stream: ProviderStream,
        _: NonZeroU32,
        _: CallContext,
    ) -> HostFuture<'a, StreamRead> {
        Box::pin(async move {
            let receiver = match stream {
                ProviderStream::Output => &self.output_read,
                ProviderStream::Error => &self.error_read,
                ProviderStream::Input => return Err(fault("input cannot be read")),
            };
            let read = receiver.lock().await.recv().await;
            if stream == ProviderStream::Output {
                self.reads.fetch_add(1, Ordering::AcqRel);
            }
            read.ok_or_else(|| fault("missing EOF"))
        })
    }
    fn write<'a>(
        &'a self,
        _: &'a ProviderTransport,
        bytes: Vec<u8>,
        cx: CallContext,
    ) -> HostFuture<'a, StreamWrite> {
        Box::pin(async move {
            let after = self
                .plans
                .lock()
                .map_err(|_| fault("poisoned fixture"))?
                .pop_front();
            if let Some(after) = after {
                tokio::time::timeout(cx.timeout, async {
                    while self.reads.load(Ordering::Acquire) < after
                        || self.hold.load(Ordering::Acquire)
                    {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .map_err(|_| fault("the agent never drained its stdout"))?;
            }
            let length = u32::try_from(bytes.len()).map_err(|_| fault("frame too large"))?;
            let value =
                serde_json::from_slice(&bytes).map_err(|_| fault("invalid outgoing frame"))?;
            self.writes
                .lock()
                .map_err(|_| fault("poisoned fixture"))?
                .push(value);
            Ok(StreamWrite {
                completed_bytes: length,
                failure: None,
            })
        })
    }
    fn finish_input<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    /// Closing the host's own pipe ends ends its reads, whoever else holds them.
    fn close<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
        Box::pin(async {
            let _ = self.output.send(StreamRead::Eof);
            let _ = self.error.send(StreamRead::Eof);
            Ok(())
        })
    }
}
fn cx() -> Check<CallContext> {
    Ok(CallContext::new(
        Generation::new(1)?,
        Duration::from_secs(3),
    ))
}
async fn eventually(mut condition: impl FnMut() -> bool) -> Check {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await?;
    Ok(())
}
fn update(update: Value) -> Value {
    json!({"jsonrpc":"2.0","method":"session/update",
        "params":{"sessionId":"conversation","update":update}})
}

struct Fixture {
    io: Arc<Io>,
    session: Arc<Session>,
}
impl Fixture {
    /// A ready conversation. The handshake reply carries `"error": null` and
    /// arrives after blank lines, as some agents frame their output.
    async fn ready() -> Check<Self> {
        let (output, output_read) = mpsc::unbounded_channel();
        let (error, error_read) = mpsc::unbounded_channel();
        let io = Arc::new(Io {
            output,
            error,
            output_read: tokio::sync::Mutex::new(output_read),
            error_read: tokio::sync::Mutex::new(error_read),
            reads: AtomicU64::new(0),
            writes: Mutex::default(),
            plans: Mutex::default(),
            hold: AtomicBool::new(false),
        });
        let (connection, receiver) = Connection::open(
            io.clone(),
            ProviderTransport::console(),
            Generation::new(1)?,
        )
        .await;
        let session = Session::retain(
            connection,
            receiver,
            PermissionPolicy::Refuse,
            WorkspaceAccess::ReadOnly,
            Arc::new(
                || -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> {
                    Box::pin(async { false })
                },
            ),
        )
        .await;
        let f = Self { io, session };
        let session = f.session.clone();
        let context = cx()?;
        let operation = tokio::spawn(async move { session.initialize(context).await });
        let request = f.write(0).await?;
        f.raw(b"\n  \r\n")?;
        f.emit(json!({"jsonrpc":"2.0","id":request["id"],"error":null,
            "result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}))?;
        operation.await??;
        let session = f.session.clone();
        let context = cx()?;
        let operation = tokio::spawn(async move {
            session
                .open("/synthetic/workspace", vec![], None, "safe", false, context)
                .await
        });
        let request = f.write(1).await?;
        f.emit(json!({"jsonrpc":"2.0","id":request["id"],
            "result":{"sessionId":"conversation","modes":{"currentModeId":"safe"}}}))?;
        operation.await??;
        Ok(f)
    }
    fn writes(&self) -> Check<Vec<Value>> {
        Ok(self.io.writes.lock().map_err(|_| "poisoned")?.clone())
    }
    async fn write(&self, index: usize) -> Check<Value> {
        eventually(|| self.writes().is_ok_and(|v| v.len() > index)).await?;
        self.writes()?
            .get(index)
            .cloned()
            .ok_or_else(|| "write absent".into())
    }
    fn raw(&self, bytes: &[u8]) -> Check {
        self.io
            .output
            .send(StreamRead::Bytes(bytes.to_vec()))
            .map_err(|_| "stdout closed")?;
        Ok(())
    }
    fn emit(&self, value: Value) -> Check {
        let mut bytes = serde_json::to_vec(&value)?;
        bytes.push(b'\n');
        self.raw(&bytes)
    }
    async fn prompt(&self) -> Check<u64> {
        Ok(self
            .session
            .prompt("key".into(), "original input".into(), cx()?)
            .await?)
    }
    /// End the prompt and wait until its completion is observed.
    async fn finish(
        &self,
        request: u64,
        stop_reason: &str,
    ) -> Check<se_harness::acp::CompletedTurn> {
        self.emit(json!({"jsonrpc":"2.0","id":request,"result":{"stopReason":stop_reason}}))?;
        eventually(|| {
            self.session
                .observe()
                .is_ok_and(|s| s.failure.is_some() || s.completed.contains(&request))
        })
        .await?;
        if let Some(failure) = self.session.observe()?.failure {
            return Err(failure.message().into());
        }
        Ok(self.session.completed(request)?)
    }
    async fn stop(self) -> Check {
        let _ = self.io.output.send(StreamRead::Eof);
        let _ = self.io.error.send(StreamRead::Eof);
        self.session.close(cx()?).await?;
        Ok(())
    }
}

#[tokio::test]
async fn non_text_content_blocks_are_kept_or_discarded_without_failing() -> Check {
    let f = Fixture::ready().await?;
    let request = f.prompt().await?;
    let image = json!({"type":"image","data":"AAAA","mimeType":"image/png"});
    f.emit(update(
        json!({"sessionUpdate":"agent_thought_chunk","content":image}),
    ))?;
    f.emit(update(
        json!({"sessionUpdate":"agent_message_chunk","content":image}),
    ))?;
    f.emit(update(json!({"sessionUpdate":"agent_message_chunk",
        "content":{"type":"text","text":"answer"}})))?;
    let turn = f.finish(request, "end_turn").await?;
    assert_eq!(turn.messages.len(), 1);
    assert_eq!(turn.messages[0].text, "answer");
    assert_eq!(turn.unrecognized.len(), 1, "the image block was not kept");
    assert_eq!(turn.unrecognized[0]["content"]["type"], "image");
    f.stop().await
}

#[tokio::test]
async fn a_cancelled_prompt_settles_its_open_tool_calls() -> Check {
    let f = Fixture::ready().await?;
    let request = f.prompt().await?;
    let before = f.session.observe()?.processed;
    f.emit(update(
        json!({"sessionUpdate":"tool_call","toolCallId":"tool-1",
        "title":"read","status":"in_progress"}),
    ))?;
    eventually(|| f.session.observe().is_ok_and(|s| s.processed > before)).await?;
    f.session.cancel(cx()?).await?;
    let turn = f.finish(request, "cancelled").await?;
    let settled = turn.tools.last().ok_or("no tool record")?;
    assert_eq!(settled["toolCallId"], "tool-1");
    assert_eq!(settled["status"], "cancelled");
    f.stop().await
}

#[tokio::test]
async fn an_unsettled_tool_call_still_fails_a_normal_completion() -> Check {
    let f = Fixture::ready().await?;
    let request = f.prompt().await?;
    f.emit(update(
        json!({"sessionUpdate":"tool_call","toolCallId":"tool-1",
        "title":"read","status":"in_progress"}),
    ))?;
    assert!(f.finish(request, "end_turn").await.is_err());
    // The failed session's close outcome is not what this test judges.
    drop(f.stop().await);
    Ok(())
}

#[tokio::test]
async fn stdout_keeps_draining_while_a_permission_reply_is_slow_to_write() -> Check {
    const CHUNKS: u64 = 32;
    let f = Fixture::ready().await?;
    let request = f.prompt().await?;
    let before = f.io.reads.load(Ordering::Acquire);
    // The agent reads our reply only after all its output below was drained.
    f.io.plans
        .lock()
        .map_err(|_| "poisoned")?
        .push_back(before + 1 + CHUNKS);
    f.emit(
        json!({"jsonrpc":"2.0","id":"permission-1","method":"session/request_permission",
        "params":{"sessionId":"conversation","toolCall":{"toolCallId":"tool-1"},
        "options":[{"optionId":"no","name":"Reject","kind":"reject_once"}]}}),
    )?;
    for _ in 0..CHUNKS {
        f.emit(update(json!({"sessionUpdate":"agent_message_chunk",
            "content":{"type":"text","text":"x"}})))?;
    }
    let turn = f.finish(request, "end_turn").await?;
    assert_eq!(turn.messages[0].text.len(), CHUNKS as usize);
    let reply = f
        .writes()?
        .into_iter()
        .find(|v| v["id"] == "permission-1")
        .ok_or("the permission reply was never written")?;
    assert_eq!(reply["result"]["outcome"]["optionId"], "no");
    f.stop().await
}

#[tokio::test]
async fn an_agent_that_stops_reading_cannot_grow_the_backlog_past_its_byte_budget() -> Check {
    // 64 frames of 256 KiB is 16 MiB; the backlog takes four MiB of raw frames
    // (16 here) beyond the channel's few, never the 1024-frame count bound.
    const FRAMES: u64 = 64;
    const BOUND: u64 = 32;
    let f = Fixture::ready().await?;
    let request = f.prompt().await?;
    let before = f.io.reads.load(Ordering::Acquire);
    f.io.hold.store(true, Ordering::Release);
    f.io.plans.lock().map_err(|_| "poisoned")?.push_back(0);
    f.emit(
        json!({"jsonrpc":"2.0","id":"permission-1","method":"session/request_permission",
        "params":{"sessionId":"conversation","toolCall":{"toolCallId":"tool-1"},
        "options":[{"optionId":"no","name":"Reject","kind":"reject_once"}]}}),
    )?;
    let thought = "t".repeat(256 * 1024);
    for _ in 0..FRAMES {
        f.emit(update(json!({"sessionUpdate":"agent_thought_chunk",
            "content":{"type":"text","text":thought}})))?;
    }
    f.emit(update(json!({"sessionUpdate":"agent_message_chunk",
        "content":{"type":"text","text":"done"}})))?;
    // Let the pump take everything it will while the reply is held.
    let mut taken = f.io.reads.load(Ordering::Acquire);
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let now = f.io.reads.load(Ordering::Acquire);
        if now == taken {
            break;
        }
        taken = now;
    }
    let held = taken - before;
    assert!(
        held <= BOUND,
        "{held} stdout frames were taken while the reply was held"
    );
    // Normal replies still flow once the agent reads again: nothing deadlocks.
    f.io.hold.store(false, Ordering::Release);
    let turn = f.finish(request, "end_turn").await?;
    assert_eq!(turn.messages[0].text, "done");
    assert_eq!(f.io.reads.load(Ordering::Acquire) - before, FRAMES + 3);
    f.stop().await
}

/// A stdout that failed before its protocol EOF must not wedge teardown: the
/// drain settles, keeping the incomplete stream as the session's recorded
/// failure for capture to report, `interrupted_prefix` captures any active
/// partial prompt with that failure embedded, and the owner's close completes.
#[tokio::test]
async fn an_incomplete_stdout_eof_still_lets_the_owner_close_complete() -> Check {
    let f = Fixture::ready().await?;
    let first = f.prompt().await?;
    let _ = f.finish(first, "end_turn").await?;
    let _in_flight = f
        .session
        .prompt("key-2".into(), "StateEngine seat: lead (ag_1)\nYour earlier conversation stopped at noon. Last request: \"Buy zinc\" Call stateengine_resume if your task continues it.\n\nFix it".into(), cx()?)
        .await?;
    f.io.output
        .send(StreamRead::Failed {
            bytes: Vec::new(),
            error: fault("the agent's stdout broke mid-stream").body,
        })
        .map_err(|_| "stdout closed")?;
    f.io.error
        .send(StreamRead::Eof)
        .map_err(|_| "stderr closed")?;
    f.session.drain_stream(&cx()?).await?;
    assert!(f.session.drain(&cx()?).await.is_err());
    assert_eq!(f.session.observe()?.completed, vec![first]);
    let (_, prefix) = f
        .session
        .interrupted_prefix()?
        .ok_or("active prompt was not returned as an interrupted prefix")?;
    assert!(
        !prefix["failure"].is_null(),
        "interrupted prefix must embed the recorded incomplete-EOF failure"
    );
    // The earlier conversation a launch quotes is not saved again here.
    assert_eq!(
        prefix["offered_input"],
        "StateEngine seat: lead (ag_1)\n\nFix it"
    );
    f.session.close(cx()?).await?;
    let failure = f
        .session
        .observe()?
        .failure
        .ok_or("the incomplete EOF was not recorded")?;
    assert!(!failure.message().is_empty());
    Ok(())
}

/// An owner's release cannot wait for an exit that may never be proved: with
/// the agent still holding stdout open, the drain alone expires, and closing
/// the host's own end settles the interrupted prompt for capture instead.
#[tokio::test]
async fn releasing_an_acp_agent_that_holds_stdout_settles_its_interrupted_prompt() -> Check {
    let f = Fixture::ready().await?;
    let request = f.prompt().await?;
    let before = f.session.observe()?.processed;
    f.emit(update(json!({"sessionUpdate":"agent_message_chunk",
        "content":{"type":"text","text":"partial"}})))?;
    eventually(|| f.session.observe().is_ok_and(|s| s.processed > before)).await?;
    let brief = CallContext::new(Generation::new(1)?, Duration::from_millis(100));
    assert!(f.session.drain_stream(&brief).await.is_err());
    assert!(f.session.interrupted_prefix().is_err());
    f.session.close(cx()?).await?;
    f.session.drain_stream(&cx()?).await?;
    let (_, prefix) = f
        .session
        .interrupted_prefix()?
        .ok_or("the interrupted prompt was lost")?;
    assert!(prefix.to_string().contains("partial"), "{prefix}");
    assert!(!prefix["failure"].is_null(), "{prefix}");
    assert!(!f.session.observe()?.completed.contains(&request));
    // A retried release repeats the close and drain.
    f.session.close(cx()?).await?;
    f.session.drain_stream(&cx()?).await?;
    Ok(())
}

/// Each edit of a large file sends its old and new text in tool frames past
/// one MiB. Every such frame is read, the turn completes within its capture
/// bound, long payload strings are recorded as omitted with their size, and
/// the paths and the reply are kept.
#[tokio::test]
async fn tool_frames_past_one_mib_complete_the_turn_with_payloads_marked_omitted() -> Check {
    const EDITS: usize = 3;
    let f = Fixture::ready().await?;
    let request = f.prompt().await?;
    let (old, new, output) = (
        "o".repeat(700 * 1024),
        "n".repeat(700 * 1024),
        "r".repeat(1536 * 1024),
    );
    for edit in 0..EDITS {
        let (id, path) = (format!("edit-{edit}"), format!("src/big{edit}.txt"));
        f.emit(update(json!({"sessionUpdate":"tool_call","toolCallId":id,
            "title":"edit","kind":"edit","status":"in_progress",
            "rawInput":{"file_path":path,"old_string":old,"new_string":new},
            "content":[{"type":"diff","path":path,"oldText":old,"newText":new}]})))?;
        f.emit(update(
            json!({"sessionUpdate":"tool_call_update","toolCallId":id,
            "status":"completed","rawOutput":{"stdout":output,"exit":0}}),
        ))?;
    }
    f.emit(update(json!({"sessionUpdate":"agent_message_chunk",
        "content":{"type":"text","text":"edited"}})))?;
    let turn = f.finish(request, "end_turn").await?;
    let omitted = |bytes: usize| json!({"omitted": true, "bytes": bytes});
    assert_eq!(turn.tools.len(), 2 * EDITS);
    let (call, done) = (&turn.tools[2], &turn.tools[3]);
    assert_eq!(call["rawInput"]["file_path"], "src/big1.txt");
    assert_eq!(call["rawInput"]["old_string"], omitted(old.len()));
    assert_eq!(call["rawInput"]["new_string"], omitted(new.len()));
    assert_eq!(call["content"][0]["type"], "diff");
    assert_eq!(call["content"][0]["path"], "src/big1.txt");
    assert_eq!(call["content"][0]["oldText"], omitted(old.len()));
    assert_eq!(done["status"], "completed");
    assert_eq!(
        done["rawOutput"],
        json!({"stdout": omitted(output.len()), "exit": 0})
    );
    assert_eq!(turn.messages.len(), 1);
    assert_eq!(turn.messages[0].text, "edited");
    f.stop().await
}

/// A reply of several MiB, streamed in frames past one MiB, is kept whole:
/// it continues across messages that each fit one canonical body, cut only
/// on character boundaries.
#[tokio::test]
async fn a_multi_mib_reply_is_kept_whole_across_canonical_bodies() -> Check {
    let f = Fixture::ready().await?;
    let request = f.prompt().await?;
    // A one-byte lead before two-byte characters puts each MiB cut inside one.
    let first = format!("x{}", "\u{e9}".repeat(1024 * 1024));
    let second = "\u{fc}".repeat(300 * 1024);
    for text in [&first, &second] {
        f.emit(update(
            json!({"sessionUpdate":"agent_message_chunk","messageId":"m-1",
            "content":{"type":"text","text":text}}),
        ))?;
    }
    let turn = f.finish(request, "end_turn").await?;
    let joined: String = turn.messages.iter().map(|m| m.text.as_str()).collect();
    assert_eq!(joined, format!("{first}{second}"));
    assert_eq!(turn.messages.len(), 3);
    for message in &turn.messages {
        assert_eq!(message.role, "assistant");
        se_types::Body::new(message.text.clone())?;
    }
    f.stop().await
}

/// A permission request or mode change is never cut to fit. Past the
/// inbound bound, or malformed, it fails the connection: nothing is
/// answered, parked for the Owner, or applied.
#[tokio::test]
async fn an_oversized_or_malformed_control_frame_fails_closed() -> Check {
    let f = Fixture::ready().await?;
    let _request = f.prompt().await?;
    let written = f.writes()?.len();
    let title = "p".repeat(8 * 1024 * 1024 + 64 * 1024);
    f.emit(
        json!({"jsonrpc":"2.0","id":"permission-1","method":"session/request_permission",
        "params":{"sessionId":"conversation","toolCall":{"toolCallId":"tool-1","title":title},
        "options":[{"optionId":"yes","name":"Allow","kind":"allow_always"}]}}),
    )?;
    eventually(|| f.session.observe().is_ok_and(|s| s.failure.is_some())).await?;
    let observed = f.session.observe()?;
    assert!(observed.permissions.is_empty());
    assert!(f.session.pending_approvals()?.is_empty());
    assert_eq!(f.writes()?.len(), written, "an unread request was answered");
    // The failed session's close outcome is not what this test judges.
    drop(f.stop().await);

    // Within the frame bound, a request whose patch or command alone passes
    // 64 KiB is kept whole for its checks, so it fails closed the same way.
    let f = Fixture::ready().await?;
    let _request = f.prompt().await?;
    let written = f.writes()?.len();
    let command = format!("echo {}", "c".repeat(64 * 1024));
    f.emit(
        json!({"jsonrpc":"2.0","id":"permission-2","method":"session/request_permission",
        "params":{"sessionId":"conversation","toolCall":{"toolCallId":"tool-2",
        "kind":"execute","rawInput":{"command":command}},
        "options":[{"optionId":"yes","name":"Allow","kind":"allow_once"}]}}),
    )?;
    eventually(|| f.session.observe().is_ok_and(|s| s.failure.is_some())).await?;
    assert!(f.session.observe()?.permissions.is_empty());
    assert_eq!(
        f.writes()?.len(),
        written,
        "an unchecked request was answered"
    );
    drop(f.stop().await);

    let f = Fixture::ready().await?;
    let written = f.writes()?.len();
    f.raw(br#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"conversation","update":{"sessionUpdate":"current_mode_update","currentModeId":"anything"#)?;
    f.raw(b"\n")?;
    eventually(|| f.session.observe().is_ok_and(|s| s.failure.is_some())).await?;
    assert_eq!(f.session.observe()?.current_mode.as_deref(), Some("safe"));
    assert_eq!(f.writes()?.len(), written);
    drop(f.stop().await);
    Ok(())
}

/// Oversized permission evidence outside explicit edit-body text keys (such as
/// filePath, JSON-encoded arguments, _meta, unknown rawInput keys, or extra
/// top-level params) is never omitted to fit: each fails the session closed.
#[tokio::test]
async fn oversized_permission_evidence_is_never_omitted_and_fails_closed() -> Check {
    let big = "a".repeat(70 * 1024);
    let cases = [
        json!({"sessionId":"conversation","toolCall":{"toolCallId":"t1","kind":"edit","rawInput":{"filePath":big}},"options":[{"optionId":"yes","name":"Allow","kind":"allow_once"}]}),
        json!({"sessionId":"conversation","toolCall":{"toolCallId":"t2","kind":"edit","rawInput":{"arguments":big}},"options":[{"optionId":"yes","name":"Allow","kind":"allow_once"}]}),
        json!({"sessionId":"conversation","toolCall":{"toolCallId":"t3","kind":"edit","rawInput":{"unknownArg":big}},"options":[{"optionId":"yes","name":"Allow","kind":"allow_once"}]}),
        json!({"sessionId":"conversation","toolCall":{"toolCallId":"t4","kind":"edit","_meta":{"mcpServer":big}},"options":[{"optionId":"yes","name":"Allow","kind":"allow_once"}]}),
        json!({"sessionId":"conversation","extraParam":big,"toolCall":{"toolCallId":"t5","kind":"edit"},"options":[{"optionId":"yes","name":"Allow","kind":"allow_once"}]}),
        json!({"sessionId":"conversation","toolCall":{"toolCallId":"t6","kind":"other","rawInput":{"content":big}},"options":[{"optionId":"yes","name":"Allow","kind":"allow_once"}]}),
        json!({"sessionId":"conversation","toolCall":{"toolCallId":"t7","kind":"edit","rawInput":{"nestedUnknown":{"content":big}}},"options":[{"optionId":"yes","name":"Allow","kind":"allow_once"}]}),
        json!({"sessionId":"conversation","toolCall":{"toolCallId":"t8","kind":"edit","rawInput":{"edits":[{"new_string":big}]}},"options":[{"optionId":"yes","name":"Allow","kind":"allow_once"}]}),
    ];
    for (idx, params) in cases.into_iter().enumerate() {
        let f = Fixture::ready().await?;
        let _request = f.prompt().await?;
        let written = f.writes()?.len();
        f.emit(json!({"jsonrpc":"2.0","id":format!("perm-{idx}"),"method":"session/request_permission","params":params}))?;
        eventually(|| f.session.observe().is_ok_and(|s| s.failure.is_some())).await?;
        assert!(f.session.observe()?.permissions.is_empty());
        assert!(f.session.pending_approvals()?.is_empty());
        assert_eq!(f.writes()?.len(), written, "case {idx} was answered");
        drop(f.stop().await);
    }
    Ok(())
}
