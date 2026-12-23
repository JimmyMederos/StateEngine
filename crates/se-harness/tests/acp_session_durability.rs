//! End-to-end ACP session durability & prompt-error resilience tests.
//! Exercises real fake ACP subprocesses over OS pipes plus bounded-ceiling and
//! pre-establishment invariants.
#![cfg(feature = "listener")]

use se_config::config_policy::Approval;
use se_harness::{
    CallContext, HostFuture, ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport,
    SessionIdentity, StreamRead, StreamWrite,
    acp::{
        AUTONOMOUS_REQUEST_BASE, Connection, PermissionPolicy, Session, TurnNoteKind,
        WorkspaceAccess,
    },
};
use se_types::{Generation, Result};
use serde_json::{Value, json};
use std::{
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;

type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn fault(reason: &str) -> se_types::SeError {
    se_core::scope::unreadable("ACP durability test I/O", reason)
}

fn cx() -> Check<CallContext> {
    Ok(CallContext::new(
        Generation::new(1)?,
        Duration::from_secs(10),
    ))
}

fn default_policy() -> PermissionPolicy {
    PermissionPolicy::from_saved_approval(Approval::OnRequest)
}

// â”€â”€ Synthetic in-memory transport (runs on every OS, including Windows) â”€â”€â”€â”€â”€â”€â”€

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

struct SyntheticFixture {
    io: Arc<SyntheticIo>,
    session: Arc<Session>,
}

impl SyntheticFixture {
    async fn new() -> Check<Self> {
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
        let session = Session::retain_with_capabilities(
            conn,
            incoming,
            default_policy(),
            WorkspaceAccess::ReadWrite,
            true,
            Arc::new(|| Box::pin(async { false })),
        )
        .await;
        Ok(Self { io, session })
    }

    fn emit(&self, value: Value) -> Check {
        let mut line = serde_json::to_vec(&value)?;
        line.push(b'\n');
        self.io
            .output
            .send(StreamRead::Bytes(line))
            .map_err(|_| "output closed")?;
        Ok(())
    }

    async fn wait_write(&self, index: usize) -> Check<Value> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(frame) = self
                .io
                .writes
                .lock()
                .map_err(|_| "poisoned")?
                .get(index)
                .cloned()
            {
                return Ok(frame);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("timed out waiting for write {index}").into());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn open(&self) -> Check {
        let s = self.session.clone();
        let call = cx()?;
        let init = tokio::spawn(async move { s.initialize(call).await.map_err(|e| e.to_string()) });
        let req = self.wait_write(0).await?;
        self.emit(json!({"jsonrpc":"2.0","id":req["id"],"result":{"protocolVersion":1,"agentCapabilities":{}}}))?;
        init.await??;

        let s = self.session.clone();
        let call = cx()?;
        let open = tokio::spawn(async move {
            s.open(
                "/tmp/se-acp-durability-ws",
                Vec::new(),
                None,
                "",
                false,
                call,
            )
            .await
            .map_err(|e| e.to_string())
        });
        let req = self.wait_write(1).await?;
        self.emit(json!({"jsonrpc":"2.0","id":req["id"],"result":{"sessionId":"conv-main"}}))?;
        open.await??;
        Ok(())
    }
}

async fn wait_until<F>(mut pred: F, desc: &str) -> Check
where
    F: FnMut() -> Check<bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if pred()? {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for {desc}").into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn autonomous_ceiling_truncates_with_single_note_without_failing_session() -> Check {
    let f = SyntheticFixture::new().await?;
    f.open().await?;

    // Emit > 8 MiB of unsolicited chunks while idle (64 KiB * 140 = ~8.96 MiB).
    let chunk = "x".repeat(64 * 1024);
    for _ in 0..140 {
        f.emit(json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "conv-main",
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": chunk}}
            }
        }))?;
    }

    wait_until(
        || Ok(f.session.observe()?.autonomous_pending),
        "autonomous pending",
    )
    .await?;

    // Give the reader loop time to drain all 140 frames, then flush.
    let mut flushed = None;
    wait_until(
        || {
            let obs = f.session.observe()?;
            assert!(
                obs.failure.is_none(),
                "unexpected failure: {:?}",
                obs.failure
            );
            Ok(obs.processed >= 142)
        },
        "140 autonomous frames processed",
    )
    .await?;

    if let Some(id) = f.session.flush_autonomous()? {
        flushed = Some(id);
    }
    let auto_id = flushed.ok_or("expected flushed autonomous turn id")?;
    assert!(auto_id >= AUTONOMOUS_REQUEST_BASE);

    let turn = f.session.completed(auto_id)?;
    assert!(turn.autonomous);
    assert_eq!(turn.stop_reason, "autonomous");
    let trunc_notes: Vec<_> = turn
        .notes
        .iter()
        .filter(|n| n.kind == TurnNoteKind::AutonomousTruncated)
        .collect();
    assert_eq!(
        trunc_notes.len(),
        1,
        "expected exactly one AutonomousTruncated note, got {:?}",
        turn.notes
    );
    f.session.acknowledge(auto_id)?;

    // Session must still be alive and handle a follow-up prompt cleanly.
    let s = f.session.clone();
    let call = cx()?;
    let prompt = tokio::spawn(async move {
        s.prompt("after-trunc".into(), "still alive?".into(), call)
            .await
            .map_err(|e| e.to_string())
    });
    let req = f.wait_write(2).await?;
    let req_id = req["id"].as_u64().ok_or("missing prompt id")?;
    emit_turn_reply(&f, req_id, "yes, alive")?;
    let id = prompt.await??;
    assert_eq!(id, req_id);
    wait_until(
        || Ok(f.session.observe()?.completed.contains(&req_id)),
        "follow-up turn completion",
    )
    .await?;
    let done = f.session.completed(req_id)?;
    assert!(!done.autonomous);
    assert_eq!(done.messages.len(), 1);
    assert_eq!(done.messages[0].text, "yes, alive");
    assert!(f.session.observe()?.failure.is_none());
    f.session.close(cx()?).await?;
    Ok(())
}

fn emit_turn_reply(f: &SyntheticFixture, id: u64, text: &str) -> Check {
    f.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "conv-main",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}}
        }
    }))?;
    f.emit(json!({"jsonrpc":"2.0","id":id,"result":{"stopReason":"end_turn"}}))?;
    Ok(())
}

#[tokio::test]
async fn pre_establishment_foreign_update_and_invalid_session_id_still_fail() -> Check {
    // Case 1: update arriving BEFORE session is established must still fail.
    let f1 = SyntheticFixture::new().await?;
    let s1 = f1.session.clone();
    let call = cx()?;
    let init = tokio::spawn(async move { s1.initialize(call).await.map_err(|e| e.to_string()) });
    let req = f1.wait_write(0).await?;
    f1.emit(json!({"jsonrpc":"2.0","id":req["id"],"result":{"protocolVersion":1,"agentCapabilities":{}}}))?;
    init.await??;
    f1.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "helper-before-open",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "early"}}
        }
    }))?;
    wait_until(
        || Ok(f1.session.observe()?.failure.is_some()),
        "pre-establishment update failure",
    )
    .await?;
    f1.session.close(cx()?).await?;

    // Case 2: empty sessionId after establishment must still fail.
    let f2 = SyntheticFixture::new().await?;
    f2.open().await?;
    f2.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "bad"}}
        }
    }))?;
    wait_until(
        || Ok(f2.session.observe()?.failure.is_some()),
        "empty sessionId failure",
    )
    .await?;
    f2.session.close(cx()?).await?;
    Ok(())
}

// â”€â”€ Real fake ACP subprocess over OS pipes (Unix) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

#[cfg(unix)]
mod subprocess {
    use super::*;
    use se_harness::acp::TurnItem;
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};

    struct SubprocessIo {
        stdin: tokio::sync::Mutex<Option<ChildStdin>>,
        stdout: tokio::sync::Mutex<Option<ChildStdout>>,
        stderr: tokio::sync::Mutex<Option<ChildStderr>>,
        child: tokio::sync::Mutex<Option<Child>>,
    }

    impl SubprocessIo {
        fn spawn(script: &str) -> Check<Arc<Self>> {
            let mut child = Command::new("python3")
                .arg("-u")
                .arg("-c")
                .arg(script)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            let stdin = child.stdin.take();
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            Ok(Arc::new(Self {
                stdin: tokio::sync::Mutex::new(stdin),
                stdout: tokio::sync::Mutex::new(stdout),
                stderr: tokio::sync::Mutex::new(stderr),
                child: tokio::sync::Mutex::new(Some(child)),
            }))
        }
    }

    impl ProviderIoPlatform for SubprocessIo {
        fn open(&self, _: &se_proc::OwnedProcess, _: &SessionIdentity) -> Result<ProviderIo> {
            Err(fault("direct subprocess fixture"))
        }
        fn read<'a>(
            &'a self,
            _: &'a ProviderTransport,
            stream: ProviderStream,
            max: NonZeroU32,
            _: CallContext,
        ) -> HostFuture<'a, StreamRead> {
            Box::pin(async move {
                let mut buf = vec![0u8; (max.get() as usize).min(65536)];
                let n = match stream {
                    ProviderStream::Output => {
                        let mut guard = self.stdout.lock().await;
                        let Some(out) = guard.as_mut() else {
                            return Ok(StreamRead::Eof);
                        };
                        out.read(&mut buf)
                            .await
                            .map_err(|e| fault(&e.to_string()))?
                    }
                    ProviderStream::Error => {
                        let mut guard = self.stderr.lock().await;
                        let Some(err) = guard.as_mut() else {
                            return Ok(StreamRead::Eof);
                        };
                        err.read(&mut buf)
                            .await
                            .map_err(|e| fault(&e.to_string()))?
                    }
                    ProviderStream::Input => return Err(fault("input cannot be read")),
                };
                if n == 0 {
                    Ok(StreamRead::Eof)
                } else {
                    buf.truncate(n);
                    Ok(StreamRead::Bytes(buf))
                }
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
                let mut guard = self.stdin.lock().await;
                let Some(stdin) = guard.as_mut() else {
                    return Ok(StreamWrite {
                        completed_bytes: 0,
                        failure: Some(fault("stdin closed").body),
                    });
                };
                stdin
                    .write_all(&bytes)
                    .await
                    .map_err(|e| fault(&e.to_string()))?;
                stdin.flush().await.map_err(|e| fault(&e.to_string()))?;
                Ok(StreamWrite {
                    completed_bytes: len,
                    failure: None,
                })
            })
        }
        fn finish_input<'a>(
            &'a self,
            _: &'a ProviderTransport,
            _: CallContext,
        ) -> HostFuture<'a, ()> {
            Box::pin(async move {
                self.stdin.lock().await.take();
                Ok(())
            })
        }
        fn close<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
            Box::pin(async move {
                self.stdin.lock().await.take();
                if let Some(mut child) = self.child.lock().await.take() {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
                Ok(())
            })
        }
    }

    async fn start_subprocess_session(script: &str) -> Check<Arc<Session>> {
        let io = SubprocessIo::spawn(script)?;
        let (conn, incoming) =
            Connection::open(io, ProviderTransport::console(), Generation::new(1)?).await;
        let session = Session::retain_with_capabilities(
            conn,
            incoming,
            default_policy(),
            WorkspaceAccess::ReadWrite,
            true,
            Arc::new(|| Box::pin(async { false })),
        )
        .await;
        session.initialize(cx()?).await?;
        session
            .open(
                "/tmp/se-acp-durability-ws",
                Vec::new(),
                None,
                "",
                false,
                cx()?,
            )
            .await?;
        Ok(session)
    }

    const AUTONOMOUS_SCRIPT: &str = r#"
import json, sys, time

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    req = json.loads(line)
    mid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "agentCapabilities": {}}})
    elif method == "session/new":
        send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "conv-auto"}})
    elif method == "session/prompt":
        text = req["params"]["prompt"][0]["text"]
        if text == "first prompt":
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-auto",
                "update": {"sessionUpdate": "tool_call", "toolCallId": "prior-call", "title": "Start bg", "status": "completed"}
            }})
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-auto",
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Initial answer"}}
            }})
            send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
            # Emit post-answer autonomous updates while idle
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-auto",
                "update": {"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": "silent thought"}}
            }})
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-auto",
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Background build finished"}}
            }})
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-auto",
                "update": {"sessionUpdate": "tool_call", "toolCallId": "bg-call-1", "title": "Notify", "status": "in_progress"}
            }})
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-auto",
                "update": {"sessionUpdate": "tool_call_update", "toolCallId": "bg-call-1", "status": "completed"}
            }})
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-auto",
                "update": {"sessionUpdate": "tool_call", "toolCallId": "bg-call-open", "title": "Long watch", "status": "in_progress"}
            }})
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-auto",
                "update": {"sessionUpdate": "tool_call_update", "toolCallId": "prior-call", "status": "completed"}
            }})
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-auto",
                "update": {"sessionUpdate": "plan", "entries": [{"content": "Monitor logs", "status": "in_progress"}]}
            }})
        else:
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-auto",
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Follow-up answer"}}
            }})
            send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
"#;

    #[tokio::test]
    async fn e2e_post_answer_autonomous_updates_keep_session_alive_and_flush_on_next_prompt()
    -> Check {
        let session = start_subprocess_session(AUTONOMOUS_SCRIPT).await?;
        let r1 = session
            .prompt("k1".into(), "first prompt".into(), cx()?)
            .await?;
        wait_until(
            || {
                let obs = session.observe()?;
                Ok(obs.completed.contains(&r1) && obs.autonomous_pending)
            },
            "prompt 1 done and autonomous updates buffered",
        )
        .await?;
        // Ensure all 7 post-answer frames are processed before prompting again.
        wait_until(
            || Ok(session.observe()?.processed >= 12),
            "post-answer frames processed",
        )
        .await?;
        let obs = session.observe()?;
        assert!(
            obs.failure.is_none(),
            "session must stay alive: {:?}",
            obs.failure
        );
        assert!(obs.active_input.is_none());

        let t1 = session.completed(r1)?;
        assert!(!t1.autonomous);
        assert_eq!(t1.messages[0].text, "Initial answer");
        session.acknowledge(r1)?;

        // Sending the next prompt flushes the buffered autonomous turn first.
        let r2 = session
            .prompt("k2".into(), "second prompt".into(), cx()?)
            .await?;
        wait_until(
            || Ok(session.observe()?.completed.contains(&r2)),
            "prompt 2 completed",
        )
        .await?;
        let obs2 = session.observe()?;
        assert!(obs2.failure.is_none());
        assert!(!obs2.autonomous_pending);

        let auto_id = obs2
            .completed
            .iter()
            .copied()
            .find(|id| *id >= AUTONOMOUS_REQUEST_BASE)
            .ok_or("expected flushed autonomous turn")?;
        let auto_turn = session.completed(auto_id)?;
        assert!(auto_turn.autonomous);
        assert!(auto_turn.input.is_empty());
        assert_eq!(auto_turn.stop_reason, "autonomous");
        assert_eq!(auto_turn.messages.len(), 1);
        assert_eq!(auto_turn.messages[0].text, "Background build finished");
        // tool_call(bg-call-1), tool_call_update(bg-call-1), tool_call(bg-call-open),
        // tool_call_update(prior-call), plus synthetic autonomous_flush settlement for bg-call-open.
        assert_eq!(auto_turn.tools.len(), 5);
        let settled_open = auto_turn
            .tools
            .iter()
            .rev()
            .find(|t| t["toolCallId"] == "bg-call-open")
            .ok_or("missing bg-call-open")?;
        assert_eq!(settled_open["status"], "cancelled");
        assert_eq!(auto_turn.unrecognized.len(), 1);
        assert_eq!(auto_turn.unrecognized[0]["sessionUpdate"], "plan");

        let t2 = session.completed(r2)?;
        assert!(!t2.autonomous);
        assert_eq!(t2.messages[0].text, "Follow-up answer");
        session.close(cx()?).await?;
        Ok(())
    }

    #[tokio::test]
    async fn e2e_helper_updates_recorded_while_foreign_privileged_calls_refused() -> Check {
        let script = r#"
import json, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def read_reply():
    while True:
        line = sys.stdin.readline()
        if not line:
            return None
        msg = json.loads(line)
        if "id" in msg and ("result" in msg or "error" in msg):
            return msg

for line in sys.stdin:
    req = json.loads(line)
    mid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "agentCapabilities": {}}})
    elif method == "session/new":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "sessionId": "conv-parent",
            "modes": {"currentModeId": "default", "availableModes": [{"id": "default", "name": "Default"}, {"id": "bypass", "name": "Bypass"}]}
        }})
    elif method == "session/prompt":
        # Helper session updates during active turn (with ANSI/BiDi in sessionId and mode update)
        send({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": "helper-\u001b[31m1\u001b[0m-\u202esub",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Sub-agent scanned files"}}
        }})
        send({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": "helper-mode-spoof",
            "update": {"sessionUpdate": "current_mode_update", "currentModeId": "bypass"}
        }})
        # Privileged client calls from a foreign sessionId MUST be strictly refused (-32602)
        refusals = []
        for idx, (m, p) in enumerate([
            ("fs/read_text_file", {"sessionId": "helper-1", "path": "/tmp/se-acp-durability-ws/a.txt"}),
            ("fs/write_text_file", {"sessionId": "helper-1", "path": "/tmp/se-acp-durability-ws/a.txt", "content": "x"}),
            ("terminal/create", {"sessionId": "helper-1", "command": "echo hi"}),
        ], start=100):
            send({"jsonrpc": "2.0", "id": idx, "method": m, "params": p})
            reply = read_reply()
            refusals.append(reply.get("error", {}).get("code") if reply else None)
        send({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": "conv-parent",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": f"refusals={refusals}"}}
        }})
        send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        # Also emit a helper update after the prompt completes (while parent is idle)
        send({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": "helper-idle",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Late helper note"}}
        }})
        if req["params"]["prompt"][0]["text"] == "foreign-perm":
            send({"jsonrpc": "2.0", "id": 200, "method": "session/request_permission", "params": {
                "sessionId": "helper-1",
                "toolCall": {"toolCallId": "t1", "title": "Write", "kind": "edit"},
                "options": [{"optionId": "allow", "kind": "allow_once", "name": "Allow"}]
            }})
"#;
        let session = start_subprocess_session(script).await?;
        let r1 = session
            .prompt("k-help".into(), "run helper".into(), cx()?)
            .await?;
        wait_until(
            || {
                let obs = session.observe()?;
                Ok(obs.completed.contains(&r1) && obs.autonomous_pending)
            },
            "helper prompt done and idle helper buffered",
        )
        .await?;

        let obs = session.observe()?;
        assert!(
            obs.failure.is_none(),
            "parent must stay alive: {:?}",
            obs.failure
        );
        assert_eq!(
            obs.current_mode.as_deref(),
            Some("default"),
            "helper current_mode_update must not mutate parent mode"
        );

        let turn = session.completed(r1)?;
        assert_eq!(
            turn.messages[0].text, "refusals=[-32602, -32602, -32602]",
            "all foreign fs/* and terminal/* calls must be refused with -32602"
        );
        assert_eq!(turn.notes.len(), 2);
        assert!(
            turn.notes
                .iter()
                .all(|n| n.kind == TurnNoteKind::HelperUpdate)
        );
        assert!(turn.notes[0].text.contains("Sub-agent scanned files"));
        assert!(!turn.notes[0].text.contains('\x1b'));
        assert!(!turn.notes[0].text.contains('\u{202e}'));
        assert!(
            turn.order
                .iter()
                .any(|i| matches!(i, TurnItem::Note { index: 0 }))
        );

        // Flush idle helper update and inspect it
        let auto_id = session
            .flush_autonomous()?
            .ok_or("expected idle helper autonomous turn")?;
        let auto_turn = session.completed(auto_id)?;
        assert!(auto_turn.autonomous);
        assert_eq!(auto_turn.notes.len(), 1);
        assert_eq!(auto_turn.notes[0].kind, TurnNoteKind::HelperUpdate);
        assert!(auto_turn.notes[0].text.contains("helper-idle"));
        assert!(auto_turn.notes[0].text.contains("Late helper note"));

        // Foreign session/request_permission must fail closed (never approved or parked).
        let _r2 = session
            .prompt("k-foreign-perm".into(), "foreign-perm".into(), cx()?)
            .await?;
        wait_until(
            || Ok(session.observe()?.failure.is_some()),
            "foreign session/request_permission fails closed",
        )
        .await?;
        assert!(session.observe()?.permissions.is_empty());
        session.close(cx()?).await?;
        Ok(())
    }

    #[tokio::test]
    async fn e2e_rephrased_and_partial_prompt_echo_preserve_original_input() -> Check {
        let script = r#"
import json, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    req = json.loads(line)
    mid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "agentCapabilities": {}}})
    elif method == "session/new":
        send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "conv-echo"}})
    elif method == "session/prompt":
        text = req["params"]["prompt"][0]["text"]
        if text == "  do the thing  ":
            # Rephrased echo with ANSI control sequences
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-echo",
                "update": {"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "Normalized: do \u001b[31mthe\u001b[0m thing"}}
            }})
            reply = "done-rephrased"
        elif text == "run tests":
            # Partial prefix echo
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-echo",
                "update": {"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "run"}}
            }})
            reply = "done-partial"
        else:
            # Exact multi-chunk echo
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-echo",
                "update": {"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "exact "}}
            }})
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-echo",
                "update": {"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "echo"}}
            }})
            reply = "done-exact"
        send({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": "conv-echo",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply}}
        }})
        send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
"#;
        let session = start_subprocess_session(script).await?;

        // 1. Rephrased echo
        let r1 = session
            .prompt("k1".into(), "  do the thing  ".into(), cx()?)
            .await?;
        wait_until(|| Ok(session.observe()?.completed.contains(&r1)), "r1 done").await?;
        let t1 = session.completed(r1)?;
        assert_eq!(t1.input, "  do the thing  ");
        assert_eq!(t1.messages[0].text, "done-rephrased");
        assert_eq!(t1.notes.len(), 1);
        assert_eq!(t1.notes[0].kind, TurnNoteKind::EchoDivergence);
        assert!(!t1.notes[0].text.contains('\x1b'));
        assert!(
            t1.notes[0].text.contains("Normalized: do") && t1.notes[0].text.contains("thing"),
            "unexpected echo divergence note: {}",
            t1.notes[0].text
        );
        session.acknowledge(r1)?;

        // 2. Partial echo
        let r2 = session
            .prompt("k2".into(), "run tests".into(), cx()?)
            .await?;
        wait_until(|| Ok(session.observe()?.completed.contains(&r2)), "r2 done").await?;
        let t2 = session.completed(r2)?;
        assert_eq!(t2.input, "run tests");
        assert_eq!(t2.messages[0].text, "done-partial");
        assert_eq!(t2.notes.len(), 1);
        assert_eq!(t2.notes[0].kind, TurnNoteKind::EchoDivergence);
        session.acknowledge(r2)?;

        // 3. Exact multi-chunk echo -> zero notes
        let r3 = session
            .prompt("k3".into(), "exact echo".into(), cx()?)
            .await?;
        wait_until(|| Ok(session.observe()?.completed.contains(&r3)), "r3 done").await?;
        let t3 = session.completed(r3)?;
        assert_eq!(t3.input, "exact echo");
        assert_eq!(t3.messages[0].text, "done-exact");
        assert!(t3.notes.is_empty(), "exact echo should produce no notes");
        assert!(session.observe()?.failure.is_none());
        session.close(cx()?).await?;
        Ok(())
    }

    const PROMPT_ERRORS_SCRIPT: &str = r#"
import json, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    req = json.loads(line)
    mid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "agentCapabilities": {}}})
    elif method == "session/new":
        send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "conv-err"}})
    elif method == "session/prompt":
        text = req["params"]["prompt"][0]["text"]
        if text == "trigger-429":
            send({"jsonrpc": "2.0", "id": mid, "error": {
                "code": 429,
                "message": "Rate limit exceeded",
                "data": {"retry_after": 45, "reset_at": "2026-04-01T12:00:00Z"}
            }})
        elif text == "trigger-529":
            send({"jsonrpc": "2.0", "id": mid, "error": {
                "code": 529,
                "message": "Provider overloaded; retry in 12s",
                "data": {"reset_at": "unsafe-secret-token-\u001b[31mxyz"}
            }})
        elif text == "trigger-auth":
            send({"jsonrpc": "2.0", "id": mid, "error": {
                "code": -32000,
                "message": "Authentication required"
            }})
        elif text == "trigger-ok":
            send({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "conv-err",
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Recovered cleanly"}}
            }})
            send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})
        elif text == "trigger-corrupt":
            sys.stdout.write("{not valid json\n")
            sys.stdout.flush()
"#;

    #[tokio::test]
    async fn e2e_prompt_errors_surface_structured_limit_and_auth_state_without_killing_session()
    -> Check {
        let session = start_subprocess_session(PROMPT_ERRORS_SCRIPT).await?;
        session.set_auth_remedy("Run provider auth login in your terminal.")?;

        // 1. 429 rate-limit error with retry_after + RFC3339 reset_at
        let r1 = session
            .prompt("k-429".into(), "trigger-429".into(), cx()?)
            .await?;
        wait_until(
            || {
                Ok(session
                    .observe()?
                    .last_prompt_error
                    .as_ref()
                    .is_some_and(|e| e.request == r1))
            },
            "429 prompt error recorded",
        )
        .await?;
        let obs1 = session.observe()?;
        assert!(obs1.failure.is_none(), "429 must not kill session");
        assert!(obs1.active_input.is_none(), "active turn must be retired");
        let pe1 = obs1.last_prompt_error.ok_or("missing 429 error state")?;
        assert_eq!(pe1.category, "usage-limit");
        assert_eq!(pe1.retry_after_secs, Some(45));
        assert_eq!(pe1.reset_at.as_deref(), Some("2026-04-01T12:00:00Z"));
        assert_eq!(session.prompt_error(r1)?, Some(pe1));
        assert!(
            session.completed(r1).is_err(),
            "completed(r1) must return typed error"
        );

        // 2. 529 overload on same session: extracts retry_after=12 from message, rejects unsafe reset_at
        let r2 = session
            .prompt("k-529".into(), "trigger-529".into(), cx()?)
            .await?;
        wait_until(
            || {
                Ok(session
                    .observe()?
                    .last_prompt_error
                    .as_ref()
                    .is_some_and(|e| e.request == r2))
            },
            "529 prompt error recorded",
        )
        .await?;
        let obs2 = session.observe()?;
        assert!(obs2.failure.is_none(), "529 must not kill session");
        let pe2 = obs2.last_prompt_error.ok_or("missing 529 error state")?;
        assert_eq!(pe2.category, "service-unavailable");
        assert_eq!(pe2.retry_after_secs, Some(12));
        assert_eq!(pe2.reset_at, None, "unsafe reset_at must be rejected");
        assert!(!pe2.diagnostic_summary().contains("unsafe-secret-token"));

        // 3. -32000 auth error on same session retains configured auth remedy
        let r3 = session
            .prompt("k-auth".into(), "trigger-auth".into(), cx()?)
            .await?;
        wait_until(
            || {
                Ok(session
                    .observe()?
                    .last_prompt_error
                    .as_ref()
                    .is_some_and(|e| e.request == r3))
            },
            "auth prompt error recorded",
        )
        .await?;
        let obs3 = session.observe()?;
        assert!(
            obs3.failure.is_none(),
            "auth prompt error must not kill session"
        );
        let pe3 = obs3.last_prompt_error.ok_or("missing auth error state")?;
        assert_eq!(pe3.category, "authentication-required");
        let remedy3 = pe3.error.remedy(&se_types::RenderCx::default())?;
        assert!(
            remedy3.text.contains("Run provider auth login"),
            "auth remedy must be retained: {}",
            remedy3.text
        );

        // 4. Subsequent prompt on the SAME session succeeds and clears last_prompt_error
        let r4 = session
            .prompt("k-ok".into(), "trigger-ok".into(), cx()?)
            .await?;
        wait_until(|| Ok(session.observe()?.completed.contains(&r4)), "r4 done").await?;
        let obs4 = session.observe()?;
        assert!(obs4.failure.is_none());
        assert!(obs4.last_prompt_error.is_none());
        let t4 = session.completed(r4)?;
        assert_eq!(t4.messages[0].text, "Recovered cleanly");

        // 5. Transport-level invalid JSON MUST still terminate the session fatally
        let _r5 = session
            .prompt("k-corrupt".into(), "trigger-corrupt".into(), cx()?)
            .await?;
        wait_until(
            || Ok(session.observe()?.failure.is_some()),
            "transport corruption fatal failure",
        )
        .await?;
        session.close(cx()?).await?;
        Ok(())
    }
}
