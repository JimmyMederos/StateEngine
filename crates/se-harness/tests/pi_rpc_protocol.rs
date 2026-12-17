//! In-process protocol tests for the native Pi RPC (`pi --mode rpc`) driver.
#![cfg(feature = "listener")]

use se_config::config_policy::{
    Approval, ApprovalMode, ConfigFile, EffectiveSandbox, LaunchPermissions, Preset,
    ResolvedProfile,
};
use se_harness::{
    CallContext, HarnessRequest, ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport,
    SessionIdentity, StreamRead, StreamWrite,
    acp::{CapturedMessage, PermissionPolicy, WorkspaceAccess},
    harness::binding::ApprovalDecision,
    pi_rpc::{
        Connection, OpenRequest, Session, SessionConfig, append_invocation_args, guard_command,
        guard_extension_plan, guard_tag, mcp_server_name, normalize_thinking_level,
        validate_session_id,
    },
};
use se_types::{
    AgentId, Body, Generation, IdempotencyKey, NativePath, ProjectId, Provider, Read, Result,
    Secret, SessionId,
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;

type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct FakeIoState {
    writes: Vec<Value>,
    stdout: VecDeque<StreamRead>,
    stderr: VecDeque<StreamRead>,
    fail_next_write: Option<(u32, &'static str)>,
    finished: bool,
    closed: bool,
}

struct FakeIo {
    state: Mutex<FakeIoState>,
    write_notify: Notify,
    stdout_notify: Notify,
    stderr_notify: Notify,
}

impl FakeIo {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(FakeIoState {
                writes: Vec::new(),
                stdout: VecDeque::new(),
                stderr: VecDeque::new(),
                fail_next_write: None,
                finished: false,
                closed: false,
            }),
            write_notify: Notify::new(),
            stdout_notify: Notify::new(),
            stderr_notify: Notify::new(),
        })
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, FakeIoState>> {
        self.state
            .lock()
            .map_err(|_| se_core::scope::unreadable("fake io", "poisoned"))
    }
    fn emit(&self, frame: Value) -> Check {
        let mut bytes = serde_json::to_vec(&frame)?;
        bytes.push(b'\n');
        self.emit_raw(bytes);
        Ok(())
    }
    fn emit_raw(&self, bytes: Vec<u8>) {
        if let Ok(mut s) = self.lock() {
            s.stdout.push_back(StreamRead::Bytes(bytes));
        }
        self.stdout_notify.notify_waiters();
    }
    fn fail_next_write(&self, completed_bytes: u32, reason: &'static str) {
        if let Ok(mut s) = self.lock() {
            s.fail_next_write = Some((completed_bytes, reason));
        }
    }
    fn eof(&self) {
        if let Ok(mut s) = self.lock() {
            s.stdout.push_back(StreamRead::Eof);
            s.stderr.push_back(StreamRead::Eof);
        }
        self.stdout_notify.notify_waiters();
        self.stderr_notify.notify_waiters();
    }
    async fn write(&self, index: usize) -> Check<Value> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let notified = self.write_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(v) = self.lock()?.writes.get(index).cloned() {
                return Ok(v);
            }
            tokio::time::timeout_at(deadline, notified).await?;
        }
    }
    fn is_finished(&self) -> bool {
        self.lock().is_ok_and(|s| s.finished)
    }
}

impl ProviderIoPlatform for FakeIo {
    fn open(&self, _: &se_proc::OwnedProcess, _: &SessionIdentity) -> Result<ProviderIo> {
        Err(se_core::scope::unreadable("fake io", "no native process"))
    }
    fn read<'a>(
        &'a self,
        _: &'a ProviderTransport,
        stream: ProviderStream,
        _: std::num::NonZeroU32,
        cx: CallContext,
    ) -> se_harness::HostFuture<'a, StreamRead> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + cx.timeout;
            let notify = match stream {
                ProviderStream::Output => &self.stdout_notify,
                ProviderStream::Error => &self.stderr_notify,
                ProviderStream::Input => {
                    return Err(se_core::scope::unreadable("fake io", "input"));
                }
            };
            loop {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let mut s = self.lock()?;
                    let queue = match stream {
                        ProviderStream::Output => &mut s.stdout,
                        ProviderStream::Error => &mut s.stderr,
                        ProviderStream::Input => {
                            return Err(se_core::scope::unreadable("fake io", "input"));
                        }
                    };
                    if let Some(item) = queue.pop_front() {
                        return Ok(item);
                    }
                    if s.closed {
                        return Ok(StreamRead::Eof);
                    }
                }
                if tokio::time::timeout_at(deadline, notified).await.is_err() {
                    return Err(se_core::scope::unreadable("fake io", "read timeout"));
                }
            }
        })
    }
    fn write<'a>(
        &'a self,
        _: &'a ProviderTransport,
        bytes: Vec<u8>,
        _: CallContext,
    ) -> se_harness::HostFuture<'a, StreamWrite> {
        Box::pin(async move {
            let mut s = self.lock()?;
            if let Some((completed, reason)) = s.fail_next_write.take() {
                return Ok(StreamWrite {
                    completed_bytes: completed,
                    failure: Some(se_core::scope::unreadable("fake write", reason).body),
                });
            }
            let len = bytes.len() as u32;
            let value: Value = serde_json::from_slice(&bytes)
                .map_err(|e| se_core::scope::unreadable("json", &e.to_string()))?;
            s.writes.push(value);
            drop(s);
            self.write_notify.notify_waiters();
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
    ) -> se_harness::HostFuture<'a, ()> {
        Box::pin(async move {
            self.lock()?.finished = true;
            Ok(())
        })
    }
    fn close<'a>(
        &'a self,
        _: &'a ProviderTransport,
        _: CallContext,
    ) -> se_harness::HostFuture<'a, ()> {
        Box::pin(async move {
            self.lock()?.closed = true;
            self.stdout_notify.notify_waiters();
            self.stderr_notify.notify_waiters();
            Ok(())
        })
    }
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_workspace(label: &str) -> Check<(TempDir, String, PathBuf)> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!(
        "se-pi-proto-{label}-{}-{nonce}",
        std::process::id()
    ));
    let ws = root.join("ws");
    let sessions = root.join("pi-sessions");
    std::fs::create_dir_all(&ws)?;
    std::fs::create_dir_all(&sessions)?;
    Ok((TempDir(root), ws.to_string_lossy().into_owned(), sessions))
}

fn cx() -> Result<CallContext> {
    Ok(CallContext::new(
        Generation::new(1)?,
        Duration::from_secs(5),
    ))
}

fn default_policy() -> PermissionPolicy {
    PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    })
}

fn state_resp(
    id: &Value,
    sid: &str,
    file: Option<&str>,
    prov: &str,
    model: &str,
    think: &str,
) -> Value {
    let mut data = json!({
        "sessionId": sid, "thinkingLevel": think, "isStreaming": false,
        "model": {"id": model, "name": model, "provider": prov, "contextWindow": 128000},
    });
    if let Some(f) = file {
        data["sessionFile"] = Value::String(f.to_owned());
    }
    json!({"id": id, "type": "response", "command": "get_state", "success": true, "data": data})
}

fn cmds_resp(id: &Value, cmd: &str) -> Value {
    json!({"id": id, "type": "response", "command": "get_commands", "success": true,
           "data": {"commands": [{"name": cmd, "description": "guard", "source": "extension"}]}})
}

async fn retain_pi(tag: &str, cmd: &str, sessions: PathBuf) -> Check<(Arc<FakeIo>, Arc<Session>)> {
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
        SessionConfig {
            policy: default_policy(),
            access: WorkspaceAccess::ReadWrite,
            guard_tag: tag.into(),
            guard_command: cmd.into(),
            sessions_dir: sessions,
            provider_exit: Arc::new(|| Box::pin(async { false })),
        },
    )
    .await;
    Ok((io, session))
}

async fn open_pi(
    cwd: &str,
    sessions: PathBuf,
    tag: &str,
    cmd: &str,
    sid: &str,
    session_file: Option<&str>,
) -> Check<(Arc<FakeIo>, Arc<Session>)> {
    let (io, session) = retain_pi(tag, cmd, sessions).await?;
    let cwd_owned = cwd.to_owned();
    let open = tokio::spawn({
        let s = session.clone();
        async move {
            s.open(
                OpenRequest {
                    cwd: &cwd_owned,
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
        sid,
        session_file,
        "anthropic",
        "claude-sonnet",
        "medium",
    ))?;
    let r1 = io.write(1).await?;
    io.emit(cmds_resp(&r1["id"], cmd))?;
    assert_eq!(open.await??, sid);
    Ok((io, session))
}

async fn start_prompt(
    io: &FakeIo,
    session: &Arc<Session>,
    write_idx: usize,
    key: &str,
    text: &str,
) -> Check<u64> {
    let p = tokio::spawn({
        let s = session.clone();
        let (k, t) = (key.to_owned(), text.to_owned());
        async move { s.prompt(k, t, cx()?).await }
    });
    let r = io.write(write_idx).await?;
    io.emit(json!({"id": r["id"], "type": "response", "command": "prompt", "success": true, "data": {"disposition": "started"}}))?;
    Ok(p.await??)
}

async fn wait_until_cond(mut f: impl FnMut() -> Check<bool>) -> Check {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !f()? {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })
    .await??;
    Ok(())
}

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
    io.emit(json!({
        "type": "extension_ui_request", "id": "ui-in", "method": "confirm", "title": "se-pi-guard:test",
        "message": json!({"toolName": "edit", "toolCallId": "c1", "input": {"path": format!("@{}", inside.display())}}).to_string(),
    }))?;
    let w3 = io.write(3).await?;
    assert_eq!(w3["id"], "ui-in");
    assert_eq!(w3["confirmed"], true);

    // Outside workspace pauses for Owner approval.
    io.emit(json!({
        "type": "extension_ui_request", "id": "ui-out", "method": "confirm", "title": "se-pi-guard:test",
        "message": json!({"toolName": "write", "toolCallId": "c2", "input": {"path": outside.display().to_string(), "content": "x"}}).to_string(),
    }))?;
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
        io.emit(json!({
            "type": "extension_ui_request", "id": format!("ui-bad-{idx}"), "method": "confirm", "title": "se-pi-guard:at",
            "message": json!({"toolName": "write", "toolCallId": format!("c-{idx}"), "input": {"path": bad, "content": "x"}}).to_string(),
        }))?;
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
    io.emit(json!({"type": "message_update", "message": {"content": huge}}))?;
    io.emit(json!({"type": "message_end", "message": {"role": "toolResult", "content": huge}}))?;
    io.emit(json!({"type": "turn_end", "toolResults": [{"data": huge}]}))?;
    io.emit(json!({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "survived oversized events"}], "stopReason": "stop"}}))?;
    io.emit(json!({"type": "agent_end", "messages": [{"content": huge}]}))?;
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
    io1.emit(json!({
        "type": "extension_ui_request", "id": "ui-orphan", "method": "confirm", "title": "se-pi-guard:pd",
        "message": json!({"toolName": "bash", "input": {"command": "ls"}}).to_string(),
    }))?;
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
    io2.emit(json!({
        "type": "extension_ui_request", "id": "ui-partial", "method": "confirm", "title": "se-pi-guard:pa",
        "message": json!({"toolName": "write", "toolCallId": "c1", "input": {"path": outside.display().to_string(), "content": "x"}}).to_string(),
    }))?;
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

    let (io3, s3) = retain_pi("t", "se-guard-r3", sessions).await?;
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
    let z0 = io3.write(0).await?;
    io3.emit(state_resp(
        &z0["id"],
        "pi-esc",
        Some("/etc/passwd"),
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
    let expected_server = mcp_server_name(&req.launch_credential);
    assert!(expected_server.starts_with("se_"));
    assert!(js.contains(&format!("const MCP_SERVER_NAME = \"{expected_server}\";")));
    assert!(js.contains("pi.registerMcpServer(MCP_SERVER_NAME, MCP_CONFIG);"));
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
