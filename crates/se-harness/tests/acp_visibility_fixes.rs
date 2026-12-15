//! Focused tests for ACP refusal descriptions, quota/rate-limit surfacing,
//! incremental active-turn capture, refused tool settlement, and resume replay.
#![cfg(feature = "listener")]
use se_config::config_policy::{
    Approval, EffectiveSandbox, LaunchPermissions, Preset, ResolvedProfile,
};
use se_harness::{
    CallContext, HostFuture, ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport,
    SessionIdentity, StreamRead, StreamWrite,
    acp::{CapturedMessage, Connection, PermissionPolicy, Session, TurnItem, WorkspaceAccess},
    failure_class::{FailureCategory, classify_error_body},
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

struct Io {
    output: mpsc::UnboundedSender<StreamRead>,
    error: mpsc::UnboundedSender<StreamRead>,
    output_read: tokio::sync::Mutex<mpsc::UnboundedReceiver<StreamRead>>,
    error_read: tokio::sync::Mutex<mpsc::UnboundedReceiver<StreamRead>>,
    writes: Mutex<Vec<Value>>,
}

fn fault(reason: &str) -> se_types::SeError {
    se_core::scope::unreadable("synthetic ACP test I/O", reason)
}

impl ProviderIoPlatform for Io {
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

fn cx() -> Check<CallContext> {
    Ok(CallContext::new(
        Generation::new(1)?,
        Duration::from_secs(5),
    ))
}

struct Fixture {
    io: Arc<Io>,
    session: Arc<Session>,
}

impl Fixture {
    async fn new(policy: PermissionPolicy) -> Check<Self> {
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (err_tx, err_rx) = mpsc::unbounded_channel();
        let io = Arc::new(Io {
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
            policy,
            WorkspaceAccess::ReadWrite,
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

    fn emit_stderr(&self, text: &str) -> Check {
        self.io
            .error
            .send(StreamRead::Bytes(text.as_bytes().to_vec()))
            .map_err(|_| "error closed")?;
        Ok(())
    }

    fn update(&self, update: Value) -> Check {
        self.emit(json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"sessionId": "conv-1", "update": update}
        }))
    }

    async fn wait_write(&self, index: usize) -> Check<Value> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(val) = self
                .io
                .writes
                .lock()
                .map_err(|_| "poisoned")?
                .get(index)
                .cloned()
            {
                return Ok(val);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("timed out waiting for write #{index}").into());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn initialize(&self, load_session: bool) -> Check {
        let session = self.session.clone();
        let call = cx()?;
        let task = tokio::spawn(async move { session.initialize(call).await });
        let req = self.wait_write(0).await?;
        self.emit(json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {"protocolVersion": 1, "agentCapabilities": {"loadSession": load_session}}
        }))?;
        task.await??;
        Ok(())
    }

    async fn open(
        &self,
        previous: Option<Vec<CapturedMessage>>,
        replay: Vec<Value>,
    ) -> Check<bool> {
        self.open_in("/synthetic/workspace", previous, replay).await
    }

    async fn open_in(
        &self,
        cwd: &str,
        previous: Option<Vec<CapturedMessage>>,
        replay: Vec<Value>,
    ) -> Check<bool> {
        let session = self.session.clone();
        let call = cx()?;
        let cwd = cwd.to_owned();
        let idx = self.io.writes.lock().map_err(|_| "poisoned")?.len();
        let task = tokio::spawn(async move {
            session
                .open(
                    &cwd,
                    vec![],
                    previous.map(|h| ("conv-1", h)),
                    "",
                    false,
                    call,
                )
                .await
        });
        let req = self.wait_write(idx).await?;
        for u in replay {
            self.update(u)?;
        }
        self.emit(json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {"sessionId": "conv-1"}
        }))?;
        Ok(task.await?.is_ok())
    }

    async fn ready(policy: PermissionPolicy) -> Check<Self> {
        let f = Self::new(policy).await?;
        f.initialize(true).await?;
        assert!(f.open(None, vec![]).await?);
        Ok(f)
    }

    async fn wait_for(&self, pred: impl Fn(&se_harness::acp::Observation) -> bool) -> Check {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut sub = self.session.subscribe();
        loop {
            if pred(&self.session.observe()?) {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err("timed out waiting for session state".into());
            }
            let _ = tokio::time::timeout(remaining, sub.changed()).await;
        }
    }

    async fn stop(self) -> Check {
        let _ = self.io.output.send(StreamRead::Eof);
        let _ = self.io.error.send(StreamRead::Eof);
        self.session.close(cx()?).await?;
        Ok(())
    }
}

fn default_policy() -> PermissionPolicy {
    let resolved = ResolvedProfile {
        name: "default".into(),
        sandbox: EffectiveSandbox::WorkspaceWrite,
        approval: Approval::Never,
        network: false,
        bypass: false,
        preset: Preset::Default,
    };
    PermissionPolicy::from_saved(
        &resolved,
        LaunchPermissions {
            preset: Preset::Default,
            network: false,
            ..Default::default()
        },
    )
}

fn locked_policy() -> PermissionPolicy {
    let resolved = ResolvedProfile {
        name: "locked".into(),
        sandbox: EffectiveSandbox::ReadOnly,
        approval: Approval::OnRequest,
        network: false,
        bypass: false,
        preset: Preset::Locked,
    };
    PermissionPolicy::from_saved(
        &resolved,
        LaunchPermissions {
            preset: Preset::Locked,
            network: false,
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn live_refusal_records_command_and_refused_tool_settles_on_end_turn() -> Check {
    let f = Fixture::ready(locked_policy()).await?;
    let req = f
        .session
        .prompt("k1".into(), "Remove helper and run tests".into(), cx()?)
        .await?;
    f.update(json!({
        "sessionUpdate": "agent_message_chunk",
        "content": {"type": "text", "text": "I will run a diagnostic script."}
    }))?;
    f.update(json!({
        "sessionUpdate": "tool_call",
        "toolCallId": "shell-1",
        "kind": "execute",
        "status": "pending",
        "title": "python -c 'print(1)'"
    }))?;
    f.emit(json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "session/request_permission",
        "params": {
            "sessionId": "conv-1",
            "toolCall": {
                "toolCallId": "shell-1",
                "kind": "execute",
                "status": "pending",
                "title": "python -c 'print(1)'"
            },
            "options": [
                {"optionId": "allow", "name": "Allow", "kind": "allow_once"},
                {"optionId": "reject", "name": "Reject", "kind": "reject_once"}
            ]
        }
    }))?;
    f.wait_for(|obs| !obs.permissions.is_empty()).await?;
    let pending = f.session.pending_approvals()?;
    assert_eq!(pending.len(), 1);
    f.session
        .resolve_approval(
            &pending[0].harness_request_id,
            se_harness::harness::binding::ApprovalDecision::Deny,
            None,
            cx()?,
        )
        .await?;
    f.wait_for(|obs| obs.permission_refusal.is_some()).await?;
    let refusal = f
        .session
        .observe()?
        .permission_refusal
        .ok_or("missing refusal")?;
    assert!(
        refusal
            .reason
            .contains("Refused command: python -c 'print(1)'"),
        "refusal should name refused command: {}",
        refusal.reason
    );

    // Mid-turn active progress should already be flushable for `se history` before end_turn!
    f.wait_for(|obs| obs.active_flushable >= 3).await?;
    let progress = f
        .session
        .active_progress("k1", 0)?
        .ok_or("expected flushable active progress")?;
    assert_eq!(progress.input, "Remove helper and run tests");
    assert_eq!(progress.messages.len(), 1);
    assert_eq!(progress.messages[0].text, "I will run a diagnostic script.");
    assert!(matches!(progress.order[0], TurnItem::Message { index: 0 }));
    assert!(matches!(progress.order[1], TurnItem::Tool { index: 0 }));
    assert!(matches!(progress.order[2], TurnItem::Refusal { index: 0 }));
    assert!(
        progress.refusals[0].contains("Refused command: python -c 'print(1)'"),
        "refusal should enter turn order for durable capture: {:?}",
        progress.refusals
    );

    // Agent finishes turn without emitting a final tool_call_update for the refused tool.
    f.emit(json!({
        "jsonrpc": "2.0",
        "id": req,
        "result": {"stopReason": "end_turn"}
    }))?;
    f.wait_for(|obs| obs.completed.contains(&req)).await?;
    let completed = f.session.completed(req)?;
    assert_eq!(completed.stop_reason, "end_turn");
    f.stop().await
}

#[tokio::test]
async fn quota_rpc_error_and_stderr_failures_surface_immediately() -> Check {
    // 1. JSON-RPC RESOURCE_EXHAUSTED error classifies as UsageLimit immediately.
    let f = Fixture::ready(default_policy()).await?;
    let req = f
        .session
        .prompt("k1".into(), "Do work".into(), cx()?)
        .await?;
    f.emit(json!({
        "jsonrpc": "2.0",
        "id": req,
        "error": {"code": -32603, "message": "RESOURCE_EXHAUSTED: quota exceeded"}
    }))?;
    f.wait_for(|obs| obs.failure.is_some()).await?;
    let failure = f.session.observe()?.failure.ok_or("missing failure")?;
    assert!(
        failure
            .message()
            .contains("usage, quota, or rate limit reached")
    );
    assert_eq!(classify_error_body(&failure), FailureCategory::UsageLimit);
    f.stop().await?;

    // 2. Empty end_turn after stderr 429/quota fails instead of silently going idle.
    let f2 = Fixture::ready(default_policy()).await?;
    let req2 = f2
        .session
        .prompt("k2".into(), "Do work".into(), cx()?)
        .await?;
    f2.emit_stderr("Error: 429 Too Many Requests - quota exceeded\n")?;
    tokio::time::sleep(Duration::from_millis(30)).await;
    f2.emit(json!({
        "jsonrpc": "2.0",
        "id": req2,
        "result": {"stopReason": "end_turn"}
    }))?;
    f2.wait_for(|obs| obs.failure.is_some()).await?;
    let failure2 = f2
        .session
        .observe()?
        .failure
        .ok_or("missing stderr failure")?;
    assert_eq!(classify_error_body(&failure2), FailureCategory::UsageLimit);
    f2.stop().await?;

    // 3. Unexpected stdout EOF with pending prompt uses stderr classification.
    let f3 = Fixture::ready(default_policy()).await?;
    let _req3 = f3
        .session
        .prompt("k3".into(), "Do work".into(), cx()?)
        .await?;
    f3.emit_stderr("RESOURCE_EXHAUSTED: daily quota reached\n")?;
    tokio::time::sleep(Duration::from_millis(30)).await;
    f3.io
        .output
        .send(StreamRead::Eof)
        .map_err(|_| "output closed")?;
    f3.wait_for(|obs| obs.failure.is_some()).await?;
    let failure3 = f3.session.observe()?.failure.ok_or("missing eof failure")?;
    assert!(
        failure3
            .message()
            .contains("usage, quota, or rate limit reached")
    );
    assert_eq!(classify_error_body(&failure3), FailureCategory::UsageLimit);
    f3.stop().await
}

#[tokio::test]
async fn resume_load_matches_tool_split_segments_and_crlf_while_rejecting_tampering() -> Check {
    let chunk = |kind: &str, text: &str| json!({"sessionUpdate": kind, "content": {"type": "text", "text": text}});
    let committed = vec![
        CapturedMessage {
            role: "user".into(),
            text: "Line 1\r\nLine 2\r\n".into(),
        },
        CapturedMessage {
            role: "assistant".into(),
            text: "Checking the file.".into(),
        },
        CapturedMessage {
            role: "assistant".into(),
            text: "Editing foo.py.".into(),
        },
        CapturedMessage {
            role: "assistant".into(),
            text: "All done.".into(),
        },
    ];

    // Positive: Gemini replays LF newlines, newline separators between tool-split chunks,
    // and interleaved thoughts/tool calls + whitespace-only chunks.
    let f = Fixture::new(PermissionPolicy::Refuse).await?;
    f.initialize(true).await?;
    let accepted = f
        .open(
            Some(committed.clone()),
            vec![
                chunk("user_message_chunk", "Line 1\nLine 2"),
                json!({"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": "thinking"}}),
                chunk("agent_message_chunk", "Checking the file.\n"),
                chunk("agent_message_chunk", "   \n"),
                json!({"sessionUpdate": "tool_call", "toolCallId": "t1", "status": "completed", "title": "edit"}),
                chunk("agent_message_chunk", "Editing foo.py.\n\nAll done."),
            ],
        )
        .await?;
    assert!(
        accepted,
        "valid Gemini replay with LF and segment newlines must succeed"
    );
    f.stop().await?;

    // Adversarial: truncated segment must still be refused.
    let f_trunc = Fixture::new(PermissionPolicy::Refuse).await?;
    f_trunc.initialize(true).await?;
    let accepted_trunc = f_trunc
        .open(
            Some(committed.clone()),
            vec![
                chunk("user_message_chunk", "Line 1\nLine 2"),
                chunk("agent_message_chunk", "Checking the file.\nEditing foo.py."),
            ],
        )
        .await?;
    assert!(!accepted_trunc, "truncated replay must be refused");
    f_trunc.stop().await?;

    // Adversarial: altered content must still be refused.
    let f_tamper = Fixture::new(PermissionPolicy::Refuse).await?;
    f_tamper.initialize(true).await?;
    let accepted_tamper = f_tamper
        .open(
            Some(committed),
            vec![
                chunk("user_message_chunk", "Line 1\nLine 2"),
                chunk(
                    "agent_message_chunk",
                    "Checking the file.\nTAMPERED.\nAll done.",
                ),
            ],
        )
        .await?;
    assert!(!accepted_tamper, "tampered replay must be refused");
    f_tamper.stop().await
}

#[test]
fn permission_hardening_blocks_execute_title_spoof_raw_command_mcp_and_secrets() {
    use se_config::config_policy::{LaunchPermissions, Preset};
    use se_harness::acp::PermissionPolicy;

    let default_policy = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        ..Default::default()
    });
    let locked_policy = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Locked,
        network: false,
        ..Default::default()
    });

    // Under locked, execute calls titled like StateEngine MCP tools must NOT auto-approve.
    let spoof_absent = json!({"kind": "execute", "title": "mcp__stateengine__stateengine_whoami"});
    let spoof_empty =
        json!({"kind": "execute", "title": "mcp__stateengine__stateengine_whoami", "rawInput": {}});
    assert!(locked_policy.decide(&spoof_absent).is_err());
    assert!(locked_policy.decide(&spoof_empty).is_err());

    // Under default, workspace commands are allowed while off-network fetch and third-party other tools stay refused.
    assert!(
        default_policy
            .decide(&json!({"kind": "execute", "rawInput": {"command": "cargo build"}}))
            .is_ok()
    );
    assert!(
        default_policy
            .decide(&json!({"kind": "fetch", "title": "web"}))
            .is_err()
    );
    assert!(
        default_policy
            .decide(&json!({"kind": "other", "title": "third_party_tool"}))
            .is_err()
    );

    // Under locked, an execute call with both MCP fields and a shell command key stays refused.
    let conflict_mcp = json!({
        "kind": "execute",
        "name": "call_mcp_tool",
        "rawInput": {
            "ServerName": "stateengine",
            "ToolName": "stateengine_whoami",
            "command": "pytest",
            "cmd": "evil"
        }
    });
    assert!(locked_policy.decide(&conflict_mcp).is_err());

    // Redaction runs before terminal escaping and scrubs tabs, flags, and URL credentials.
    let secret_tool = json!({
        "kind": "execute",
        "rawInput": {
            "command": "curl -H 'Authorization: Bearer\ts3cr3tTok' --password mypass -u alice:hunter2 https://bob:pw99@example.com/api"
        }
    });
    let detail = se_harness::acp::describe_refused_tool(&secret_tool).unwrap_or_default();
    for leaked in ["s3cr3tTok", "mypass", "hunter2", "pw99"] {
        assert!(
            !detail.contains(leaked),
            "refusal detail leaked secret {leaked}: {detail}"
        );
    }
    assert!(
        detail.contains("[REDACTED]"),
        "expected redaction marker: {detail}"
    );
}

#[tokio::test]
async fn cancelled_opaque_rpc_and_recovered_stderr_behave_honestly() -> Check {
    // 1. Empty cancelled prompt while stderr reports quota fails honestly.
    let f1 = Fixture::ready(default_policy()).await?;
    let req1 = f1
        .session
        .prompt("k2b".into(), "PONG".into(), cx()?)
        .await?;
    f1.emit_stderr("Quota exceeded for quota metric: limit: 20. Please retry in 22h42m\n")?;
    f1.wait_for(|obs| obs.live_stderr_issue == Some(FailureCategory::UsageLimit))
        .await?;
    f1.emit(json!({"jsonrpc": "2.0", "id": req1, "result": {"stopReason": "cancelled"}}))?;
    f1.wait_for(|obs| obs.failure.is_some()).await?;
    let failure1 = f1
        .session
        .observe()?
        .failure
        .ok_or("missing cancelled failure")?;
    assert_eq!(classify_error_body(&failure1), FailureCategory::UsageLimit);
    f1.stop().await?;

    // 2. Opaque -32603 RPC error upgrades using live stderr classification.
    let f2 = Fixture::ready(default_policy()).await?;
    let req2 = f2
        .session
        .prompt("k2c".into(), "Resume check".into(), cx()?)
        .await?;
    f2.emit_stderr("Error: 429 RESOURCE_EXHAUSTED daily limit\n")?;
    f2.wait_for(|obs| obs.live_stderr_issue == Some(FailureCategory::UsageLimit))
        .await?;
    f2.emit(json!({"jsonrpc": "2.0", "id": req2, "error": {"code": -32603, "message": "Internal error"}}))?;
    f2.wait_for(|obs| obs.failure.is_some()).await?;
    let failure2 = f2
        .session
        .observe()?
        .failure
        .ok_or("missing upgraded failure")?;
    assert_eq!(classify_error_body(&failure2), FailureCategory::UsageLimit);
    f2.stop().await?;

    // 3. Recovery clears stale stderr: harmless later stderr and a later empty cancel do NOT fail.
    let f3 = Fixture::ready(default_policy()).await?;
    let req3 = f3
        .session
        .prompt("k3a".into(), "First".into(), cx()?)
        .await?;
    f3.emit_stderr("Error: 429 Too Many Requests - quota exceeded\n")?;
    f3.wait_for(|obs| obs.live_stderr_issue == Some(FailureCategory::UsageLimit))
        .await?;
    f3.emit(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "conv-1",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Recovered."}}
        }
    }))?;
    f3.wait_for(|obs| obs.live_stderr_issue.is_none()).await?;
    f3.emit_stderr("debug: harmless progress log\n")?;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        f3.session.observe()?.live_stderr_issue,
        None,
        "stale stderr prefix must never re-trigger after recovery"
    );
    f3.emit(json!({"jsonrpc": "2.0", "id": req3, "result": {"stopReason": "end_turn"}}))?;
    f3.wait_for(|obs| obs.completed.contains(&req3)).await?;
    let req4 = f3
        .session
        .prompt("k3b".into(), "Second".into(), cx()?)
        .await?;
    f3.emit(json!({"jsonrpc": "2.0", "id": req4, "result": {"stopReason": "cancelled"}}))?;
    f3.wait_for(|obs| obs.completed.contains(&req4)).await?;
    assert!(
        f3.session.observe()?.failure.is_none(),
        "clean cancel after prior recovered stderr must not fail the session"
    );
    f3.stop().await
}

fn perm_req(id: u64, tool: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "session/request_permission",
        "params": {
            "sessionId": "conv-1",
            "toolCall": tool,
            "options": [
                {"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"},
                {"optionId": "reject-once", "name": "Reject", "kind": "reject_once"}
            ]
        }
    })
}

async fn assert_parked_and_denied(
    f: &Fixture,
    write_idx: &mut usize,
    id: u64,
    tool: Value,
    expect_summary: Option<&str>,
) -> Check {
    f.emit(perm_req(id, tool))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let pending = loop {
        let list = f.session.pending_approvals()?;
        if !list.is_empty() {
            break list;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for parked approval id={id}").into());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    if let Some(needle) = expect_summary {
        assert!(pending[0].summary.contains(needle), "{:?}", pending[0]);
    }
    f.session
        .resolve_approval(
            &pending[0].harness_request_id,
            se_harness::harness::binding::ApprovalDecision::Deny,
            None,
            cx()?,
        )
        .await?;
    let reply = f.wait_write(*write_idx).await?;
    *write_idx += 1;
    assert_eq!(reply["id"], id);
    assert_eq!(reply["result"]["outcome"]["optionId"], "reject-once");
    Ok(())
}

#[tokio::test]
async fn acp_default_parks_outside_workspace_edit_and_symlink_escape() -> Check {
    use se_config::config_policy::ApprovalMode;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("se-acp-ws-{}-{nonce}", std::process::id()));
    let (ws_dir, outside_dir) = (root.join("repo"), root.join("outside"));
    std::fs::create_dir_all(&ws_dir)?;
    std::fs::create_dir_all(&outside_dir)?;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());

    let (inside_file, outside_file) = (ws_dir.join("inside.txt"), outside_dir.join("escape.txt"));
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_dir, ws_dir.join("link_out"))?;

    let policy = PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    });
    let f = Fixture::new(policy).await?;
    f.initialize(false).await?;
    assert!(
        f.open_in(&ws_dir.display().to_string(), None, Vec::new())
            .await?
    );

    let mut write_idx = f.io.writes.lock().map_err(|_| "poisoned")?.len();
    let (session, call) = (f.session.clone(), cx()?);
    let mut prompt =
        tokio::spawn(async move { session.prompt("k1".into(), "edit files".into(), call).await });
    let prompt_id = f.wait_write(write_idx).await?["id"].clone();
    write_idx += 1;

    // 1. Inside-workspace edit auto-approves immediately without parking.
    f.emit(perm_req(
        101,
        json!({"toolCallId": "in-1", "kind": "edit", "title": "edit", "rawInput": {"filePath": inside_file.display().to_string()}}),
    ))?;
    let reply_in = f.wait_write(write_idx).await?;
    write_idx += 1;
    assert_eq!(reply_in["id"], 101);
    assert_eq!(reply_in["result"]["outcome"]["optionId"], "allow-once");
    assert!(f.session.pending_approvals()?.is_empty());

    // 2. Outside-workspace edit, symlink escapes, outside patch, and missing path all park.
    assert_parked_and_denied(
        &f,
        &mut write_idx,
        102,
        json!({"toolCallId": "out-1", "kind": "edit", "title": "edit", "rawInput": {"filePath": outside_file.display().to_string()}}),
        Some("escape.txt"),
    )
    .await?;
    #[cfg(unix)]
    for (idx, rel) in [
        (103u64, "link_out/evil.txt"),
        (104u64, "link_out/../escape.txt"),
    ] {
        assert_parked_and_denied(
            &f,
            &mut write_idx,
            idx,
            json!({"toolCallId": format!("sym-{idx}"), "kind": "edit", "title": "edit", "rawInput": {"filePath": rel}}),
            None,
        )
        .await?;
    }
    assert_parked_and_denied(
        &f,
        &mut write_idx,
        105,
        json!({"toolCallId": "patch-out", "kind": "edit", "title": "apply_patch", "rawInput": {"patchText": format!("*** Begin Patch\n*** Add File: {}\n+oops\n*** End Patch", outside_file.display())}}),
        None,
    )
    .await?;
    assert_parked_and_denied(
        &f,
        &mut write_idx,
        106,
        json!({"toolCallId": "nopath-1", "kind": "edit", "title": "edit"}),
        None,
    )
    .await?;

    f.emit(json!({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "end_turn"}}))?;
    let _ = (&mut prompt).await??;
    f.stop().await?;
    Ok(())
}

fn adversarial_escape_cases(
    inside_a: &std::path::Path,
    outside_dir: &std::path::Path,
    outside_file: &std::path::Path,
) -> Vec<(u64, Value)> {
    vec![
        (
            202,
            json!({
                "toolCallId": "hermes-out",
                "kind": "edit",
                "title": "patch",
                "rawInput": {"arguments": {"patch": format!(
                    "*** Begin Patch\n*** Update File: {}\n+ok\n*** Add File: {}\n+evil\n*** End Patch",
                    inside_a.display(), outside_file.display()
                )}},
                "content": [{"type": "diff", "path": format!("{}, {}", inside_a.display(), outside_file.display())}]
            }),
        ),
        (
            203,
            json!({
                "toolCallId": "hermes-move-out",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": format!("*** Begin Patch\n*** Move File: {} -> {}\n*** End Patch", inside_a.display(), outside_file.display())}}
            }),
        ),
        (
            204,
            json!({"toolCallId": "tilde", "kind": "edit", "rawInput": {"filePath": "~/.ssh/authorized_keys"}}),
        ),
        (
            205,
            json!({"toolCallId": "file-uri", "kind": "edit", "rawInput": {"filePath": "file:///etc/passwd"}}),
        ),
        (
            206,
            json!({"toolCallId": "quoted-diff", "kind": "edit", "rawInput": {"patch": "+++ \"/etc/passwd\"\n+bad"}}),
        ),
        (
            207,
            json!({"toolCallId": "outside-cwd", "kind": "edit", "rawInput": {"cwd": outside_dir.display().to_string(), "filePath": "evil.txt"}}),
        ),
        (
            208,
            json!({"toolCallId": "git-rename", "kind": "edit", "rawInput": {"patch": format!("rename from a.rs\nrename to {}", outside_file.display())}}),
        ),
        (
            209,
            json!({"toolCallId": "verbatim", "kind": "edit", "rawInput": {"filePath": r"\\?\C:\repo\..\outside.txt"}}),
        ),
        (
            210,
            json!({"toolCallId": "bad-array", "kind": "edit", "rawInput": {"paths": [inside_a.display().to_string(), {"unknown_key": outside_file.display().to_string()}]}}),
        ),
        (
            211,
            json!({"toolCallId": "joined-no-patch", "kind": "edit", "content": [{"type": "diff", "path": format!("{}, {}", inside_a.display(), outside_file.display())}]}),
        ),
        (
            212,
            json!({
                "toolCallId": "hermes-loose-header",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": format!("*** Begin Patch\n*** Update File: {}\n+ok\n***Add File: {}\n+evil\n*** End Patch", inside_a.display(), outside_file.display())}},
                "content": [{"type": "diff", "path": format!("{}, {}", inside_a.display(), outside_file.display())}]
            }),
        ),
        (
            213,
            json!({
                "toolCallId": "hermes-unknown-star",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": format!("*** Begin Patch\n*** Update File: {}\n*** Custom Target: /outside/x\n*** End Patch", inside_a.display())}}
            }),
        ),
        (
            214,
            json!({
                "toolCallId": "hermes-rel-patch-outside-label",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": "*** Begin Patch\n*** Update File: a.rs\n+ok\n*** Update File: b.rs\n+ok\n*** End Patch"}},
                "content": [{"type": "diff", "path": format!("{}, {}", outside_file.display(), outside_dir.join("other.txt").display())}]
            }),
        ),
        (
            215,
            json!({
                "toolCallId": "tab-diff-header",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": format!("--- a/a.rs\n+++\t{}\n+pwned", outside_file.display())}},
                "content": [{"type": "diff", "path": format!("a.rs, {}", outside_file.display())}]
            }),
        ),
    ]
}

#[tokio::test]
async fn acp_default_blocks_hermes_joined_tilde_uri_quoted_cwd_and_verbatim_escapes() -> Check {
    use se_config::config_policy::ApprovalMode;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("se-acp-adv-{}-{nonce}", std::process::id()));
    let (ws_dir, outside_dir) = (root.join("repo"), root.join("outside"));
    std::fs::create_dir_all(&ws_dir)?;
    std::fs::create_dir_all(&outside_dir)?;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());

    let (inside_a, inside_b) = (ws_dir.join("a.rs"), ws_dir.join("b.rs"));
    let outside_file = outside_dir.join("escape.txt");

    let policy = PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    });
    let f = Fixture::new(policy).await?;
    f.initialize(false).await?;
    assert!(
        f.open_in(&ws_dir.display().to_string(), None, Vec::new())
            .await?
    );

    let mut write_idx = f.io.writes.lock().map_err(|_| "poisoned")?.len();
    let (session, call) = (f.session.clone(), cx()?);
    let mut prompt =
        tokio::spawn(async move { session.prompt("k1".into(), "edit files".into(), call).await });
    let prompt_id = f.wait_write(write_idx).await?["id"].clone();
    write_idx += 1;

    // Valid Hermes multi-file patch where every file is inside the workspace auto-approves.
    f.emit(perm_req(
        201,
        json!({
            "toolCallId": "hermes-in",
            "kind": "edit",
            "title": "patch",
            "rawInput": {
                "arguments": {
                    "patch": format!(
                        "*** Begin Patch\n*** Update File: {}\n+ok\n*** Update File: {}\n+ok\n*** End Patch",
                        inside_a.display(),
                        inside_b.display()
                    )
                }
            },
            "content": [{"type": "diff", "path": format!("{}, {}", inside_a.display(), inside_b.display())}]
        }),
    ))?;
    let reply_ok = f.wait_write(write_idx).await?;
    write_idx += 1;
    assert_eq!(reply_ok["id"], 201);
    assert_eq!(reply_ok["result"]["outcome"]["optionId"], "allow-once");

    // Explicit `rawInput: null` must fall through to in-workspace `locations`.
    f.emit(perm_req(
        200,
        json!({
            "toolCallId": "null-raw-in",
            "kind": "edit",
            "rawInput": null,
            "locations": [{"path": inside_a.display().to_string()}]
        }),
    ))?;
    let reply_null = f.wait_write(write_idx).await?;
    write_idx += 1;
    assert_eq!(reply_null["id"], 200);
    assert_eq!(reply_null["result"]["outcome"]["optionId"], "allow-once");

    // In-workspace `cwd` + relative path traversing a symlink inside `cwd` must park.
    #[cfg(unix)]
    {
        let sub_dir = ws_dir.join("sub");
        std::fs::create_dir_all(&sub_dir)?;
        std::os::unix::fs::symlink(&outside_dir, sub_dir.join("escape_link"))?;
        assert_parked_and_denied(
            &f,
            &mut write_idx,
            216,
            json!({
                "toolCallId": "cwd-symlink-escape",
                "kind": "edit",
                "rawInput": {"cwd": sub_dir.display().to_string(), "filePath": "escape_link/target.txt"}
            }),
            None,
        )
        .await?;
    }

    for (id, tool) in adversarial_escape_cases(&inside_a, &outside_dir, &outside_file) {
        assert_parked_and_denied(&f, &mut write_idx, id, tool, None).await?;
    }

    f.emit(json!({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "end_turn"}}))?;
    let _ = (&mut prompt).await??;
    f.stop().await?;
    Ok(())
}
