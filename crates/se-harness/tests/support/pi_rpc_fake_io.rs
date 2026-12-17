//! In-process protocol tests for the native Pi RPC (`pi --mode rpc`) driver.

use se_config::config_policy::{ApprovalMode, LaunchPermissions, Preset};
use se_harness::{
    CallContext, ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport,
    SessionIdentity, StreamRead, StreamWrite,
    acp::{PermissionPolicy, WorkspaceAccess},
    pi_rpc::{Connection, OpenRequest, Session, SessionConfig},
};
use se_types::{Generation, Result};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;

pub type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct ScriptedWrite {
    gate: Option<Arc<Notify>>,
    fail: Option<(u32, &'static str)>,
}

pub struct FakeIoState {
    writes: Vec<Value>,
    stdout: VecDeque<StreamRead>,
    stderr: VecDeque<StreamRead>,
    scripted_write: Option<ScriptedWrite>,
    scripted_write_hits: usize,
    finished: bool,
    closed: bool,
}

pub struct FakeIo {
    state: Mutex<FakeIoState>,
    write_notify: Notify,
    stdout_notify: Notify,
    stdout_drained: Notify,
    stderr_notify: Notify,
}

impl FakeIo {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(FakeIoState {
                writes: Vec::new(),
                stdout: VecDeque::new(),
                stderr: VecDeque::new(),
                scripted_write: None,
                scripted_write_hits: 0,
                finished: false,
                closed: false,
            }),
            write_notify: Notify::new(),
            stdout_notify: Notify::new(),
            stdout_drained: Notify::new(),
            stderr_notify: Notify::new(),
        })
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, FakeIoState>> {
        self.state
            .lock()
            .map_err(|_| se_core::scope::unreadable("fake io", "poisoned"))
    }
    pub fn emit(&self, frame: Value) -> Check {
        let mut bytes = serde_json::to_vec(&frame)?;
        bytes.push(b'\n');
        self.emit_raw(bytes);
        Ok(())
    }
    pub fn emit_raw(&self, bytes: Vec<u8>) {
        if let Ok(mut s) = self.lock() {
            s.stdout.push_back(StreamRead::Bytes(bytes));
        }
        self.stdout_notify.notify_waiters();
    }
    pub fn script_next_write(
        &self,
        fail: Option<(u32, &'static str)>,
        hold: bool,
    ) -> Option<Arc<Notify>> {
        let gate = hold.then(|| Arc::new(Notify::new()));
        if let Ok(mut s) = self.lock() {
            s.scripted_write = Some(ScriptedWrite {
                gate: gate.clone(),
                fail,
            });
        }
        gate
    }
    pub async fn wait_stdout_drained(&self) -> Check {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let notified = self.stdout_drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.lock()?.stdout.is_empty() {
                return Ok(());
            }
            tokio::time::timeout_at(deadline, notified).await?;
        }
    }
    pub fn eof(&self) {
        if let Ok(mut s) = self.lock() {
            s.stdout.push_back(StreamRead::Eof);
            s.stderr.push_back(StreamRead::Eof);
        }
        self.stdout_notify.notify_waiters();
        self.stderr_notify.notify_waiters();
    }
    pub async fn write(&self, index: usize) -> Check<Value> {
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
    pub fn is_finished(&self) -> bool {
        self.lock().is_ok_and(|s| s.finished)
    }
    pub fn scripted_write_hits(&self) -> usize {
        self.lock().map_or(0, |s| s.scripted_write_hits)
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
                        if matches!(stream, ProviderStream::Output) && s.stdout.is_empty() {
                            self.stdout_drained.notify_waiters();
                        }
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
            let len = bytes.len() as u32;
            let value: Value = serde_json::from_slice(&bytes)
                .map_err(|e| se_core::scope::unreadable("json", &e.to_string()))?;
            let scripted = {
                let mut s = self.lock()?;
                let scripted = s.scripted_write.take();
                if scripted.is_some() {
                    s.scripted_write_hits += 1;
                }
                if let Some(ScriptedWrite {
                    gate: None,
                    fail: Some((completed, reason)),
                }) = scripted
                {
                    return Ok(StreamWrite {
                        completed_bytes: completed,
                        failure: Some(se_core::scope::unreadable("fake write", reason).body),
                    });
                }
                s.writes.push(value);
                scripted
            };
            self.write_notify.notify_waiters();
            if let Some(ScriptedWrite { gate, fail }) = scripted {
                if let Some(gate) = gate {
                    gate.notified().await;
                }
                if let Some((completed, reason)) = fail {
                    return Ok(StreamWrite {
                        completed_bytes: completed,
                        failure: Some(se_core::scope::unreadable("fake write", reason).body),
                    });
                }
            }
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

pub struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn temp_workspace(label: &str) -> Check<(TempDir, String, PathBuf)> {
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

pub fn cx() -> Result<CallContext> {
    Ok(CallContext::new(
        Generation::new(1)?,
        Duration::from_secs(5),
    ))
}

pub fn default_policy() -> PermissionPolicy {
    PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    })
}

pub fn state_resp(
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

pub fn cmds_resp(id: &Value, cmd: &str) -> Value {
    json!({"id": id, "type": "response", "command": "get_commands", "success": true,
           "data": {"commands": [{"name": cmd, "description": "guard", "source": "extension"}]}})
}

pub async fn retain_pi(
    tag: &str,
    cmd: &str,
    sessions: PathBuf,
) -> Check<(Arc<FakeIo>, Arc<Session>)> {
    retain_pi_policy(default_policy(), tag, cmd, sessions).await
}

pub async fn retain_pi_policy(
    policy: PermissionPolicy,
    tag: &str,
    cmd: &str,
    sessions: PathBuf,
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
        SessionConfig {
            policy,
            access: WorkspaceAccess::ReadWrite,
            guard_tag: tag.into(),
            guard_command: cmd.into(),
            mcp_server_name: "se_0123456789abcdef".into(),
            sessions_dir: sessions,
            provider_exit: Arc::new(|| Box::pin(async { false })),
        },
    )
    .await;
    Ok((io, session))
}

pub async fn open_pi(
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

pub fn emit_confirm(
    io: &FakeIo,
    tag: &str,
    id: &str,
    tool: &str,
    call_id: &str,
    input: Value,
) -> Check {
    io.emit(json!({
        "type": "extension_ui_request",
        "id": id,
        "method": "confirm",
        "title": tag,
        "message": json!({"toolName": tool, "toolCallId": call_id, "input": input}).to_string(),
    }))
}

pub async fn start_prompt(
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

pub async fn wait_until_cond(mut f: impl FnMut() -> Check<bool>) -> Check {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !f()? {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })
    .await??;
    Ok(())
}
