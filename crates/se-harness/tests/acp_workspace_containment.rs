//! Integration checks for ACP `default` preset workspace path containment.
#![cfg(feature = "listener")]
use se_config::config_policy::{ApprovalMode, LaunchPermissions, Preset};
use se_harness::{
    CallContext, HostFuture, ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport,
    SessionIdentity, StreamRead, StreamWrite,
    acp::{Connection, PermissionPolicy, Session, WorkspaceAccess},
    harness::binding::{ApprovalAnswer, ApprovalDecision},
};
use se_types::{Generation, Result};
use serde_json::{Value, json};
use std::{
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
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
    se_core::scope::unreadable("synthetic ACP containment test I/O", reason)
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
    async fn open_default_in(ws_dir: &Path) -> Check<Self> {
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
        let policy = PermissionPolicy::PresetWithApproval(LaunchPermissions {
            preset: Preset::Default,
            network: false,
            approval: ApprovalMode::OwnerQueue,
        });
        let session = Session::retain(
            conn,
            incoming,
            policy,
            WorkspaceAccess::ReadWrite,
            Arc::new(|| Box::pin(async { false })),
        )
        .await;
        let f = Self { io, session };
        f.initialize().await?;
        f.open_in(&ws_dir.display().to_string()).await?;
        Ok(f)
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

    async fn initialize(&self) -> Check {
        let session = self.session.clone();
        let call = cx()?;
        let task = tokio::spawn(async move { session.initialize(call).await });
        let req = self.wait_write(0).await?;
        self.emit(json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {"protocolVersion": 1, "agentCapabilities": {"loadSession": false}}
        }))?;
        task.await??;
        Ok(())
    }

    async fn open_in(&self, cwd: &str) -> Check {
        let session = self.session.clone();
        let call = cx()?;
        let cwd = cwd.to_owned();
        let idx = self.io.writes.lock().map_err(|_| "poisoned")?.len();
        let task =
            tokio::spawn(async move { session.open(&cwd, vec![], None, "", false, call).await });
        let req = self.wait_write(idx).await?;
        self.emit(json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {"sessionId": "conv-1"}
        }))?;
        task.await??;
        Ok(())
    }

    async fn stop(self) -> Check {
        let call = cx()?;
        self.session.close(call).await?;
        Ok(())
    }
}

struct TempWorkspace {
    root: PathBuf,
    ws_dir: PathBuf,
    outside_dir: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Check<Self> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root =
            std::env::temp_dir().join(format!("se-acp-{tag}-{}-{nonce}", std::process::id()));
        let (ws_dir, outside_dir) = (root.join("repo"), root.join("outside"));
        std::fs::create_dir_all(&ws_dir)?;
        std::fs::create_dir_all(&outside_dir)?;
        Ok(Self {
            root,
            ws_dir,
            outside_dir,
        })
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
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

async fn assert_auto_approved(f: &Fixture, write_idx: &mut usize, id: u64, tool: Value) -> Check {
    f.emit(perm_req(id, tool))?;
    let reply = f.wait_write(*write_idx).await?;
    *write_idx += 1;
    assert_eq!(reply["id"], id);
    assert_eq!(reply["result"]["outcome"]["optionId"], "allow-once");
    assert!(f.session.pending_approvals()?.is_empty());
    Ok(())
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
        assert!(pending[0].summary.text.contains(needle), "{:?}", pending[0]);
        let flagged = &pending[0].summary.request.prioritized_targets;
        assert!(!flagged.is_empty(), "{:?}", pending[0]);
    }
    f.session
        .resolve_approval(
            &pending[0].harness_request_id,
            ApprovalAnswer {
                decision: ApprovalDecision::Deny,
                option_id: None,
                reason: None,
            },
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
    let tmp = TempWorkspace::new("ws")?;
    let inside_file = tmp.ws_dir.join("inside.txt");
    let outside_file = tmp.outside_dir.join("escape.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&tmp.outside_dir, tmp.ws_dir.join("link_out"))?;

    let f = Fixture::open_default_in(&tmp.ws_dir).await?;
    let mut write_idx = f.io.writes.lock().map_err(|_| "poisoned")?.len();
    let (session, call) = (f.session.clone(), cx()?);
    let mut prompt =
        tokio::spawn(async move { session.prompt("k1".into(), "edit files".into(), call).await });
    let prompt_id = f.wait_write(write_idx).await?["id"].clone();
    write_idx += 1;

    assert_auto_approved(
        &f,
        &mut write_idx,
        101,
        json!({
            "toolCallId": "in-1",
            "kind": "edit",
            "title": "edit",
            "rawInput": {"filePath": inside_file.display().to_string()}
        }),
    )
    .await?;

    assert_parked_and_denied(
        &f,
        &mut write_idx,
        102,
        json!({
            "toolCallId": "out-1",
            "kind": "edit",
            "title": "edit",
            "rawInput": {"filePath": outside_file.display().to_string()}
        }),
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
            json!({
                "toolCallId": format!("sym-{idx}"),
                "kind": "edit",
                "title": "edit",
                "rawInput": {"filePath": rel}
            }),
            None,
        )
        .await?;
    }

    assert_parked_and_denied(
        &f,
        &mut write_idx,
        105,
        json!({
            "toolCallId": "patch-out",
            "kind": "edit",
            "title": "apply_patch",
            "rawInput": {
                "patchText": format!(
                    "*** Begin Patch\n*** Add File: {}\n+oops\n*** End Patch",
                    outside_file.display()
                )
            }
        }),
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
    f.stop().await
}

fn patch_escape_cases(
    inside_a: &Path,
    outside_dir: &Path,
    outside_file: &Path,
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
                    inside_a.display(),
                    outside_file.display()
                )}},
                "content": [{"type": "diff", "path": format!("{}, {}", inside_a.display(), outside_file.display())}]
            }),
        ),
        (
            203,
            json!({
                "toolCallId": "hermes-move-out",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": format!(
                    "*** Begin Patch\n*** Move File: {} -> {}\n*** End Patch",
                    inside_a.display(),
                    outside_file.display()
                )}}
            }),
        ),
        (
            206,
            json!({"toolCallId": "quoted-diff", "kind": "edit", "rawInput": {"patch": "+++ \"/etc/passwd\"\n+bad"}}),
        ),
        (
            208,
            json!({"toolCallId": "git-rename", "kind": "edit", "rawInput": {"patch": format!("rename from a.rs\nrename to {}", outside_file.display())}}),
        ),
        // Isolated loose Hermes header (no `content` field).
        (
            212,
            json!({
                "toolCallId": "hermes-loose-header",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": format!(
                    "*** Begin Patch\n*** Update File: {}\n+ok\n***Add File: {}\n+evil\n*** End Patch",
                    inside_a.display(),
                    outside_file.display()
                )}}
            }),
        ),
        // Unknown column-0 `***` header fails closed.
        (
            213,
            json!({
                "toolCallId": "hermes-unknown-star",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": format!(
                    "*** Begin Patch\n*** Update File: {}\n*** Custom Target: /outside/x\n*** End Patch",
                    inside_a.display()
                )}}
            }),
        ),
        // Relative patch with outside joined `content[].diff.path` labels.
        (
            214,
            json!({
                "toolCallId": "hermes-rel-patch-outside-label",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": "*** Begin Patch\n*** Update File: a.rs\n+ok\n*** Update File: b.rs\n+ok\n*** End Patch"}},
                "content": [{"type": "diff", "path": format!("{}, {}", outside_file.display(), outside_dir.join("other.txt").display())}]
            }),
        ),
        // Isolated tab-delimited `+++` headers (single tab, space+tab, double tab, no `content`).
        (
            215,
            json!({
                "toolCallId": "tab-diff-header",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": format!("--- a/a.rs\n+++\t{}\n+pwned", outside_file.display())}}
            }),
        ),
        (
            216,
            json!({
                "toolCallId": "space-tab-diff-header",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": format!("--- a/a.rs\n+++ \t{}\n+pwned", outside_file.display())}}
            }),
        ),
        (
            217,
            json!({
                "toolCallId": "double-tab-diff-header",
                "kind": "edit",
                "rawInput": {"arguments": {"patch": format!("--- a/a.rs\n+++\t\t{}\n+pwned", outside_file.display())}}
            }),
        ),
    ]
}

fn shape_and_path_escape_cases(
    ws_dir: &Path,
    inside_a: &Path,
    outside_dir: &Path,
    outside_file: &Path,
) -> Vec<(u64, Value)> {
    vec![
        (
            204,
            json!({"toolCallId": "tilde", "kind": "edit", "rawInput": {"filePath": "~/.ssh/authorized_keys"}}),
        ),
        (
            205,
            json!({"toolCallId": "file-uri", "kind": "edit", "rawInput": {"filePath": "file:///etc/passwd"}}),
        ),
        (
            207,
            json!({"toolCallId": "outside-cwd", "kind": "edit", "rawInput": {"cwd": outside_dir.display().to_string(), "filePath": "evil.txt"}}),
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
        // `cwd` alone with an unrecognized target key never satisfies the target check.
        (
            218,
            json!({
                "toolCallId": "cwd-without-target",
                "kind": "edit",
                "rawInput": {"cwd": ws_dir.display().to_string(), "unknown_target": outside_file.display().to_string()}
            }),
        ),
        // Recognized `notebook_path` outside the workspace with an in-workspace `cwd`.
        (
            219,
            json!({
                "toolCallId": "notebook-outside",
                "kind": "edit",
                "rawInput": {"cwd": ws_dir.display().to_string(), "notebook_path": outside_file.display().to_string()}
            }),
        ),
        // Mixed-slash device prefixes and embedded newlines fail closed.
        (
            220,
            json!({"toolCallId": "mixed-slash-device", "kind": "edit", "rawInput": {"filePath": r"/\?/C:/outside.txt"}}),
        ),
        (
            221,
            json!({"toolCallId": "nt-global-prefix", "kind": "edit", "rawInput": {"filePath": "/??/C:/outside.txt"}}),
        ),
        (
            222,
            json!({"toolCallId": "newline-path", "kind": "edit", "rawInput": {"filePath": "a.rs\n/outside/evil.txt"}}),
        ),
        // Non-array `locations` and `content` fail closed.
        (
            223,
            json!({"toolCallId": "non-array-locations", "kind": "edit", "locations": inside_a.display().to_string()}),
        ),
        (
            224,
            json!({"toolCallId": "non-array-content", "kind": "edit", "content": {"type": "diff", "path": inside_a.display().to_string()}}),
        ),
        // Outside base directory inside an array item.
        (
            225,
            json!({
                "toolCallId": "array-item-outside-cwd",
                "kind": "edit",
                "rawInput": {"files": [{"cwd": outside_dir.display().to_string(), "filePath": "evil.txt"}]}
            }),
        ),
        // Bare `a/` or `b/` diff headers fail closed instead of silently disappearing.
        (
            226,
            json!({
                "toolCallId": "bare-diff-prefix",
                "kind": "edit",
                "rawInput": {"diff": "--- a/\n+++ b/\n@@ -1 +1 @@\n-old\n+new\n"}
            }),
        ),
    ]
}

#[tokio::test]
async fn acp_default_allows_safe_in_workspace_shapes() -> Check {
    let tmp = TempWorkspace::new("safe")?;
    let sub_dir = tmp.ws_dir.join("sub");
    std::fs::create_dir_all(&sub_dir)?;
    let (inside_a, inside_b) = (tmp.ws_dir.join("a.rs"), tmp.ws_dir.join("b.rs"));

    let f = Fixture::open_default_in(&tmp.ws_dir).await?;
    let mut write_idx = f.io.writes.lock().map_err(|_| "poisoned")?.len();
    let (session, call) = (f.session.clone(), cx()?);
    let mut prompt =
        tokio::spawn(async move { session.prompt("k1".into(), "edit files".into(), call).await });
    let prompt_id = f.wait_write(write_idx).await?["id"].clone();
    write_idx += 1;

    // Valid Hermes multi-file patch where every file is inside the workspace auto-approves.
    assert_auto_approved(
        &f,
        &mut write_idx,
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
    )
    .await?;

    // Explicit `rawInput: null` falls through to in-workspace `locations`.
    assert_auto_approved(
        &f,
        &mut write_idx,
        200,
        json!({
            "toolCallId": "null-raw-in",
            "kind": "edit",
            "rawInput": null,
            "locations": [{"path": inside_a.display().to_string()}]
        }),
    )
    .await?;

    // In-workspace `cwd` + relative target auto-approves.
    assert_auto_approved(
        &f,
        &mut write_idx,
        199,
        json!({
            "toolCallId": "safe-cwd-rel",
            "kind": "edit",
            "rawInput": {"cwd": sub_dir.display().to_string(), "filePath": "inside.rs"}
        }),
    )
    .await?;

    // Unified diff context line with indented ` ***` (e.g. Markdown rule) auto-approves.
    assert_auto_approved(
        &f,
        &mut write_idx,
        198,
        json!({
            "toolCallId": "diff-context-stars",
            "kind": "edit",
            "rawInput": {
                "patch": "--- a/README.md\n+++ b/README.md\n@@ -1,3 +1,3 @@\n ***\n *** Section ***\n-old\n+new"
            }
        }),
    )
    .await?;

    // In-workspace path + matching unified diff, apply_patch with *** End of File,
    // and duplicate diff across rawInput + arguments must all stay auto-approved.
    let same_diff = "--- a/a.rs\n+++ b/a.rs\n@@ -1 +1 @@\n-old\n+new\n";
    for (id, tool) in [
        (
            207u64,
            json!({"toolCallId": "path-and-diff", "kind": "edit", "rawInput": {"path": "a.rs", "diff": same_diff}}),
        ),
        (
            208,
            json!({
                "toolCallId": "apply-patch-eof",
                "kind": "edit",
                "rawInput": {
                    "files": ["a.rs"],
                    "patch": "*** Begin Patch\n*** Update File: a.rs\n@@\n-old\n+new\n*** End of File\n*** End Patch"
                }
            }),
        ),
        (
            209,
            json!({"toolCallId": "dup-diff-args", "kind": "edit", "rawInput": {"diff": same_diff, "arguments": {"diff": same_diff}}}),
        ),
    ] {
        assert_auto_approved(&f, &mut write_idx, id, tool).await?;
    }

    f.emit(json!({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "end_turn"}}))?;
    let _ = (&mut prompt).await??;
    f.stop().await
}

#[tokio::test]
async fn acp_default_blocks_adversarial_escapes() -> Check {
    let tmp = TempWorkspace::new("adv")?;
    let sub_dir = tmp.ws_dir.join("sub");
    std::fs::create_dir_all(&sub_dir)?;
    let inside_a = tmp.ws_dir.join("a.rs");
    let outside_file = tmp.outside_dir.join("escape.txt");
    std::fs::write(tmp.ws_dir.join("file.txt"), "x")?;

    let f = Fixture::open_default_in(&tmp.ws_dir).await?;
    let mut write_idx = f.io.writes.lock().map_err(|_| "poisoned")?.len();
    let (session, call) = (f.session.clone(), cx()?);
    let mut prompt =
        tokio::spawn(async move { session.prompt("k1".into(), "edit files".into(), call).await });
    let prompt_id = f.wait_write(write_idx).await?["id"].clone();
    write_idx += 1;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&tmp.outside_dir, sub_dir.join("escape_link"))?;
        std::os::unix::fs::symlink(&outside_file, sub_dir.join("sub"))?;

        for (id, tool) in [
            (
                230u64,
                json!({
                    "toolCallId": "cwd-symlink-escape",
                    "kind": "edit",
                    "rawInput": {"cwd": sub_dir.display().to_string(), "filePath": "escape_link/target.txt"}
                }),
            ),
            (
                231,
                json!({
                    "toolCallId": "cwd-dir-file-symlink-escape",
                    "kind": "edit",
                    "rawInput": {
                        "cwd": sub_dir.display().to_string(),
                        "directory": "escape_link",
                        "filePath": "target.txt"
                    }
                }),
            ),
            (
                232,
                json!({
                    "toolCallId": "same-name-cwd-target-symlink",
                    "kind": "edit",
                    "rawInput": {"cwd": "sub", "filePath": "sub"}
                }),
            ),
        ] {
            assert_parked_and_denied(&f, &mut write_idx, id, tool, None).await?;
        }
    }

    // A regular file cannot hold the rest of a path, missing or not.
    let below_file = tmp.ws_dir.join("file.txt").join("new.rs");
    for (id, path) in (240u64..).zip([
        "file.txt/new.rs",
        "file.txt/./missing/./new.rs",
        "sub/../file.txt/new.rs",
        &below_file.display().to_string(),
        #[cfg(windows)]
        "file.txt:stream",
        #[cfg(windows)]
        "new.txt:stream",
    ]) {
        let tool = json!({"toolCallId": format!("file-{id}"), "kind": "edit", "rawInput": {"filePath": path}});
        assert_parked_and_denied(&f, &mut write_idx, id, tool, None).await?;
    }

    for (id, tool) in patch_escape_cases(&inside_a, &tmp.outside_dir, &outside_file)
        .into_iter()
        .chain(shape_and_path_escape_cases(
            &tmp.ws_dir,
            &inside_a,
            &tmp.outside_dir,
            &outside_file,
        ))
    {
        assert_parked_and_denied(&f, &mut write_idx, id, tool, None).await?;
    }

    f.emit(json!({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "end_turn"}}))?;
    let _ = (&mut prompt).await??;
    f.stop().await
}

async fn assert_parked_exact_summary_and_denied(
    f: &Fixture,
    write_idx: &mut usize,
    id: u64,
    tool: Value,
    expected: &str,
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
    assert_eq!(pending[0].summary.text, expected, "approval id={id}");
    f.session
        .resolve_approval(
            &pending[0].harness_request_id,
            ApprovalAnswer {
                decision: ApprovalDecision::Deny,
                option_id: None,
                reason: None,
            },
            cx()?,
        )
        .await?;
    let reply = f.wait_write(*write_idx).await?;
    *write_idx += 1;
    assert_eq!(reply["id"], id);
    Ok(())
}

#[tokio::test]
async fn owner_prompt_groups_target_variants_and_uses_full_budget() -> Check {
    let tmp = TempWorkspace::new("owner-grouped-summary")?;
    let f = Fixture::open_default_in(&tmp.ws_dir).await?;
    let mut write_idx = f.io.writes.lock().map_err(|_| "poisoned")?.len();
    let session = f.session.clone();
    let call = cx()?;
    let mut prompt =
        tokio::spawn(async move { session.prompt("k1".into(), "edit files".into(), call).await });
    let prompt_id = f.wait_write(write_idx).await?["id"].clone();
    write_idx += 1;

    let out_s = tmp.outside_dir.display().to_string();
    let ws_s = tmp.ws_dir.display().to_string();
    let secret = tmp.outside_dir.join("secrets").join("id_rsa");
    let sec_s = secret.display().to_string();
    let diff1 = "--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n-a\n+A\n";
    let diff3 = concat!(
        "--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n-a\n+A\n",
        "--- a/src/b.rs\n+++ b/src/b.rs\n@@ -1 +1 @@\n-b\n+B\n",
        "--- a/src/c.rs\n+++ b/src/c.rs\n@@ -1 +1 @@\n-c\n+C\n"
    );
    let long_seg = "x".repeat(120);
    let long_paths: Vec<String> = (1..=4)
        .map(|i| {
            tmp.outside_dir
                .join(format!("{long_seg}-{i}.txt"))
                .display()
                .to_string()
        })
        .collect();
    let expected_long = format!("edit: {}; command: create", long_paths.join(", "));
    assert!(expected_long.len() > 512 && expected_long.len() <= 1024);

    let cases = [
        (
            301u64,
            json!({"toolCallId": "g1", "kind": "edit", "rawInput": {"cwd": &out_s, "diff": diff1}}),
            format!("patch: {}", tmp.outside_dir.join("src/a.rs").display()),
        ),
        (
            302,
            json!({"toolCallId": "g2", "kind": "edit", "rawInput": {"cwd": &out_s, "diff": diff3}}),
            format!(
                "patch: {}, {}, {}",
                tmp.outside_dir.join("src/a.rs").display(),
                tmp.outside_dir.join("src/b.rs").display(),
                tmp.outside_dir.join("src/c.rs").display(),
            ),
        ),
        (
            303,
            json!({"toolCallId": "g3", "kind": "edit", "rawInput": {"cwd": &ws_s, "paths": ["../x.txt", "../y.txt", "../keys"]}}),
            format!(
                "edit: {}, {}, {}",
                tmp.ws_dir.join("../x.txt").display(),
                tmp.ws_dir.join("../y.txt").display(),
                tmp.ws_dir.join("../keys").display(),
            ),
        ),
        (
            304,
            json!({"toolCallId": "g4", "kind": "edit", "rawInput": {"directory": &out_s, "diff": diff1}, "locations": [{"path": &sec_s}]}),
            format!(
                "patch: {}, {}",
                tmp.outside_dir.join("src/a.rs").display(),
                sec_s
            ),
        ),
        (
            305,
            json!({"toolCallId": "g5", "kind": "edit", "rawInput": {"command": "create", "paths": long_paths}}),
            expected_long,
        ),
    ];
    for (id, tool, expected) in cases {
        assert_parked_exact_summary_and_denied(&f, &mut write_idx, id, tool, &expected).await?;
    }

    f.emit(json!({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "end_turn"}}))?;
    let _ = (&mut prompt).await??;
    f.stop().await
}

/// Large edits arrive in frames past one MiB, carrying their old and new
/// text, and only omission markers stand in for that text. Each permission
/// request is still judged on its real targets, whether it carries them or
/// names an earlier tool call: inside edits and patches are approved, outside
/// ones park for the Owner, and past the 512-path limit the request is
/// refused outright rather than parked blind.
#[tokio::test]
async fn large_frame_tool_calls_keep_their_targets_for_permission_checks() -> Check {
    let tmp = TempWorkspace::new("large-frames")?;
    let f = Fixture::open_default_in(&tmp.ws_dir).await?;
    let mut write_idx = f.io.writes.lock().map_err(|_| "poisoned")?.len();
    let (session, call) = (f.session.clone(), cx()?);
    let mut prompt =
        tokio::spawn(async move { session.prompt("k1".into(), "edit files".into(), call).await });
    let prompt_id = f.wait_write(write_idx).await?["id"].clone();
    write_idx += 1;
    let update = |update: Value| {
        json!({"jsonrpc": "2.0", "method": "session/update",
            "params": {"sessionId": "conv-1", "update": update}})
    };
    let text = "t".repeat(700 * 1024);
    let body = format!("+{}\n", "p".repeat(1024 * 1024));
    let inside = tmp.ws_dir.join("big.txt").display().to_string();
    let outside = tmp.outside_dir.join("big.txt").display().to_string();
    let edit = |id: &str, path: &str| {
        json!({"toolCallId": id, "kind": "edit", "title": "edit",
            "rawInput": {"filePath": path, "oldString": text, "newString": text},
            "content": [{"type": "diff", "path": path, "oldText": text, "newText": text}]})
    };
    for (id, path) in [("patch-in", &inside), ("patch-out", &outside)] {
        let patch = format!("*** Begin Patch\n*** Add File: {path}.new\n{body}*** End Patch");
        f.emit(update(
            json!({"sessionUpdate": "tool_call", "toolCallId": id,
            "kind": "edit", "title": "apply_patch", "status": "pending",
            "rawInput": {"patchText": patch}}),
        ))?;
    }
    let segment = "s".repeat(2048);
    let paths: Vec<String> = (0..600).map(|i| format!("dir{i}/{segment}.txt")).collect();
    f.emit(update(
        json!({"sessionUpdate": "tool_call", "toolCallId": "many",
        "kind": "edit", "title": "edit", "status": "pending", "rawInput": {"paths": paths}}),
    ))?;
    let named = |id: &str, title: &str| json!({"toolCallId": id, "kind": "edit", "title": title});
    let outside_name = Some("big.txt");

    assert_auto_approved(&f, &mut write_idx, 201, edit("edit-in", &inside)).await?;
    assert_auto_approved(&f, &mut write_idx, 202, named("patch-in", "apply_patch")).await?;
    let edit_out = edit("edit-out", &outside);
    assert_parked_and_denied(&f, &mut write_idx, 203, edit_out, outside_name).await?;
    let patch_out = named("patch-out", "apply_patch");
    assert_parked_and_denied(&f, &mut write_idx, 204, patch_out, outside_name).await?;
    f.emit(perm_req(205, named("many", "edit")))?;
    let reply = f.wait_write(write_idx).await?;
    assert_eq!(reply["id"], 205);
    assert_eq!(reply["result"]["outcome"]["optionId"], "reject-once");
    assert!(f.session.pending_approvals()?.is_empty());
    assert!(
        reply
            .pointer("/result/_meta/stateengine.dev~1refusal_reason")
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("512-path verification limit")),
        "{reply}"
    );

    for id in ["patch-in", "patch-out", "many"] {
        f.emit(update(
            json!({"sessionUpdate": "tool_call_update", "toolCallId": id, "status": "completed"}),
        ))?;
    }
    f.emit(json!({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "end_turn"}}))?;
    let _ = (&mut prompt).await??;
    f.stop().await
}
