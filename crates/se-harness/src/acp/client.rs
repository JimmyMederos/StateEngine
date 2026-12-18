//! Methods an ACP agent calls back on its client. StateEngine answers
//! `fs/read_text_file` for files inside the folder the conversation opened in,
//! `fs/write_text_file` inside that same folder when the saved profile permits
//! workspace writes, and workspace-scoped `terminal/*` only when the saved
//! profile runs with `EffectiveSandbox::Bypass` and `PermissionPolicy::NeverAsk`.
//! This bound is the client's own; it does not sandbox the agent process.
pub(crate) mod fs;
use super::permission::WorkspaceAccess;
use crate::acp_terminal as terminal;
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The most bytes of encoded result one reply may carry, leaving room in the
/// protocol's frame for the reply's envelope and request identity.
pub(crate) const RESPONSE_BYTES: usize = super::wire::MAX_FRAME - 4096;
/// The most client calls one conversation runs at once.
const MAX_CALLS: u32 = 16;
/// Client filesystem methods StateEngine answers.
const READ: &str = "fs/read_text_file";
const WRITE: &str = "fs/write_text_file";

/// A refused client call, answered as a JSON-RPC error with this code and message.
#[derive(Debug)]
pub(crate) struct Refusal {
    pub code: i64,
    pub message: String,
}

impl Refusal {
    /// The call names something malformed, absent, outside the workspace or too large.
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: -32602,
            message: message.into(),
        }
    }
    /// A named file does not exist.
    pub(crate) fn missing(message: impl Into<String>) -> Self {
        Self {
            code: -32002,
            message: message.into(),
        }
    }
    /// The call was well formed but could not be carried out.
    pub(crate) fn failed(message: impl Into<String>) -> Self {
        Self {
            code: -32603,
            message: message.into(),
        }
    }
}

pub(crate) type Outcome = Result<Value, Refusal>;

/// Result of checking a tool call's target paths against the bound workspace.
pub(crate) struct WorkspaceOutcome {
    pub(crate) check: super::permission::WorkspaceCheck,
    pub(crate) outside_targets: Vec<String>,
    pub(crate) truncated: bool,
}

/// The client side of one ACP conversation.
pub(crate) struct Client {
    /// Whether this session's profile permits workspace writes.
    access: WorkspaceAccess,
    /// Whether this session's profile permits `terminal/*` execution.
    allow_terminal: bool,
    /// The workspace held since the conversation opened, or why it could not be.
    workspace: Mutex<Option<Result<Arc<fs::Workspace>, String>>>,
    /// Owned contained terminals for this conversation.
    terminals: terminal::Terminals,
    /// One permit per running call.
    calls: Arc<Semaphore>,
    /// Set once the conversation closes; no call is admitted and no queued
    /// workspace write starts after it.
    closed: Arc<AtomicBool>,
    /// Count of workspace writes currently in flight on blocking workers.
    active_writes: Arc<AtomicUsize>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new(WorkspaceAccess::ReadOnly, false)
    }
}

impl Client {
    pub(crate) fn new(access: WorkspaceAccess, allow_terminal: bool) -> Self {
        Self {
            access,
            allow_terminal,
            workspace: Mutex::new(None),
            terminals: terminal::Terminals::default(),
            calls: Arc::new(Semaphore::new(MAX_CALLS as usize)),
            closed: Arc::new(AtomicBool::new(false)),
            active_writes: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// The `clientCapabilities` to advertise.
    pub(super) fn capabilities(&self) -> Value {
        json!({
            "fs": {"readTextFile": true, "writeTextFile": self.access.allows_write()},
            "terminal": self.allow_terminal,
        })
    }

    /// Whether `method` is a client method this session answers. Other methods
    /// get the connection's standard unavailable reply.
    pub(super) fn handles(&self, method: &str) -> bool {
        method == READ
            || (self.access.allows_write() && method == WRITE)
            || (self.allow_terminal && terminal::is_terminal_method(method))
    }

    /// Opens and holds the directory the conversation opens in as the workspace,
    /// within the session-open bound `until`. If it cannot be held, every read
    /// refuses with that reason. An open that misses the bound changes nothing:
    /// its late result is discarded, and the caller refuses the session open.
    pub(crate) async fn bind(&self, cwd: &str, until: tokio::time::Instant) -> Result<(), String> {
        let told = PathBuf::from(cwd);
        let opened = tokio::time::timeout_at(
            until,
            tokio::task::spawn_blocking(move || fs::Workspace::open(told)),
        )
        .await
        .map_err(|_| {
            "opening the workspace did not finish before the session-open deadline".to_owned()
        })?
        .unwrap_or_else(|_| Err("opening the workspace stopped before it finished".into()))
        .map(Arc::new);
        *self.workspace.lock().map_err(|_| {
            "the workspace record was left unusable by an earlier failure; start the agent again"
                .to_owned()
        })? = Some(opened);
        Ok(())
    }

    /// Admits one call, or names why it cannot run now.
    /// The permit is taken before the closed check, so once `close` holds every
    /// permit no call can slip in after it.
    pub(super) fn admit(&self) -> Result<OwnedSemaphorePermit, Refusal> {
        let closing =
            || Refusal::invalid("this conversation is closing, so StateEngine takes no more calls");
        let permit = self
            .calls
            .clone()
            .try_acquire_owned()
            .map_err(|error| match error {
                tokio::sync::TryAcquireError::Closed => closing(),
                tokio::sync::TryAcquireError::NoPermits => Refusal::failed(format!(
                    "this conversation already has {MAX_CALLS} calls running; retry when one finishes"
                )),
            })?;
        if self.closed.load(Ordering::Acquire) {
            return Err(closing());
        }
        Ok(permit)
    }

    /// Admits no more calls, cancels queued workspace writes, kills and releases
    /// every owned terminal, then waits until `until` for admitted calls to drain.
    pub(crate) async fn close(&self, until: tokio::time::Instant) -> Result<(), String> {
        self.closed.store(true, Ordering::Release);
        let terminal_cleanup = self.terminals.close_all(until).await;
        let drain_err = if tokio::time::timeout_at(until, self.calls.acquire_many(MAX_CALLS))
            .await
            .is_err()
        {
            if self.active_writes.load(Ordering::Acquire) > 0 {
                Some(
                    "an admitted workspace write is still running after the close deadline; its final persistence outcome is uncertain"
                        .to_owned(),
                )
            } else {
                Some("in-flight client calls did not drain before close deadline".to_owned())
            }
        } else {
            None
        };
        match (terminal_cleanup, drain_err) {
            (Ok(()), None) => Ok(()),
            (Err(err), None) | (Ok(()), Some(err)) => Err(err),
            (Err(term_err), Some(call_err)) => Err(format!("{term_err}; {call_err}")),
        }
    }

    /// When `policy` requires a workspace check for a parsed `tool`, verify off
    /// Tokio workers within a bounded timeout that every target stays inside
    /// the bound workspace, returning any outside targets so approval summaries
    /// surface them first.
    pub(crate) async fn check_tool_workspace(
        &self,
        policy: super::permission::PermissionPolicy,
        tool: &Value,
    ) -> WorkspaceOutcome {
        let inspected = crate::tool_capture::workspace_targets::inspect_target_paths(tool);
        let has_cmd = crate::tool_capture::summary::has_raw_command_key(tool);
        self.check_tool_workspace_inspected(policy, tool, has_cmd, inspected)
            .await
    }

    pub(crate) async fn check_tool_workspace_inspected(
        &self,
        policy: super::permission::PermissionPolicy,
        tool: &Value,
        has_cmd: bool,
        inspected: crate::tool_capture::workspace_targets::TargetInspection,
    ) -> WorkspaceOutcome {
        use super::permission::WorkspaceCheck;
        use crate::tool_capture::workspace_targets::UniquePaths;
        if !policy.needs_workspace_check(tool) {
            return WorkspaceOutcome {
                check: WorkspaceCheck::NotRequired,
                outside_targets: Vec::new(),
                truncated: inspected.truncated,
            };
        }
        let workspace = self
            .workspace
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().and_then(|res| res.as_ref().ok().cloned()));
        let verified = inspected.verified;
        let truncated = inspected.truncated;
        let mut fallback = UniquePaths::new();
        for t in &inspected.targets {
            fallback.push(&t.display);
        }
        if fallback.list.is_empty() {
            for b in &inspected.base_dirs {
                fallback.push(b);
            }
        }
        let fallback_targets: Vec<String> = fallback.list.into_iter().take(4).collect();
        let Some(workspace) = workspace else {
            return WorkspaceOutcome {
                check: WorkspaceCheck::OutsideOrUnverified,
                outside_targets: if truncated {
                    Vec::new()
                } else {
                    fallback_targets
                },
                truncated,
            };
        };
        let check = tokio::task::spawn_blocking(move || {
            check_targets_in_workspace(&workspace, &inspected, has_cmd)
        });
        match tokio::time::timeout(std::time::Duration::from_secs(5), check).await {
            Ok(Ok((false, _))) if verified => WorkspaceOutcome {
                check: WorkspaceCheck::Contained,
                outside_targets: Vec::new(),
                truncated: false,
            },
            Ok(Ok((_, outside))) => WorkspaceOutcome {
                check: WorkspaceCheck::OutsideOrUnverified,
                outside_targets: if truncated { Vec::new() } else { outside },
                truncated,
            },
            _ => WorkspaceOutcome {
                check: WorkspaceCheck::OutsideOrUnverified,
                outside_targets: if truncated {
                    Vec::new()
                } else {
                    fallback_targets
                },
                truncated,
            },
        }
    }

    /// Answers one admitted call. File I/O blocks, so it runs off the async workers.
    pub(super) async fn call(&self, method: String, params: Value) -> Outcome {
        let workspace = self
            .workspace
            .lock()
            .ok()
            .and_then(|workspace| workspace.clone())
            .ok_or_else(|| {
                Refusal::invalid("no conversation is open yet, so there is no workspace to use")
            })?
            .map_err(Refusal::failed)?;
        match method.as_str() {
            READ => tokio::task::spawn_blocking(move || fs::read(&workspace, &params))
                .await
                .map_err(|_| Refusal::failed("the call stopped before it finished"))?,
            WRITE => {
                if !self.access.allows_write() {
                    return Err(Refusal::invalid(
                        "this session's profile does not permit workspace writes",
                    ));
                }
                if self.closed.load(Ordering::Acquire) {
                    return Err(Refusal::invalid(
                        "this conversation is closing, so no new workspace write was started",
                    ));
                }
                let closed = self.closed.clone();
                let active = self.active_writes.clone();
                active.fetch_add(1, Ordering::AcqRel);
                struct ActiveWrite(Arc<AtomicUsize>);
                impl Drop for ActiveWrite {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = ActiveWrite(active);
                tokio::task::spawn_blocking(move || fs::write(&workspace, &params, &closed))
                    .await
                    .map_err(|_| Refusal::failed("the call stopped before it finished"))?
            }
            _ if self.allow_terminal && terminal::is_terminal_method(method.as_str()) => {
                self.terminals
                    .call(workspace, method.as_str(), params)
                    .await
            }
            _ => Err(Refusal::invalid(format!(
                "unsupported client method {method}"
            ))),
        }
    }
}

fn check_targets_in_workspace(
    workspace: &fs::Workspace,
    inspected: &crate::tool_capture::workspace_targets::TargetInspection,
    has_cmd: bool,
) -> (bool, Vec<String>) {
    use crate::tool_capture::workspace_targets::UniquePaths;
    let mut any_outside = false;
    let mut outside = UniquePaths::new();
    for target in &inspected.targets {
        let mut first_outside = None;
        let mut display_checked = false;
        let mut display_outside = false;
        for p in &target.check_paths {
            let is_display = p == &target.display;
            if is_display {
                display_checked = true;
            }
            if !workspace.contains_target_path(p) {
                any_outside = true;
                if is_display {
                    display_outside = true;
                }
                if first_outside.is_none() {
                    first_outside = Some(p.as_str());
                }
            }
        }
        if let Some(outside_form) = first_outside {
            let use_display = display_outside
                || (!display_checked && !workspace.contains_target_path(&target.display));
            outside.push(if use_display {
                &target.display
            } else {
                outside_form
            });
        }
    }
    let mut outside_bases = UniquePaths::new();
    for base in &inspected.base_dirs {
        if !workspace.contains_target_path(base) {
            any_outside = true;
            outside_bases.push(base);
        }
    }
    if outside.list.is_empty() || has_cmd {
        for base in &outside_bases.list {
            outside.push(base);
        }
    }
    (any_outside, outside.list.into_iter().take(4).collect())
}
